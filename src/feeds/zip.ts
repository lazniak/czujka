// Streaming-free ZIP reader for feed archives. Reads the central directory, then one entry at a time
// straight from the file (positional reads). Never extracts to disk, never trusts declared sizes:
// output is capped while inflating and checked against the declared size and CRC-32.
// Supports zip64 (more than 65 535 entries, offsets and sizes over 4 GB), methods 0 (stored) and 8 (deflate).

import { closeSync, fstatSync, openSync, readSync, unlinkSync, writeSync } from "node:fs";
import { crc32 as zlibCrc32, createInflateRaw, inflateRawSync } from "node:zlib";
import { LIMITS } from "../core/config.ts";

/** Largest growth deflate may add to incompressible data (stored blocks: 5 bytes per 64 KiB, rounded up). */
const DEFLATE_SLACK = 64 * 1024;

export class ZipError extends Error {
  constructor(
    public readonly code: string,
    public readonly detail: Record<string, unknown> = {},
  ) {
    super(code);
    this.name = "ZipError";
  }
}

export interface ZipEntry {
  name: string;
  method: number;
  flags: number;
  crc32: number;
  compressedSize: number;
  size: number;
  /** Offset of the local file header. */
  offset: number;
  /** True when the name is a plain file name (no folder part, no "..", no drive). */
  flat: boolean;
  isDirectory: boolean;
}

const SIG_EOCD = 0x06054b50;
const SIG_ZIP64_LOCATOR = 0x07064b50;
const SIG_ZIP64_EOCD = 0x06064b50;
const SIG_CENTRAL = 0x02014b50;
const SIG_LOCAL = 0x04034b50;
const MAX_CD_BYTES = 512 * 1024 * 1024;
/** Deflate cannot exceed about 1032:1. Anything above is a crafted archive. */
const MAX_RATIO = 1100;
/** Longest entry name accepted (bytes). Real feed names are under 100 (cvelistV5-main/cves/2024/1xxx/CVE-….json). */
const MAX_NAME_BYTES = 1024;
/**
 * Most central directory bytes per declared entry: the 46-byte fixed part, a name of MAX_NAME_BYTES and room for the
 * extra fields real archivers write (zip64, timestamps, Unix and NTFS attributes; under 100 bytes together). Checked
 * before the directory is read into memory, so a one-entry claim cannot allocate 512 MiB.
 */
const MAX_CD_BYTES_PER_ENTRY = 46 + MAX_NAME_BYTES + 1024;
/** Layout check slices: the event loop is given back at least this often (ms), like the engine's 40 ms slices. */
export const ZIP_SLICE_MS = 40;
/** Entries handled between two looks at the clock in the sliced passes. */
const SLICE_STEP = 512;

/** Size class of one archive: entry count and the sum of declared (uncompressed) sizes it may have. */
export interface ZipLimits {
  maxEntries: number;
  maxTotalBytes: number;
}

/**
 * The ceiling every archive is held to, whatever its class: 5 million entries, 64 GiB of declared content. Archives
 * opened without a class (tests, tools) get exactly this.
 */
export const ZIP_HARD_LIMITS: ZipLimits = { maxEntries: 5_000_000, maxTotalBytes: 64 * 1024 ** 3 };

/**
 * Size classes of the feed archives (V-19), each with growth headroom of about four times the largest real archive
 * of its class (measured 2026-12-11):
 * - osv: one ecosystem's all.zip; the largest is npm with about 234 000 entries and roughly 1.5 GB of JSON, so
 *   1 000 000 entries and 8 GiB;
 * - cvelist: the CVE List V5 record archive (the inner zip of the baseline, the outer one and the deltas); about
 *   330 000 entries (records plus year and range folders) and a few GB of JSON today, so 2 000 000 entries (the
 *   importer's own record cap, CVELIST_LIMITS.maxRecords) and 32 GiB;
 * - cwe: cwec_latest.xml.zip holds one XML file of about 30 MB, so 16 entries and 512 MiB.
 */
export const ZIP_FEED_LIMITS = {
  osv: { maxEntries: 1_000_000, maxTotalBytes: 8 * 1024 ** 3 },
  cvelist: { maxEntries: 2_000_000, maxTotalBytes: 32 * 1024 ** 3 },
  cwe: { maxEntries: 16, maxTotalBytes: 512 * 1024 ** 2 },
} as const satisfies Record<string, ZipLimits>;

/** How an archive is opened: its size class (ZIP_HARD_LIMITS by default) and a stop signal for the layout check. */
export interface ZipOpenOptions {
  limits?: ZipLimits;
  signal?: AbortSignal;
  /** Slice length of the layout check (ms); ZIP_SLICE_MS by default. */
  sliceMs?: number;
}

export class ZipReader {
  private fd: number;
  readonly fileSize: number;
  readonly entryCount: number;
  private cd: Buffer;
  private cdOffset: number;

  private constructor(fd: number, fileSize: number, cd: Buffer, cdOffset: number, entryCount: number) {
    this.fd = fd;
    this.fileSize = fileSize;
    this.cd = cd;
    this.cdOffset = cdOffset;
    this.entryCount = entryCount;
  }

  static open(path: string, o: ZipOpenOptions = {}): Promise<ZipReader> {
    return ZipReader.fromFd(openSync(path, "r"), o);
  }

  /**
   * Takes ownership of an open descriptor (closed on error and by close()). The entry count and directory size are
   * checked against the archive's class before anything is allocated (V-19); the layout of every entry is then
   * checked in slices of o.sliceMs with the event loop given back between them (see validateLayout).
   */
  static async fromFd(fd: number, o: ZipOpenOptions = {}): Promise<ZipReader> {
    try {
      const limits = o.limits ?? ZIP_HARD_LIMITS;
      const maxEntries = Math.min(limits.maxEntries, ZIP_HARD_LIMITS.maxEntries);
      const size = fstatSync(fd).size;
      const { cdOffset, cdSize, entries } = readEocd(fd, size);
      if (entries > maxEntries) throw new ZipError("zip.too_many_entries", { entries, max: maxEntries });
      if (cdSize > MAX_CD_BYTES || cdSize > entries * MAX_CD_BYTES_PER_ENTRY + 65_536) throw new ZipError("zip.cd_too_large", { cdSize });
      if (cdSize < entries * 46) throw new ZipError("zip.bad_central_header", { entries, cdSize });
      if (cdOffset + cdSize > size) throw new ZipError("zip.cd_out_of_bounds");
      const cd = Buffer.allocUnsafe(cdSize);
      const clock = { end: -1 };
      // up to 512 MiB of directory: read in 4 MiB pieces inside the slices, not in one blocking read
      await runSliced(
        (function* () {
          for (let off = 0; off < cdSize; off += 4 << 20) {
            readFully(fd, cd.subarray(off, Math.min(cdSize, off + (4 << 20))), cdOffset + off);
            yield;
          }
        })(),
        o,
        clock,
      );
      const z = new ZipReader(fd, size, cd, cdOffset, entries);
      await runSliced(z.validateLayout(Math.min(limits.maxTotalBytes, ZIP_HARD_LIMITS.maxTotalBytes)), o, clock);
      return z;
    } catch (e) {
      closeSync(fd);
      throw e;
    }
  }

  /**
   * Entries matching `keep`, in archive order, collected in slices with the event loop free in between: for callers
   * that walk a whole archive (hundreds of thousands of entries) before reading any of them.
   */
  async collect(keep: (e: ZipEntry) => boolean, o: { signal?: AbortSignal; sliceMs?: number } = {}): Promise<ZipEntry[]> {
    const out: ZipEntry[] = [];
    const entries = this.entries();
    await runSliced(
      (function* () {
        let n = 0;
        for (const e of entries) {
          if (keep(e)) out.push(e);
          if (++n % SLICE_STEP === 0) yield;
        }
      })(),
      o,
    );
    return out;
  }

  /** The open file descriptor: lets the caller hash exactly the file it reads entries from. */
  get descriptor(): number {
    return this.fd;
  }

  close(): void {
    try {
      closeSync(this.fd);
    } catch {
      // already closed
    }
  }

  /** Iterates central directory entries in archive order. */
  *entries(): Generator<ZipEntry> {
    const cd = this.cd;
    let p = 0;
    for (let i = 0; i < this.entryCount; i++) {
      if (p + 46 > cd.length || cd.readUInt32LE(p) !== SIG_CENTRAL) throw new ZipError("zip.bad_central_header", { index: i });
      const flags = cd.readUInt16LE(p + 8);
      const method = cd.readUInt16LE(p + 10);
      const crc32 = cd.readUInt32LE(p + 16);
      let compressedSize = cd.readUInt32LE(p + 20);
      let size = cd.readUInt32LE(p + 24);
      const nameLen = cd.readUInt16LE(p + 28);
      const extraLen = cd.readUInt16LE(p + 30);
      const commentLen = cd.readUInt16LE(p + 32);
      const disk = cd.readUInt16LE(p + 34);
      let offset = cd.readUInt32LE(p + 42);
      const end = p + 46 + nameLen + extraLen + commentLen;
      if (end > cd.length) throw new ZipError("zip.bad_central_header", { index: i });
      const nameBuf = cd.subarray(p + 46, p + 46 + nameLen);
      const name = flags & 0x800 ? nameBuf.toString("utf8") : nameBuf.toString("latin1");
      // zip64 extended information: present fields replace the 0xFFFFFFFF markers, in this order.
      if (size === 0xffffffff || compressedSize === 0xffffffff || offset === 0xffffffff || disk === 0xffff) {
        let q = p + 46 + nameLen;
        const qEnd = q + extraLen;
        let found = false;
        while (q + 4 <= qEnd) {
          const id = cd.readUInt16LE(q);
          const len = cd.readUInt16LE(q + 2);
          if (q + 4 + len > qEnd) break;
          if (id === 0x0001) {
            let r = q + 4;
            const take = (): number => {
              if (r + 8 > q + 4 + len) throw new ZipError("zip.bad_zip64_extra", { index: i });
              const v = cd.readBigUInt64LE(r);
              r += 8;
              if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new ZipError("zip.size_overflow", { index: i });
              return Number(v);
            };
            if (size === 0xffffffff) size = take();
            if (compressedSize === 0xffffffff) compressedSize = take();
            if (offset === 0xffffffff) offset = take();
            found = true;
            break;
          }
          q += 4 + len;
        }
        if (!found && (size === 0xffffffff || compressedSize === 0xffffffff || offset === 0xffffffff)) {
          throw new ZipError("zip.bad_zip64_extra", { index: i });
        }
      }
      if (disk !== 0 && disk !== 0xffff) throw new ZipError("zip.multi_disk");
      p = end;
      const isDirectory = name.endsWith("/");
      yield { name, method, flags, crc32, compressedSize, size, offset, flat: isFlatName(name), isDirectory };
    }
  }

  /**
   * Reads and decompresses one entry into memory. Throws ZipError on anything suspicious:
   * oversized entry, size or CRC mismatch, unsupported method, encryption, out-of-bounds data.
   */
  read(entry: ZipEntry, maxBytes: number = LIMITS.maxEntryBytes): Buffer {
    if (entry.flags & 0x1) throw new ZipError("zip.encrypted", { name: entry.name });
    if (entry.size > maxBytes) throw new ZipError("zip.entry_too_large", { name: entry.name, size: entry.size, maxBytes });
    const head = Buffer.allocUnsafe(30);
    readFully(this.fd, head, entry.offset);
    if (head.readUInt32LE(0) !== SIG_LOCAL) throw new ZipError("zip.bad_local_header", { name: entry.name });
    const dataStart = entry.offset + 30 + head.readUInt16LE(26) + head.readUInt16LE(28);
    const dataEnd = dataStart + entry.compressedSize;
    if (dataEnd > this.cdOffset) throw new ZipError("zip.data_out_of_bounds", { name: entry.name });
    // S-18: the compressed data is bounded before it is allocated. Deflate never grows data by more than a few
    // bytes per 16 KiB block, so compressed > declared + 64 KiB is a lie in the header (a huge allocation from a
    // tiny declared size). Independently, nothing above the hard cap is read into memory.
    if (entry.method !== 0 && entry.method !== 8) throw new ZipError("zip.unsupported_method", { name: entry.name, method: entry.method });
    if (entry.method === 0 && entry.compressedSize !== entry.size) throw new ZipError("zip.size_mismatch", { name: entry.name });
    if (entry.method === 8 && entry.compressedSize > entry.size + DEFLATE_SLACK) throw new ZipError("zip.bad_ratio", { name: entry.name, compressedSize: entry.compressedSize, size: entry.size });
    const cap = Math.max(maxBytes, LIMITS.maxEntryBytes) + DEFLATE_SLACK;
    if (entry.compressedSize > cap) throw new ZipError("zip.entry_too_large", { name: entry.name, size: entry.compressedSize, maxBytes });
    const raw = Buffer.allocUnsafe(entry.compressedSize);
    if (entry.compressedSize > 0) readFully(this.fd, raw, dataStart);
    let out: Buffer;
    if (entry.method === 0) {
      if (entry.compressedSize !== entry.size) throw new ZipError("zip.size_mismatch", { name: entry.name });
      out = raw;
    } else if (entry.method === 8) {
      try {
        // +1 lets us notice output larger than declared instead of silently truncating
        out = inflateRawSync(raw, { maxOutputLength: Math.max(entry.size + 1, 64) });
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        if (/larger than|maxOutputLength|too large|ERR_BUFFER_TOO_LARGE/i.test(msg) || (e as { code?: string }).code === "ERR_BUFFER_TOO_LARGE") {
          throw new ZipError("zip.size_mismatch", { name: entry.name });
        }
        throw new ZipError("zip.inflate_failed", { name: entry.name });
      }
      if (out.length !== entry.size) throw new ZipError("zip.size_mismatch", { name: entry.name, declared: entry.size, actual: out.length });
    } else {
      throw new ZipError("zip.unsupported_method", { name: entry.name, method: entry.method });
    }
    if ((Bun.hash.crc32(out) >>> 0) !== entry.crc32 >>> 0) throw new ZipError("zip.crc_mismatch", { name: entry.name });
    return out;
  }

  /**
   * Streams one entry into a new file (never overwrites: "wx"), in 1 MiB pieces with the event loop given back
   * between them. For an archive inside an archive (CVE List V5 ships a zip in a zip). Output is capped at the
   * declared size and at maxBytes and checked against the CRC-32; returns size and SHA-256 of the written bytes (for
   * a verified re-open). A failure removes the partial file.
   */
  async extractTo(entry: ZipEntry, dest: string, o: { maxBytes: number; signal?: AbortSignal; onProgress?: (done: number, total: number) => void }): Promise<{ bytes: number; sha256: string }> {
    if (entry.flags & 0x1) throw new ZipError("zip.encrypted", { name: entry.name });
    if (entry.size > o.maxBytes) throw new ZipError("zip.entry_too_large", { name: entry.name, size: entry.size, maxBytes: o.maxBytes });
    if (entry.method !== 0 && entry.method !== 8) throw new ZipError("zip.unsupported_method", { name: entry.name, method: entry.method });
    if (entry.method === 0 && entry.compressedSize !== entry.size) throw new ZipError("zip.size_mismatch", { name: entry.name });
    const head = Buffer.allocUnsafe(30);
    readFully(this.fd, head, entry.offset);
    if (head.readUInt32LE(0) !== SIG_LOCAL) throw new ZipError("zip.bad_local_header", { name: entry.name });
    const dataStart = entry.offset + 30 + head.readUInt16LE(26) + head.readUInt16LE(28);
    const dataEnd = dataStart + entry.compressedSize;
    if (dataEnd > this.cdOffset) throw new ZipError("zip.data_out_of_bounds", { name: entry.name });
    const out = openSync(dest, "wx");
    let written = 0;
    let crc = 0;
    const hash = new Bun.CryptoHasher("sha256");
    let failure: unknown = null;
    const take = (b: Buffer) => {
      written += b.length;
      if (written > entry.size) throw new ZipError("zip.size_mismatch", { name: entry.name });
      crc = zlibCrc32(b, crc);
      hash.update(b);
      let off = 0;
      while (off < b.length) off += writeSync(out, b, off, b.length - off);
    };
    const inf = entry.method === 8 ? createInflateRaw({ chunkSize: 1 << 20 }) : null;
    const ended = inf
      ? new Promise<void>((res, rej) => {
          inf.on("data", (b: Buffer) => {
            if (failure) return;
            try {
              take(b);
            } catch (e) {
              failure = e;
              inf.destroy(e as Error);
            }
          });
          inf.once("end", () => res());
          inf.once("error", (e) => rej(failure ?? new ZipError("zip.inflate_failed", { name: entry.name, detail: String(e).slice(0, 100) })));
        })
      : Promise.resolve();
    ended.catch(() => undefined);
    try {
      const buf = Buffer.allocUnsafe(1 << 20);
      let last = Date.now();
      for (let pos = dataStart; pos < dataEnd; ) {
        const n = readSync(this.fd, buf, 0, Math.min(buf.length, dataEnd - pos), pos);
        if (n <= 0) throw new ZipError("zip.truncated");
        pos += n;
        const piece = Buffer.from(buf.subarray(0, n));
        if (inf) {
          await new Promise<void>((res, rej) => inf.write(piece, (e) => (e ? rej(failure ?? e) : res())));
          if (failure) throw failure;
        } else take(piece);
        if (Date.now() - last > 20) {
          o.onProgress?.(pos - dataStart, entry.compressedSize);
          if (o.signal?.aborted) throw new ZipError("zip.aborted");
          await new Promise<void>((r) => setImmediate(r));
          last = Date.now();
        }
      }
      if (inf) {
        inf.end();
        await ended;
        if (failure) throw failure;
      }
      if (written !== entry.size) throw new ZipError("zip.size_mismatch", { name: entry.name, declared: entry.size, actual: written });
      if (crc >>> 0 !== entry.crc32 >>> 0) throw new ZipError("zip.crc_mismatch", { name: entry.name });
      closeSync(out);
      return { bytes: written, sha256: hash.digest("hex") };
    } catch (e) {
      inf?.destroy();
      try {
        closeSync(out);
      } catch {
        // already closed
      }
      try {
        unlinkSync(dest);
      } catch {
        // gone
      }
      if (e instanceof ZipError) throw e;
      throw new ZipError("zip.inflate_failed", { name: entry.name, detail: (e instanceof Error ? e.message : String(e)).slice(0, 100) });
    }
  }

  /**
   * The layout check (V-19), a step generator run in slices by runSliced, so an archive of a million entries never
   * holds the event loop for longer than one slice. Per entry: the name (zip.bad_name: empty, longer than
   * MAX_NAME_BYTES, NUL, absolute, drive letter, a ".." segment; see badName about colons), the data
   * inside the file and before the central directory (zip.data_out_of_bounds), the compression ratio (zip.bad_ratio)
   * and the running sum of declared sizes against the class (zip.total_too_large). Across entries: no two local
   * entries overlap (zip.overlapping_entries, the "overlapping files" bomb) and no name occurs twice
   * (zip.duplicate_name). Memory: three Float64Array of the entry count (offsets, ends, name hashes) and one scratch
   * array for the sliced merge sort; no object per entry.
   */
  private *validateLayout(maxTotalBytes: number): Generator<void, void> {
    const n = this.entryCount;
    const cd = this.cd;
    const starts = new Float64Array(n);
    const ends = new Float64Array(n);
    const hashes = new Float64Array(n);
    let total = 0;
    let ordered = true;
    const e: CentralFields = { method: 0, compressedSize: 0, size: 0, offset: 0, nameStart: 0, nameLen: 0, next: 0 };
    let p = 0;
    for (let i = 0; i < n; i++) {
      p = parseCentral(cd, p, i, e).next;
      const bad = badName(cd, e.nameStart, e.nameLen);
      if (bad) throw new ZipError("zip.bad_name", { index: i, reason: bad });
      const end = e.offset + 30 + e.compressedSize; // lower bound of the real end (names not counted)
      if (e.compressedSize > this.fileSize || end > this.cdOffset) throw new ZipError("zip.data_out_of_bounds", { index: i });
      if (e.size > 0 && e.compressedSize === 0 && e.method !== 0) throw new ZipError("zip.bad_ratio", { index: i });
      if (e.compressedSize > 0 && e.size / e.compressedSize > MAX_RATIO) throw new ZipError("zip.bad_ratio", { index: i });
      total += e.size;
      if (total > maxTotalBytes) throw new ZipError("zip.total_too_large", { max: maxTotalBytes });
      starts[i] = e.offset;
      ends[i] = end;
      // in archive order (every real archiver writes it so) the overlap check needs no sort
      if (i > 0 && ordered && (e.offset <= starts[i - 1]! || e.offset < ends[i - 1]!)) ordered = false;
      hashes[i] = nameHash(cd, e.nameStart, e.nameLen);
      if ((i + 1) % SLICE_STEP === 0) yield;
    }
    if (!ordered) {
      // intervals [start, end) are disjoint exactly when, with starts and ends each sorted, start[k] >= end[k - 1]
      const s = yield* sortSliced(starts);
      const t = yield* sortSliced(ends);
      for (let k = 1; k < n; k++) {
        if (s[k]! < t[k - 1]!) throw new ZipError("zip.overlapping_entries");
        if (k % (SLICE_STEP * 8) === 0) yield;
      }
    }
    // duplicate names: sorted 53-bit hashes, a repeated hash is confirmed on the names themselves (a collision of two
    // different names is not a duplicate)
    const h = yield* sortSliced(hashes);
    const repeated = new Set<number>();
    for (let k = 1; k < n; k++) {
      if (h[k] === h[k - 1]) repeated.add(h[k]!);
      if (k % (SLICE_STEP * 8) === 0) yield;
    }
    if (!repeated.size) return;
    const names = new Set<string>();
    p = 0;
    for (let i = 0; i < n; i++) {
      p = parseCentral(cd, p, i, e).next;
      if (repeated.has(nameHash(cd, e.nameStart, e.nameLen))) {
        const name = cd.toString("latin1", e.nameStart, e.nameStart + e.nameLen);
        if (names.has(name)) throw new ZipError("zip.duplicate_name", { index: i });
        names.add(name);
      }
      if ((i + 1) % SLICE_STEP === 0) yield;
    }
  }
}

/** Fixed fields of one central directory record, filled in place by parseCentral (no object per entry). */
interface CentralFields {
  method: number;
  compressedSize: number;
  size: number;
  offset: number;
  nameStart: number;
  nameLen: number;
  next: number;
}

/** Reads the record at `p` into `out` (zip64 sizes resolved); throws on a broken record. */
function parseCentral(cd: Buffer, p: number, i: number, out: CentralFields): CentralFields {
  if (p + 46 > cd.length || cd.readUInt32LE(p) !== SIG_CENTRAL) throw new ZipError("zip.bad_central_header", { index: i });
  const method = cd.readUInt16LE(p + 10);
  let compressedSize = cd.readUInt32LE(p + 20);
  let size = cd.readUInt32LE(p + 24);
  const nameLen = cd.readUInt16LE(p + 28);
  const extraLen = cd.readUInt16LE(p + 30);
  const commentLen = cd.readUInt16LE(p + 32);
  const disk = cd.readUInt16LE(p + 34);
  let offset = cd.readUInt32LE(p + 42);
  const next = p + 46 + nameLen + extraLen + commentLen;
  if (next > cd.length) throw new ZipError("zip.bad_central_header", { index: i });
  if (size === 0xffffffff || compressedSize === 0xffffffff || offset === 0xffffffff) {
    let q = p + 46 + nameLen;
    const qEnd = q + extraLen;
    let found = false;
    while (q + 4 <= qEnd) {
      const id = cd.readUInt16LE(q);
      const len = cd.readUInt16LE(q + 2);
      if (q + 4 + len > qEnd) break;
      if (id === 0x0001) {
        let r = q + 4;
        const take = (): number => {
          if (r + 8 > q + 4 + len) throw new ZipError("zip.bad_zip64_extra", { index: i });
          const v = cd.readBigUInt64LE(r);
          r += 8;
          if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new ZipError("zip.size_overflow", { index: i });
          return Number(v);
        };
        if (size === 0xffffffff) size = take();
        if (compressedSize === 0xffffffff) compressedSize = take();
        if (offset === 0xffffffff) offset = take();
        found = true;
        break;
      }
      q += 4 + len;
    }
    if (!found) throw new ZipError("zip.bad_zip64_extra", { index: i });
  }
  if (disk !== 0 && disk !== 0xffff) throw new ZipError("zip.multi_disk");
  out.method = method;
  out.compressedSize = compressedSize;
  out.size = size;
  out.offset = offset;
  out.nameStart = p + 46;
  out.nameLen = nameLen;
  out.next = next;
  return out;
}

/**
 * Why an entry name is refused, or null. Checked on the raw bytes as latin1: a UTF-8 sequence never holds a byte
 * below 0x80, so "/", "\", ":", "." and NUL are found exactly whatever the encoding flag says.
 * A colon elsewhere than in a drive letter is allowed: AlmaLinux, Red Hat and Rocky Linux name every record after its
 * advisory ("RHSA-2019:0975.json"). An entry name is never used as a path on disk (extractTo takes its own target).
 */
function badName(b: Buffer, start: number, len: number): string | null {
  if (len === 0) return "empty";
  if (len > MAX_NAME_BYTES) return "long";
  const end = start + len;
  const first = b[start]!;
  if (first === 0x2f || first === 0x5c) return "absolute";
  if (len >= 2 && b[start + 1] === 0x3a && ((first | 0x20) >= 0x61 && (first | 0x20) <= 0x7a)) return "drive";
  let segStart = start;
  for (let i = start; i <= end; i++) {
    const c = i < end ? b[i]! : 0x2f;
    if (c === 0) return "nul";
    if (c === 0x2f || c === 0x5c) {
      if (i - segStart === 2 && b[segStart] === 0x2e && b[segStart + 1] === 0x2e) return "traversal";
      segStart = i + 1;
    }
  }
  return null;
}

/** A 53-bit hash of a name (FNV-1a and a multiplicative hash, 32 and 21 bits), exact as a float64; allocates nothing. */
function nameHash(b: Buffer, start: number, len: number): number {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = start; i < start + len; i++) {
    const c = b[i]!;
    h1 = Math.imul(h1 ^ c, 0x01000193);
    h2 = Math.imul(h2 ^ c, 0x5bd1e995) ^ (h2 >>> 15);
  }
  return (h1 >>> 0) * 0x200000 + ((h2 >>> 0) & 0x1fffff);
}

/**
 * Sorts a Float64Array ascending in steps (a step generator for runSliced): runs of 16 384 sorted natively, then a
 * bottom-up merge that yields every SLICE_STEP * 16 elements. Returns the sorted array (the input or its scratch twin).
 */
function* sortSliced(a: Float64Array): Generator<void, Float64Array> {
  const n = a.length;
  const RUN = 16_384;
  const STEP = SLICE_STEP * 16;
  for (let i = 0; i < n; i += RUN) {
    a.subarray(i, Math.min(n, i + RUN)).sort();
    yield;
  }
  if (n <= RUN) return a;
  let src: Float64Array = a;
  let dst: Float64Array = new Float64Array(n);
  let c = 0;
  for (let w = RUN; w < n; w *= 2) {
    for (let lo = 0; lo < n; lo += 2 * w) {
      const mid = Math.min(lo + w, n);
      const hi = Math.min(lo + 2 * w, n);
      let i = lo;
      let j = mid;
      let k = lo;
      while (k < hi) {
        dst[k++] = j >= hi || (i < mid && src[i]! <= src[j]!) ? src[i++]! : src[j++]!;
        if (++c === STEP) {
          c = 0;
          yield;
        }
      }
    }
    const tmp = src;
    src = dst;
    dst = tmp;
  }
  return src;
}

/**
 * Runs a step generator in slices of about o.sliceMs (ZIP_SLICE_MS) with the event loop given back in between;
 * o.signal stops it between slices (zip.aborted). Passes that follow each other share `clock`, so the last slice of
 * one and the first of the next do not add up to a double slice.
 */
async function runSliced(steps: Generator<void, unknown>, o: { signal?: AbortSignal; sliceMs?: number }, clock: { end: number } = { end: -1 }): Promise<void> {
  const slice = o.sliceMs ?? ZIP_SLICE_MS;
  if (clock.end < 0) clock.end = performance.now() + slice;
  for (;;) {
    const r = steps.next();
    if (r.done) return;
    if (performance.now() >= clock.end) {
      if (o.signal?.aborted) throw new ZipError("zip.aborted");
      // a timer, like the engine's slices: a whole turn of the loop (I/O and setImmediate callbacks) runs in between
      await new Promise<void>((res) => setTimeout(res, 0));
      if (o.signal?.aborted) throw new ZipError("zip.aborted");
      clock.end = performance.now() + slice;
    }
  }
}

function readEocd(fd: number, size: number): { cdOffset: number; cdSize: number; entries: number } {
  if (size < 22) throw new ZipError("zip.not_a_zip");
  const tailLen = Math.min(size, 22 + 0xffff + 20);
  const tail = Buffer.allocUnsafe(tailLen);
  readFully(fd, tail, size - tailLen);
  let pos = -1;
  for (let p = tailLen - 22; p >= 0; p--) {
    if (tail.readUInt32LE(p) === SIG_EOCD && p + 22 + tail.readUInt16LE(p + 20) <= tailLen) {
      pos = p;
      break;
    }
  }
  if (pos < 0) throw new ZipError("zip.not_a_zip");
  const diskNo = tail.readUInt16LE(pos + 4);
  const cdDisk = tail.readUInt16LE(pos + 6);
  let entries = tail.readUInt16LE(pos + 10);
  let cdSize = tail.readUInt32LE(pos + 12);
  let cdOffset = tail.readUInt32LE(pos + 16);
  const needs64 = entries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff || diskNo === 0xffff;
  const loc = pos - 20;
  if (loc >= 0 && tail.readUInt32LE(loc) === SIG_ZIP64_LOCATOR) {
    const z64Off = tail.readBigUInt64LE(loc + 8);
    if (z64Off > BigInt(size - 56)) throw new ZipError("zip.bad_zip64_eocd");
    const rec = Buffer.allocUnsafe(56);
    readFully(fd, rec, Number(z64Off));
    if (rec.readUInt32LE(0) !== SIG_ZIP64_EOCD) throw new ZipError("zip.bad_zip64_eocd");
    const big = (o: number) => {
      const v = rec.readBigUInt64LE(o);
      if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new ZipError("zip.size_overflow");
      return Number(v);
    };
    if (rec.readUInt32LE(16) !== 0 || rec.readUInt32LE(20) !== 0) throw new ZipError("zip.multi_disk");
    entries = big(32);
    cdSize = big(40);
    cdOffset = big(48);
  } else if (needs64) {
    throw new ZipError("zip.bad_zip64_eocd");
  } else if (diskNo !== 0 || cdDisk !== 0) {
    throw new ZipError("zip.multi_disk");
  }
  return { cdOffset, cdSize, entries };
}

function readFully(fd: number, buf: Buffer, position: number): void {
  let off = 0;
  while (off < buf.length) {
    const n = readSync(fd, buf, off, buf.length - off, position + off);
    if (n <= 0) throw new ZipError("zip.truncated");
    off += n;
  }
}

function isFlatName(name: string): boolean {
  if (!name || name.length > 255) return false;
  if (name.includes("/") || name.includes("\\") || name.includes("\0")) return false;
  if (name === "." || name === ".." || /^[A-Za-z]:/.test(name)) return false;
  return true;
}
