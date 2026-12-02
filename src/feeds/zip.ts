// Streaming-free ZIP reader for feed archives. Reads the central directory, then one entry at a time
// straight from the file (positional reads). Never extracts to disk, never trusts declared sizes:
// output is capped while inflating and checked against the declared size and CRC-32.
// Supports zip64 (more than 65 535 entries, offsets and sizes over 4 GB), methods 0 (stored) and 8 (deflate).

import { closeSync, fstatSync, openSync, readSync } from "node:fs";
import { inflateRawSync } from "node:zlib";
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
const MAX_ENTRIES = 5_000_000;
/** Deflate cannot exceed about 1032:1. Anything above is a crafted archive. */
const MAX_RATIO = 1100;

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

  static open(path: string): ZipReader {
    return ZipReader.fromFd(openSync(path, "r"));
  }

  /** Takes ownership of an open descriptor (closed on error and by close()). */
  static fromFd(fd: number): ZipReader {
    try {
      const size = fstatSync(fd).size;
      const { cdOffset, cdSize, entries } = readEocd(fd, size);
      if (cdSize > MAX_CD_BYTES) throw new ZipError("zip.cd_too_large", { cdSize });
      if (entries > MAX_ENTRIES) throw new ZipError("zip.too_many_entries", { entries });
      if (cdOffset + cdSize > size) throw new ZipError("zip.cd_out_of_bounds");
      const cd = Buffer.allocUnsafe(cdSize);
      readFully(fd, cd, cdOffset);
      const z = new ZipReader(fd, size, cd, cdOffset, entries);
      z.validateLayout();
      return z;
    } catch (e) {
      closeSync(fd);
      throw e;
    }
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

  /** Rejects overlapping entries (the "overlapping files" zip bomb) and absurd compression ratios. */
  private validateLayout(): void {
    const n = this.entryCount;
    const starts = new Float64Array(n);
    const ends = new Float64Array(n);
    let i = 0;
    for (const e of this.entries()) {
      if (e.offset + 30 > this.cdOffset) throw new ZipError("zip.data_out_of_bounds", { name: e.name });
      if (e.compressedSize > this.fileSize) throw new ZipError("zip.data_out_of_bounds", { name: e.name });
      if (e.size > 0 && e.compressedSize === 0 && e.method !== 0) throw new ZipError("zip.bad_ratio", { name: e.name });
      if (e.compressedSize > 0 && e.size / e.compressedSize > MAX_RATIO) throw new ZipError("zip.bad_ratio", { name: e.name });
      starts[i] = e.offset;
      ends[i] = e.offset + 30 + e.compressedSize; // lower bound of the real end (names not counted)
      i++;
    }
    const order = Array.from({ length: i }, (_, k) => k).sort((a, b) => starts[a]! - starts[b]!);
    for (let k = 1; k < order.length; k++) {
      const prev = order[k - 1]!;
      const cur = order[k]!;
      if (starts[cur]! < ends[prev]!) throw new ZipError("zip.overlapping_entries");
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
