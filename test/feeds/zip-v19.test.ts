// V-19: a zip with a million central directory entries. The layout check runs in slices with the event loop free
// in between, the entry count is held to the archive's class before anything is allocated, and the importers' walk
// over the entries (collect) is sliced too. The archives are built here (no network): local headers are zero bytes,
// which the layout check never reads, the central directory and the zip64 end records are real.

import { afterAll, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ZIP_FEED_LIMITS, ZIP_SLICE_MS, ZipError, ZipReader } from "../../src/feeds/zip.ts";
import { loadFactor, maxLoopBlock } from "../timing.ts";

const dir = mkdtempSync(join(tmpdir(), "czujka-zip-v19-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));

const N = 1_000_000;

/**
 * An archive of n empty stored entries named <hex>.json. `shuffle` scatters the local offsets (the central directory
 * is then out of archive order, so the overlap check has to sort); `dupLast` gives the last entry the first one's name.
 */
function bigArchive(file: string, n: number, o: { shuffle?: boolean; dupLast?: boolean } = {}): string {
  const NAME = 13; // 8 hex digits + ".json"
  const REC = 46 + NAME;
  const data = Buffer.alloc(n * 30);
  const cd = Buffer.alloc(n * REC);
  for (let i = 0; i < n; i++) {
    const p = i * REC;
    const slot = o.shuffle ? (i * 7919) % n : i; // 7919 is prime and does not divide n: a permutation
    cd.writeUInt32LE(0x02014b50, p);
    cd.writeUInt16LE(20, p + 4);
    cd.writeUInt16LE(20, p + 6);
    cd.writeUInt16LE(NAME, p + 28);
    cd.writeUInt32LE(slot * 30, p + 42);
    const id = o.dupLast && i === n - 1 ? 0 : i;
    cd.write(`${id.toString(16).padStart(8, "0")}.json`, p + 46, "latin1");
  }
  const cdOffset = data.length;
  const z = Buffer.alloc(56);
  z.writeUInt32LE(0x06064b50, 0);
  z.writeBigUInt64LE(44n, 4);
  z.writeUInt16LE(45, 12);
  z.writeUInt16LE(45, 14);
  z.writeBigUInt64LE(BigInt(n), 24);
  z.writeBigUInt64LE(BigInt(n), 32);
  z.writeBigUInt64LE(BigInt(cd.length), 40);
  z.writeBigUInt64LE(BigInt(cdOffset), 48);
  const loc = Buffer.alloc(20);
  loc.writeUInt32LE(0x07064b50, 0);
  loc.writeBigUInt64LE(BigInt(cdOffset + cd.length), 8);
  loc.writeUInt32LE(1, 16);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0xffff, 8);
  eocd.writeUInt16LE(0xffff, 10);
  eocd.writeUInt32LE(0xffffffff, 12);
  eocd.writeUInt32LE(0xffffffff, 16);
  const path = join(dir, file);
  writeFileSync(path, Buffer.concat([data, cd, z, loc, eocd]));
  return path;
}

const ordered = bigArchive("ordered.zip", N);
const hostile = bigArchive("hostile.zip", N, { shuffle: true, dupLast: true });

/**
 * A blocked loop beyond three slices (scaled for a busy machine) fails. Measured 2026-12-11 on the development
 * workstation: 41 to 69 ms now (one 40 ms slice, the timer turn and GC); the reader before the fix held the loop
 * 325 ms on the ordered archive and 529 ms on the scattered one (which it accepted, duplicate and all).
 */
const limitMs = () => 3 * ZIP_SLICE_MS * loadFactor();
/** maxLoopBlock counts a gap only when a beat follows it: one more turn of the loop after the work. */
const settle = () => new Promise((r) => setTimeout(r, 5));

test("V-19: a million entries are checked in slices: the event loop is never held for long", async () => {
  let z: ZipReader | null = null;
  const t = performance.now();
  const { blockMs, wallGapMs } = await maxLoopBlock(async () => {
    z = await ZipReader.open(ordered, { limits: ZIP_FEED_LIMITS.osv });
    await settle();
  });
  const openMs = performance.now() - t;
  expect(z!.entryCount).toBe(N);
  // the importers' walk over the entries is sliced as well
  let kept = 0;
  const walk = await maxLoopBlock(async () => {
    kept = (await z!.collect((e) => e.name.endsWith(".json"))).length;
    await settle();
  });
  expect(kept).toBe(N);
  z!.close();
  console.log(`V-19 ordered: open ${openMs.toFixed(0)} ms, loop blocked ${blockMs.toFixed(1)} ms (wall ${wallGapMs.toFixed(1)}), collect blocked ${walk.blockMs.toFixed(1)} ms`);
  expect(blockMs).toBeLessThan(limitMs());
  expect(walk.blockMs).toBeLessThan(limitMs());
}, 60_000);

test("V-19: out of order and with a duplicate name at the very end: refused after sliced sorts", async () => {
  let err: unknown = null;
  const { blockMs, wallGapMs } = await maxLoopBlock(async () => {
    try {
      await ZipReader.open(hostile, { limits: ZIP_FEED_LIMITS.osv });
    } catch (e) {
      err = e;
    }
    await settle();
  });
  console.log(`V-19 hostile: loop blocked ${blockMs.toFixed(1)} ms (wall ${wallGapMs.toFixed(1)})`);
  expect(err instanceof ZipError ? err.code : String(err)).toBe("zip.duplicate_name");
  expect(blockMs).toBeLessThan(limitMs());
}, 60_000);

test("V-19: over the class's entry cap: refused before the central directory is read into memory", async () => {
  for (const [limits, max] of [
    [ZIP_FEED_LIMITS.cwe, 16],
    [{ ...ZIP_FEED_LIMITS.osv, maxEntries: N - 1 }, N - 1],
  ] as const) {
    const original = Buffer.allocUnsafe;
    const big: number[] = [];
    Buffer.allocUnsafe = ((n: number) => {
      if (n >= 1_000_000) big.push(n);
      return original(n);
    }) as typeof Buffer.allocUnsafe;
    let err: unknown = null;
    const t = performance.now();
    try {
      await ZipReader.open(ordered, { limits });
    } catch (e) {
      err = e;
    } finally {
      Buffer.allocUnsafe = original;
    }
    expect(err instanceof ZipError ? [err.code, err.detail.entries, err.detail.max] : String(err)).toEqual(["zip.too_many_entries", N, max]);
    expect(big).toEqual([]);
    expect(performance.now() - t).toBeLessThan(50 * loadFactor());
  }
});

test("V-19: the hard cap holds whatever class is passed, and a stop signal ends the check between slices", async () => {
  const huge = { maxEntries: 50_000_000, maxTotalBytes: 1e15 };
  // the class may not lift the hard cap: an archive that claims 5 000 001 entries is refused from its end record
  const claim = Buffer.alloc(22);
  claim.writeUInt32LE(0x06054b50, 0);
  const path = join(dir, "claim.zip");
  const z = Buffer.alloc(56);
  z.writeUInt32LE(0x06064b50, 0);
  z.writeBigUInt64LE(5_000_001n, 24);
  z.writeBigUInt64LE(5_000_001n, 32);
  z.writeBigUInt64LE(5_000_001n * 46n, 40);
  z.writeBigUInt64LE(0n, 48);
  const loc = Buffer.alloc(20);
  loc.writeUInt32LE(0x07064b50, 0);
  loc.writeBigUInt64LE(0n, 8);
  claim.writeUInt16LE(0xffff, 8);
  claim.writeUInt16LE(0xffff, 10);
  claim.writeUInt32LE(0xffffffff, 12);
  claim.writeUInt32LE(0xffffffff, 16);
  writeFileSync(path, Buffer.concat([z, loc, claim]));
  let err: unknown = null;
  try {
    await ZipReader.open(path, { limits: huge });
  } catch (e) {
    err = e;
  }
  expect(err instanceof ZipError ? [err.code, err.detail.max] : String(err)).toEqual(["zip.too_many_entries", 5_000_000]);

  const ac = new AbortController();
  setTimeout(() => ac.abort(), 30);
  err = null;
  try {
    await ZipReader.open(ordered, { limits: ZIP_FEED_LIMITS.osv, signal: ac.signal });
  } catch (e) {
    err = e;
  }
  expect(err instanceof ZipError ? err.code : String(err)).toBe("zip.aborted");
}, 60_000);
