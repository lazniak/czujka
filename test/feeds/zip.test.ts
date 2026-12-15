import { afterAll, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ZipError, ZipReader } from "../../src/feeds/zip.ts";
import { buildZip } from "./helpers.ts";

const dir = mkdtempSync(join(tmpdir(), "czujka-zip-"));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
let n = 0;
const write = (b: Buffer) => {
  const p = join(dir, `t${n++}.zip`);
  writeFileSync(p, b);
  return p;
};
const code = (fn: () => unknown): string => {
  try {
    fn();
  } catch (e) {
    return e instanceof ZipError ? e.code : `other:${(e as Error).message}`;
  }
  return "no-error";
};
const acode = async (fn: () => Promise<unknown>): Promise<string> => {
  try {
    await fn();
  } catch (e) {
    return e instanceof ZipError ? e.code : `other:${(e as Error).message}`;
  }
  return "no-error";
};

test("reads stored and deflated entries", async () => {
  const big = "x".repeat(10_000) + "end";
  const z = await ZipReader.open(write(buildZip([{ name: "a.json", data: '{"id":"A"}', method: 0 }, { name: "b.json", data: big, method: 8 }])));
  const es = [...z.entries()];
  expect(es.map((e) => e.name)).toEqual(["a.json", "b.json"]);
  expect(z.read(es[0]!).toString()).toBe('{"id":"A"}');
  expect(z.read(es[1]!).toString()).toBe(big);
  expect(es.every((e) => e.flat)).toBe(true);
  z.close();
});

test("names with a folder are flagged, not trusted", async () => {
  const z = await ZipReader.open(write(buildZip([{ name: "dir/x.json", data: "{}" }, { name: "a\\b.json", data: "{}" }, { name: "dir/", data: "" }, { name: "x.json", data: "{}" }])));
  const es = [...z.entries()];
  expect(es.map((e) => e.flat)).toEqual([false, false, false, true]);
  expect(es[2]!.isDirectory).toBe(true);
  z.close();
});

test("V-19: a traversal, absolute, drive, NUL, empty or overlong name refuses the whole archive", async () => {
  const cases: Array<[string, string]> = [
    ["../evil.json", "traversal"],
    ["a/../../evil.json", "traversal"],
    ["a\\..\\evil.json", "traversal"],
    ["/etc/x.json", "absolute"],
    ["\\x.json", "absolute"],
    ["C:x.json", "drive"],
    ["c:/x.json", "drive"],
    ["a\0.json", "nul"],
    ["", "empty"],
    ["n".repeat(1025), "long"],
  ];
  for (const [name, reason] of cases) {
    let err: unknown = null;
    try {
      await ZipReader.open(write(buildZip([{ name: "ok.json", data: "{}" }, { name, data: "{}" }])));
    } catch (e) {
      err = e;
    }
    expect(err instanceof ZipError ? `${err.code}:${err.detail.reason}` : String(err)).toBe(`zip.bad_name:${reason}`);
  }
  // dots that are not a ".." segment are fine, and so is the colon of a Linux advisory id
  const ok = await ZipReader.open(write(buildZip([{ name: "a..b.json", data: "{}" }, { name: "..a/b.json", data: "{}" }, { name: "x.json", data: "{}" }, { name: "RHSA-2019:0975.json", data: "{}" }])));
  expect(ok.entryCount).toBe(4);
  ok.close();
});

test("V-19: a name that occurs twice is refused, also out of archive order", async () => {
  expect(await acode(() => ZipReader.open(write(buildZip([{ name: "a.json", data: "1" }, { name: "b.json", data: "2" }, { name: "a.json", data: "3" }]))))).toBe("zip.duplicate_name");
  // same name in another case is a different entry (never extracted to a file system)
  const z = await ZipReader.open(write(buildZip([{ name: "a.json", data: "1" }, { name: "A.json", data: "2" }])));
  expect(z.entryCount).toBe(2);
  z.close();
});

test("V-19: declared sizes summed over the archive are held to its class", async () => {
  const zipFile = write(buildZip([{ name: "a.json", data: "x".repeat(600) }, { name: "b.json", data: "y".repeat(600) }]));
  expect(await acode(() => ZipReader.open(zipFile, { limits: { maxEntries: 10, maxTotalBytes: 1000 } }))).toBe("zip.total_too_large");
  const z = await ZipReader.open(zipFile, { limits: { maxEntries: 10, maxTotalBytes: 1200 } });
  z.close();
  // the entry count is checked against the class before the central directory is read
  expect(await acode(() => ZipReader.open(zipFile, { limits: { maxEntries: 1, maxTotalBytes: 1e9 } }))).toBe("zip.too_many_entries");
});

test("V-19: entries out of archive order are checked for overlap after a sort", async () => {
  // central directory lists b before a (both real and disjoint): accepted
  const good = buildZip([{ name: "a.json", data: "aaaa", method: 0 }, { name: "b.json", data: "bbbb", method: 0 }]);
  const cdStart = good.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]));
  const second = good.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]), cdStart + 4);
  const swapped = Buffer.concat([good.subarray(0, cdStart), good.subarray(second, good.length - 22), good.subarray(cdStart, second), good.subarray(good.length - 22)]);
  const z = await ZipReader.open(write(swapped));
  expect([...z.entries()].map((e) => e.name)).toEqual(["b.json", "a.json"]);
  expect(z.read([...z.entries()][1]!).toString()).toBe("aaaa");
  z.close();
});

test("zip64 records (forced) are read", async () => {
  const z = await ZipReader.open(write(buildZip([{ name: "a.json", data: "hello" }, { name: "b.json", data: "world", method: 0 }], { zip64: true })));
  expect(z.entryCount).toBe(2);
  const es = [...z.entries()];
  expect(z.read(es[0]!).toString()).toBe("hello");
  expect(z.read(es[1]!).toString()).toBe("world");
  z.close();
});

test("more than 65 535 entries (zip64 end record)", async () => {
  const entries = Array.from({ length: 70_000 }, (_, i) => ({ name: `${i}.json`, data: String(i), method: 0 as const }));
  const z = await ZipReader.open(write(buildZip(entries)));
  expect(z.entryCount).toBe(70_000);
  let count = 0;
  let last = "";
  for (const e of z.entries()) {
    count++;
    last = e.name;
  }
  expect(count).toBe(70_000);
  expect(last).toBe("69999.json");
  const e = [...z.entries()][69_999]!;
  expect(z.read(e).toString()).toBe("69999");
  z.close();
});

test("declared size smaller than real data is refused (bomb guard)", async () => {
  const z = await ZipReader.open(write(buildZip([{ name: "a.json", data: "y".repeat(5000), fakeSize: 10 }])));
  expect(code(() => z.read([...z.entries()][0]!))).toBe("zip.size_mismatch");
  z.close();
});

test("declared size larger than real data is refused", async () => {
  const z = await ZipReader.open(write(buildZip([{ name: "a.json", data: "short", fakeSize: 50 }])));
  expect(code(() => z.read([...z.entries()][0]!))).toBe("zip.size_mismatch");
  z.close();
});

test("CRC mismatch is refused", async () => {
  const z = await ZipReader.open(write(buildZip([{ name: "a.json", data: "hello", fakeCrc: 1234 }])));
  expect(code(() => z.read([...z.entries()][0]!))).toBe("zip.crc_mismatch");
  z.close();
});

test("entry above the size cap is refused before inflating", async () => {
  const z = await ZipReader.open(write(buildZip([{ name: "a.json", data: "z".repeat(2000) }])));
  expect(code(() => z.read([...z.entries()][0]!, 1000))).toBe("zip.entry_too_large");
  z.close();
});

test("absurd compression ratio is refused at open", async () => {
  // 5 MB of zeros deflates to ~5 kB (ratio ~1000, the deflate maximum). Claim far more.
  const data = new Uint8Array(5_000_000);
  expect(await acode(() => ZipReader.open(write(buildZip([{ name: "a.json", data, fakeSize: 4_000_000_000 }]))))).toBe("zip.bad_ratio");
});

test("overlapping entries are refused", async () => {
  const good = buildZip([{ name: "a.json", data: "aaaa", method: 0 }, { name: "b.json", data: "bbbb", method: 0 }]);
  // Point the second central entry at the first local header.
  const cdStart = good.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]));
  const second = good.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]), cdStart + 4);
  good.writeUInt32LE(0, second + 42);
  expect(await acode(() => ZipReader.open(write(good)))).toBe("zip.overlapping_entries");
});

test("garbage and truncated files are refused", async () => {
  expect(await acode(() => ZipReader.open(write(Buffer.from("not a zip at all, sorry........"))))).toBe("zip.not_a_zip");
  const good = buildZip([{ name: "a.json", data: "hello world" }]);
  expect(await acode(() => ZipReader.open(write(good.subarray(0, good.length - 10))))).toBe("zip.not_a_zip");
  const cut = Buffer.concat([good.subarray(0, 10), good.subarray(good.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02])))]);
  const c = await acode(async () => {
    const z = await ZipReader.open(write(cut));
    z.read([...z.entries()][0]!);
  });
  expect(c.startsWith("zip.")).toBe(true);
});

test("unsupported method and encryption are refused", async () => {
  const b = buildZip([{ name: "a.json", data: "hello", method: 0 }]);
  const cd = b.indexOf(Buffer.from([0x50, 0x4b, 0x01, 0x02]));
  const m = Buffer.from(b);
  m.writeUInt16LE(12, cd + 10); // bzip2
  const z = await ZipReader.open(write(m));
  expect(code(() => z.read([...z.entries()][0]!))).toBe("zip.unsupported_method");
  z.close();
  const enc = Buffer.from(b);
  enc.writeUInt16LE(0x801, cd + 8);
  const z2 = await ZipReader.open(write(enc));
  expect(code(() => z2.read([...z2.entries()][0]!))).toBe("zip.encrypted");
  z2.close();
});

test("S-18: compressed data far above the declared size is refused before it is read into memory", async () => {
  const { randomBytes } = require("node:crypto") as typeof import("node:crypto");
  // 300 kB of random bytes do not compress: the compressed size stays ~300 kB while the header claims 10 bytes.
  const z = await ZipReader.open(write(buildZip([{ name: "a.json", data: randomBytes(300_000), method: 8, fakeSize: 10 }])));
  const e = [...z.entries()][0]!;
  expect(e.compressedSize).toBeGreaterThan(e.size + 64 * 1024);
  const original = Buffer.allocUnsafe;
  const big: number[] = [];
  Buffer.allocUnsafe = ((n: number) => {
    if (n >= 100_000) big.push(n);
    return original(n);
  }) as typeof Buffer.allocUnsafe;
  try {
    expect(code(() => z.read(e))).toBe("zip.bad_ratio");
  } finally {
    Buffer.allocUnsafe = original;
  }
  expect(big).toEqual([]);
  z.close();
});

test("S-18: a stored entry whose sizes differ is refused before allocation", async () => {
  const z = await ZipReader.open(write(buildZip([{ name: "a.json", data: "x".repeat(200_000), method: 0, fakeSize: 10 }])));
  const original = Buffer.allocUnsafe;
  const big: number[] = [];
  Buffer.allocUnsafe = ((n: number) => {
    if (n >= 100_000) big.push(n);
    return original(n);
  }) as typeof Buffer.allocUnsafe;
  try {
    expect(code(() => z.read([...z.entries()][0]!))).toBe("zip.size_mismatch");
  } finally {
    Buffer.allocUnsafe = original;
  }
  expect(big).toEqual([]);
  z.close();
});
