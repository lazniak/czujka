import { expect, test } from "bun:test";
import { openDb, getSetting, setSetting, logEvent, schemaVersion } from "../src/core/db.ts";
import { normalizeName, resolveEcosystem, registryLink, advisoryLink } from "../src/core/ecosystems.ts";
import { MIGRATIONS, PUBLIC_TABLES, PRIVATE_TABLES } from "../src/core/schema.ts";

test("schema migrates and every listed table exists", () => {
  const db = openDb({ file: ":memory:" });
  expect(schemaVersion(db)).toBe(Math.max(...MIGRATIONS.map((m) => m.version)));
  const names = new Set(db.query<{ name: string }, []>("SELECT name FROM sqlite_master").all().map((r) => r.name));
  for (const t of [...PUBLIC_TABLES, ...PRIVATE_TABLES]) expect(names.has(t)).toBe(true);
  setSetting(db, "x", { a: 1 });
  expect(getSetting<unknown>(db, "x", null)).toEqual({ a: 1 });
  logEvent(db, "admin", "test.code", { n: 1 });
  expect(db.query("SELECT count(*) c FROM event").get()).toEqual({ c: 1 });
});

test("name normalisation", () => {
  expect(normalizeName("PyPI", "Flask_SQLAlchemy.ext")).toBe("flask-sqlalchemy-ext");
  expect(normalizeName("npm", "@Scope/Pkg")).toBe("@scope/pkg");
  expect(normalizeName("Go", "github.com/Foo/Bar")).toBe("github.com/Foo/Bar");
  expect(resolveEcosystem("pip")?.id).toBe("PyPI");
  expect(resolveEcosystem("Debian:12")?.id).toBe("Debian");
  expect(resolveEcosystem("nope")).toBeNull();
  expect(registryLink("npm", "@scope/pkg")).toBe("https://www.npmjs.com/package/%40scope/pkg");
  expect(advisoryLink("CVE-2021-44228")).toContain("cve.org");
});
