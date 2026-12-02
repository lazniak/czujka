// Remediation commands per ecosystem. Pure functions: importable in Bun tests.
// Names and versions come from public databases, so they are checked against a strict pattern:
// anything that could break out of a shell command gives no command at all (the panel then shows only the text).

const SAFE_NAME = /^[A-Za-z0-9@][A-Za-z0-9@/._+~:-]{0,213}$/;
const SAFE_VERSION = /^[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}$/;

/** @param {string} name @param {string | null | undefined} [version] */
function safe(name, version) {
  if (typeof name !== "string" || !SAFE_NAME.test(name)) return false;
  if (version !== undefined && version !== null && (typeof version !== "string" || !SAFE_VERSION.test(version))) return false;
  return true;
}

/** @param {string} file */
const base = (file) => String(file ?? "").split(/[\\/]/).pop()?.toLowerCase() ?? "";

/**
 * Command that installs the fixed version, or null when there is no safe, sensible one-liner.
 * @param {string} ecosystem
 * @param {string} name
 * @param {string} version target version
 * @param {{ sourceFile?: string, dev?: boolean }} [opts]
 * @returns {string | null}
 */
export function fixCommand(ecosystem, name, version, opts = {}) {
  if (!version || !safe(name, version)) return null;
  const file = base(opts.sourceFile ?? "");
  const dev = !!opts.dev;
  switch (String(ecosystem).toLowerCase()) {
    case "npm":
      if (file === "pnpm-lock.yaml") return `pnpm add ${dev ? "-D " : ""}${name}@${version}`;
      if (file === "yarn.lock") return `yarn add ${dev ? "-D " : ""}${name}@${version}`;
      if (file === "bun.lock" || file === "bun.lockb") return `bun add ${dev ? "-d " : ""}${name}@${version}`;
      return `npm install ${dev ? "--save-dev " : ""}${name}@${version}`;
    case "pypi":
      if (file === "poetry.lock" || file === "pyproject.toml") return `poetry add "${name}>=${version}"`;
      if (file === "uv.lock") return `uv add "${name}>=${version}"`;
      if (file === "pipfile.lock") return `pipenv install "${name}>=${version}"`;
      if (file === "pdm.lock") return `pdm add "${name}>=${version}"`;
      return `pip install -U "${name}>=${version}"`;
    case "crates.io":
      return `cargo update -p ${name} --precise ${version}`;
    case "go":
      return `go get ${name}@${version.startsWith("v") ? version : "v" + version}`;
    case "maven":
      if (!name.includes(":")) return null;
      if (file.endsWith(".gradle") || file.endsWith(".kts") || file === "gradle.lockfile") return null;
      return `mvn versions:use-dep-version -Dincludes=${name} -DdepVersion=${version} -DforceVersion=true`;
    case "nuget":
      return `dotnet add package ${name} --version ${version}`;
    case "packagist":
      return `composer require "${name}:^${version}"`;
    case "rubygems":
      return `bundle update --conservative ${name}`;
    case "hex":
      return `mix deps.update ${name}`;
    case "pub":
      return `dart pub add ${name}:^${version}`;
    default:
      return null;
  }
}

/**
 * Command that removes a package (malicious packages).
 * @param {string} ecosystem
 * @param {string} name
 * @param {{ sourceFile?: string }} [opts]
 * @returns {string | null}
 */
export function removeCommand(ecosystem, name, opts = {}) {
  if (!safe(name)) return null;
  const file = base(opts.sourceFile ?? "");
  switch (String(ecosystem).toLowerCase()) {
    case "npm":
      if (file === "pnpm-lock.yaml") return `pnpm remove ${name}`;
      if (file === "yarn.lock") return `yarn remove ${name}`;
      if (file === "bun.lock" || file === "bun.lockb") return `bun remove ${name}`;
      return `npm uninstall ${name}`;
    case "pypi":
      if (file === "poetry.lock" || file === "pyproject.toml") return `poetry remove ${name}`;
      if (file === "uv.lock") return `uv remove ${name}`;
      return `pip uninstall -y ${name}`;
    case "crates.io":
      return `cargo remove ${name}`;
    case "nuget":
      return `dotnet remove package ${name}`;
    case "packagist":
      return `composer remove ${name}`;
    case "rubygems":
      return `bundle remove ${name}`;
    case "pub":
      return `dart pub remove ${name}`;
    default:
      return null;
  }
}

/**
 * Snippet for an agent's MCP configuration.
 * @param {"stdio" | "http"} transport
 * @param {string} origin e.g. http://127.0.0.1:47650
 */
export function mcpSnippet(transport, origin) {
  const cfg = transport === "http"
    ? { mcpServers: { czujka: { type: "http", url: `${origin}/mcp`, headers: { Authorization: "Bearer ${CZUJKA_TOKEN}" } } } }
    : { mcpServers: { czujka: { command: "czujka", args: ["mcp"] } } };
  return JSON.stringify(cfg, null, 2);
}
