// Which scan warnings mean "this result is not the whole project" (S-08). The engine closes the commit gate
// on an incomplete scan: a lockfile that was not read is not a lockfile without malicious packages.

import type { ScanResult } from "../core/types.ts";

/**
 * Warning codes after which a scan is incomplete. Stable list, the panel dictionary has a text for each
 * (scanWarn.<code>). Codes not listed here (lockfile.missing, scan.rules_capped, file.unreadable for a file
 * read only by config rules, scan.reparse_point, scan.link_followed, exclude.*, …) are
 * informational: they never hide a lockfile or manifest. Informational codes added in review round 4:
 * scan.nested_repo (a folder with its own .git inside a skipped folder; since review 5 with its kind as detail:
 * worktree, not read, a linked worktree of this repository; submodule and vendored, their lockfiles read) and
 * manifest.custom_registry (packages from a registry other than the public one; detail: option:host; requirements.txt
 * since round 4, the other files of registries.ts since round 5). Informational codes added in round 5:
 * manifest.dependency_override (Cargo [patch]/[replace], uv override-dependencies; detail: patch:<n>, overrides:<n>),
 * scan.nested_vcs (a .hg or .svn folder next to .git or in a subfolder; detail: hg, svn) and scan.probe_shallow (the
 * deeper probe of vendor/, deps/ … stopped at its entry budget or level limit; detail: depth:<n>). Round 6 (U-19):
 * scan.link_followed (a link or junction to a place inside the root, walked or read there; detail: the real path),
 * scan.reparse_point keeps the links not followed on purpose (a missing target, the root itself, a skipped folder;
 * detail: missing, cycle, skipped).
 */
export const INCOMPLETE_WARNING_CODES: ReadonlySet<string> = new Set([
  /** A lockfile or manifest bigger than the read limit (detail: size in bytes). */
  "file.too_large",
  /**
   * V-04: a deployment configuration (Dockerfile, compose, workflow, nginx, sshd, Terraform, pip settings, a YAML with
   * a Kubernetes workload) too big for the configuration rules (detail: size in bytes). Skipping it hid a rule hit.
   */
  "config.too_large",
  /** A lockfile or manifest the parser could not read (detail: format:reason@line). */
  "manifest.parse_failed",
  /** A lockfile or manifest that could not be opened. */
  "manifest.unreadable",
  /**
   * A lockfile or manifest that is a symbolic link or junction the walk does not follow: to a place outside the root
   * or off the local disks, to nothing, or with the name of a skipped folder (detail: outside, not_local, missing).
   */
  "manifest.link_skipped",
  /**
   * A link, junction or mount point to a folder (or to a file the scan would read) outside the root or off the local
   * disks (U-19; detail: outside, not_local). CI and package managers read through it, the scan does not.
   */
  "scan.link_outside",
  /** More links to folders than the walk follows (U-19; detail: "limit:<n>"). */
  "scan.link_not_followed",
  /**
   * A folder, or a file the scan would read, whose name Windows cannot open (a device name such as CON or AUX, a name
   * ending in a dot or space, a stream; U-19). It is skipped, so what it holds is not known.
   */
  "file.device_name",
  /**
   * Part of the file was not understood: the parser returned entries that were not valid components (detail: count),
   * build.gradle has declarations the simple reader cannot resolve (detail: "declarations:<count>"), dependencies
   * given by a URL or VCS reference without a readable package name, or a pom.xml coordinate built from a property
   * the reader cannot resolve (detail: "unnamed:<count>", T-04, U-13), or local folders and workspace members outside
   * the scanned folder (detail: "outside:<count>"); outside folders are dropped only when a lockfile of the same
   * ecosystem next to or above the manifest lists packages, never for requirements files (pip reads no lockfile).
   */
  "manifest.partial",
  /** requirements.txt "-r" chain deeper than the limit. */
  "manifest.include_too_deep",
  /**
   * requirements.txt "-r" or "-c" that the scanner does not read (U-03): a file missing in the project (detail: its
   * path), outside the scanned folder ("outside"), an absolute or UNC path ("absolute"), a URL ("url") or a path
   * built from an environment variable ("unresolved"). Nothing outside the scanned folder is opened or fetched.
   */
  "manifest.include_missing",
  /** A config rule threw or ran out of its limits on this file (detail: rule id); its findings are unknown (U-26). */
  "rule.crashed",
  /** A known lockfile format the scanner cannot read (bun.lockb without a newer bun.lock, conan.lock; detail: name). */
  "lockfile.unsupported",
  /**
   * A known manifest whose dependencies the scanner cannot read and that no file next to it covers (known.ts, T-03,
   * U-04: setup.py except a bare setup() stub, setup.cfg declaring dependencies, Gemfile, mix.exs, pubspec.yaml,
   * Package.swift, Podfile without a matching lockfile, vcpkg.json, conanfile.*; detail: name), or a pyproject.toml
   * whose dependencies are computed by the build backend (detail: "pyproject.toml:dynamic"), or a conditional
   * manifest with constructs the text reader cannot follow, which no lockfile covers (U-13; detail:
   * "opaque:<count>": a gem name in a variable or loop, eval_gemfile it cannot open, a gemspec it cannot pick, a mix
   * deps list built in code, a Package.swift URL that is not a plain string).
   */
  "manifest.unsupported",
  /**
   * A skipped folder (vendor/, build/, dist/ …) was too big for the name-only probe (detail: "entries:<limit>"), or a
   * workspace or member pattern was not expanded in full (braces, too long, too many folders; detail:
   * "ref:<manifest>", file: its fixed prefix, T-05, U-09).
   */
  "scan.skipped_dir_not_probed",
  /** The walk stopped at the file limit (detail: limit). */
  "scan.limit_files",
  /** Folders below the depth limit were not entered (detail: limit). */
  "scan.limit_depth",
  /** A folder could not be listed. */
  "scan.dir_unreadable",
  /** The scan hit its time limit (detail: "walk" or "unread:<manifests not read>"). */
  "scan.timeout",
  /** Merging the parsed files failed; no components were reported. */
  "scan.merge_failed",
  /** A .gitignore line was skipped (detail: "<line>:<reason>"); a hostile pattern could hide a committed file. */
  "gitignore.invalid",
  /** .gitignore matching ran out of its step budget; later answers are "unknown". */
  "gitignore.too_complex",
  /** Not a warning the scanner returns (an abort throws), listed so callers can treat it the same way. */
  "scan.aborted",
]);

/** True when the scan did not read every lockfile and manifest it should have. */
export function isIncomplete(result: Pick<ScanResult, "warnings"> | null | undefined): boolean {
  if (!result || !Array.isArray(result.warnings)) return true;
  return result.warnings.some((w) => !!w && INCOMPLETE_WARNING_CODES.has(w.code));
}
