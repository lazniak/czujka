// Table of files the scanner understands, for docs and the panel.

import { PARSERS } from "./parsers/index.ts";

export interface SupportedFile {
  pattern: string;
  ecosystem: string | null;
  kind: "lockfile" | "manifest" | "config";
}

/** Files read only by config rules (areas from src/scan/rules). */
const RULE_FILES: SupportedFile[] = [
  { pattern: "Dockerfile*", ecosystem: null, kind: "config" },
  { pattern: "docker-compose*.yml", ecosystem: null, kind: "config" },
  { pattern: ".github/workflows/*.yml", ecosystem: null, kind: "config" },
  { pattern: ".env*", ecosystem: null, kind: "config" },
  { pattern: "*.pem, *.key, id_rsa", ecosystem: null, kind: "config" },
  { pattern: ".npmrc", ecosystem: null, kind: "config" },
  { pattern: "pip.conf, pip.ini", ecosystem: null, kind: "config" },
  { pattern: "sshd_config", ecosystem: null, kind: "config" },
  { pattern: "nginx.conf, sites-*/**, conf.d/*.conf", ecosystem: null, kind: "config" },
  { pattern: "*.yaml (Kubernetes manifests)", ecosystem: null, kind: "config" },
  { pattern: "*.tf", ecosystem: null, kind: "config" },
  { pattern: "settings.py, *.py, *.js, *.ts, *.go (TLS, CORS, debug)", ecosystem: null, kind: "config" },
];

export function supportedFiles(): SupportedFile[] {
  const out: SupportedFile[] = [];
  const seen = new Set<string>();
  for (const p of PARSERS) {
    const k = `${p.pattern}\u0000${p.ecosystem}`;
    if (seen.has(k)) continue;
    seen.add(k);
    out.push({ pattern: p.pattern, ecosystem: p.ecosystem, kind: p.kind });
  }
  for (const r of RULE_FILES) {
    const k = `${r.pattern}\u0000${r.ecosystem}`;
    if (!seen.has(k)) {
      seen.add(k);
      out.push(r);
    }
  }
  return out;
}
