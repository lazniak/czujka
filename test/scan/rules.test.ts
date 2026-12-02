import { describe, expect, test } from "bun:test";
import type { ConfigHit } from "../../src/core/types.ts";
import { ruleInfos, runRules, wantsFile, type RuleContext } from "../../src/scan/rules/index.ts";

// ---------------------------------------------------------------- planted fake secrets
// Built at run time from a fixed-seed generator, so this file contains no token-shaped literals.

function gen(n: number, alphabet: string, seed: number): string {
  let s = seed >>> 0;
  let out = "";
  for (let i = 0; i < n; i++) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    out += alphabet[(s >>> 8) % alphabet.length];
  }
  return out;
}
const ALNUM = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789";
const UPNUM = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const ALPHA = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz";
const HEX = "0123456789abcdef";
const B64 = ALNUM + "+/";

const SECRET = {
  aws: "AK" + "IA" + gen(16, UPNUM, 1),
  awsSecret: gen(40, B64, 2),
  github: "gh" + "p_" + gen(36, ALNUM, 3),
  githubPat: "github" + "_pat_" + gen(60, ALNUM, 4),
  gitlab: "gl" + "pat-" + gen(20, ALNUM, 5),
  slack: "xo" + "xb-" + gen(12, "0123456789", 6) + "-" + gen(24, ALNUM, 7),
  slackHook: "https://hooks.slack" + ".com/services/T" + gen(9, UPNUM, 8) + "/B" + gen(9, UPNUM, 9) + "/" + gen(24, ALNUM, 10),
  stripe: "sk" + "_live_" + gen(24, ALNUM, 11),
  google: "AI" + "za" + gen(35, ALNUM, 12),
  openai: "sk-" + "proj-" + gen(48, ALNUM, 13),
  anthropic: "sk-" + "ant-api03-" + gen(48, ALNUM, 14),
  npm: "np" + "m_" + gen(36, ALNUM, 15),
  pypi: "pypi-" + "AgEIcHlwaS5vcmc" + gen(64, ALNUM, 16),
  twilio: "S" + "K" + gen(32, HEX, 17),
  sendgrid: "S" + "G." + gen(22, ALNUM, 18) + "." + gen(43, ALNUM, 19),
  azure: "Account" + "Key=" + gen(86, ALNUM, 20) + "==",
  telegram: "512345678:" + "AA" + gen(33, ALNUM, 21),
  huggingface: "h" + "f_" + gen(34, ALPHA, 22),
  pemBody: gen(64, B64, 23),
  password: gen(18, ALNUM, 24),
  urlPassword: gen(16, ALNUM, 25),
  npmrcToken: gen(36, ALNUM, 26),
  tfSecret: gen(40, ALNUM, 27),
  djangoKey: gen(40, ALNUM, 28),
};
const PEM = (kind: string, body: string): string => `-----BEGIN ${kind}PRIVATE KEY-----\n${body}\n-----END ${kind}PRIVATE KEY-----\n`;
const SHA = "b4ffde65f46336ab88eb53be808477a3936bae11";

// ---------------------------------------------------------------- fixtures

const DF = "Dockerfile";
const DC = "docker-compose.yml";
const WF = ".github/workflows/ci.yml";
const K8S = "k8s/deploy.yaml";
const TF = "infra/main.tf";
const SSHD = "etc/ssh/sshd_config";
const NGX = "etc/nginx/nginx.conf";

const svc = (body: string): string => `services:\n  app:\n    image: app:1.2.3\n${body}`;

const wf = (steps: string, extra = "permissions:\n  contents: read\n"): string =>
  `name: ci\non: [push]\n${extra}jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n${steps}`;

const deploy = (container: string, podExtra = ""): string =>
  `apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  template:\n    spec:\n${podExtra}      containers:\n        - name: web\n${container}`;
const LIMITS = "          resources:\n            limits:\n              memory: 256Mi\n";
const IMG = "          image: nginx:1.27\n";

const sg = (from: number, to: number, proto: string, cidr: string): string =>
  `resource "aws_security_group" "web" {\n  name = "web"\n  ingress {\n    from_port   = ${from}\n    to_port     = ${to}\n    protocol    = "${proto}"\n    cidr_blocks = ["${cidr}"]\n  }\n}\n`;

interface Case {
  rule: string;
  file: string;
  content: string;
  expect: "hit" | "miss";
  /** Expected line of the first hit of this rule (null = file-level). */
  line?: number | null;
  params?: Record<string, string | number>;
  ctx?: RuleContext;
}

const ignored = (v: boolean | null): RuleContext => ({ isGitIgnored: () => v });

const CASES: Case[] = [
  // ---------------------------------------------------------------- docker
  { rule: "docker.user_root", file: DF, content: "FROM node:20.11\nUSER root\nCMD [\"node\"]\n", expect: "hit", line: 2 },
  { rule: "docker.user_root", file: "build/app.dockerfile", content: "FROM node:20.11 AS base\nUSER 0:0\nFROM base\nCMD x\n", expect: "hit", line: 2 },
  { rule: "docker.user_root", file: DF, content: "FROM node:20.11\nUSER root\nRUN apt-get update\nUSER node\n", expect: "miss" },
  { rule: "docker.no_user", file: DF, content: "# syntax=docker/dockerfile:1\nFROM node:20.11\nCMD x\n", expect: "hit", line: 2 },
  { rule: "docker.no_user", file: DF, content: "FROM gcr.io/distroless/static:nonroot\nCOPY app /app\n", expect: "miss" },
  { rule: "docker.no_user", file: "Containerfile", content: "FROM node:20.11\nUSER node\n", expect: "miss" },
  { rule: "docker.from_latest", file: DF, content: "FROM ubuntu:latest\nUSER app\n", expect: "hit", line: 1, params: { image: "ubuntu:latest" } },
  { rule: "docker.from_latest", file: DF, content: "FROM ubuntu:24.04\n", expect: "miss" },
  { rule: "docker.from_untagged", file: DF, content: "FROM --platform=linux/amd64 ubuntu AS base\n", expect: "hit", params: { image: "ubuntu" } },
  { rule: "docker.from_untagged", file: DF, content: "FROM golang:1.22 AS build\nRUN go build\nFROM build\nFROM scratch\nFROM $BASE\nFROM node@sha256:" + "a".repeat(64) + "\n", expect: "miss" },
  { rule: "docker.add_url", file: DF, content: "FROM a:1\nADD https://downloads.example.net/tool.tgz /opt/\n", expect: "hit", line: 2, params: { host: "downloads.example.net" } },
  { rule: "docker.add_url", file: DF, content: "FROM a:1\nADD --checksum=sha256:abc https://x.example.net/t.tgz /opt/\nADD local.tgz /opt/\n", expect: "miss" },
  { rule: "docker.curl_pipe_shell", file: DF, content: "FROM a:1\nRUN curl -fsSL https://get.example.net/install.sh | sh\n", expect: "hit", line: 2 },
  { rule: "docker.curl_pipe_shell", file: DF, content: "FROM a:1\nRUN apt-get update && \\\n    curl -fsSL https://x.example.net/i.sh \\\n    | sudo -E bash -\n", expect: "hit", line: 2 },
  { rule: "docker.curl_pipe_shell", file: DF, content: "# escape=`\nFROM a:1\nRUN curl -fsSL https://x.example.net/i.sh `\n    | bash\n", expect: "hit", line: 3 },
  { rule: "docker.curl_pipe_shell", file: DF, content: "FROM a:1\nRUN curl -fsSLo i.sh https://x.example.net/i.sh && sha256sum -c i.sha && sh i.sh\n", expect: "miss" },
  { rule: "docker.secret_env", file: DF, content: `FROM a:1\nENV APP_ENV=prod DB_PASSWORD=${SECRET.password}\n`, expect: "hit", line: 2, params: { instruction: "ENV", variable: "DB_PASSWORD" } },
  { rule: "docker.secret_env", file: DF, content: `FROM a:1\nENV API_TOKEN ${SECRET.password}\n`, expect: "hit", params: { instruction: "ENV", variable: "API_TOKEN" } },
  { rule: "docker.secret_env", file: DF, content: "FROM a:1\nARG NPM_TOKEN\nENV DB_PASSWORD_FILE=/run/secrets/db PASSWORD=${PASSWORD} TOKEN=changeme\n", expect: "miss" },
  { rule: "docker.apt_no_recommends", file: DF, content: "FROM debian:12\nRUN apt-get update && apt-get install -y curl\n", expect: "hit", line: 2 },
  { rule: "docker.apt_no_recommends", file: DF, content: "FROM debian:12\nRUN apt-get update && apt-get install -y --no-install-recommends curl\n", expect: "miss" },
  { rule: "docker.sudo", file: DF, content: "FROM a:1\nRUN sudo make install\n", expect: "hit", line: 2 },
  { rule: "docker.sudo", file: DF, content: "FROM a:1\nRUN make install # pseudo\n", expect: "miss" },
  { rule: "docker.no_healthcheck", file: DF, content: "FROM a:1\nCMD x\n", expect: "hit", line: null },
  { rule: "docker.no_healthcheck", file: DF, content: "FROM a:1\nHEALTHCHECK CMD curl -f http://localhost/ || exit 1\n", expect: "miss" },
  { rule: "docker.chmod_777", file: DF, content: "FROM a:1\nRUN chmod -R 777 /app\n", expect: "hit", line: 2 },
  { rule: "docker.chmod_777", file: DF, content: "FROM a:1\nCOPY --chmod=777 run.sh /run.sh\n", expect: "hit", line: 2 },
  { rule: "docker.chmod_777", file: DF, content: "FROM a:1\nRUN chmod 755 /app && chmod 0777x /y\n", expect: "miss" },
  { rule: "docker.copy_sensitive", file: DF, content: "FROM a:1\nCOPY .env /app/.env\n", expect: "hit", params: { file: ".env" } },
  { rule: "docker.copy_sensitive", file: DF, content: "FROM a:1\nCOPY .env.example /app/\nCOPY --from=build /root/.npmrc /x\n", expect: "miss" },
  { rule: "docker.expose_ssh", file: DF, content: "FROM a:1\nEXPOSE 80 22/tcp\n", expect: "hit", line: 2 },
  { rule: "docker.expose_ssh", file: DF, content: "FROM a:1\nEXPOSE 8080 443\n", expect: "miss" },

  // ---------------------------------------------------------------- compose
  { rule: "compose.privileged", file: DC, content: svc("    privileged: true\n"), expect: "hit", line: 4 },
  { rule: "compose.privileged", file: DC, content: svc("    privileged: false\n"), expect: "miss" },
  { rule: "compose.privileged", file: "config/app.yml", content: svc("    privileged: true\n"), expect: "miss" },
  { rule: "compose.network_host", file: "compose.yaml", content: svc("    network_mode: host\n"), expect: "hit", line: 4 },
  { rule: "compose.network_host", file: DC, content: svc("    network_mode: bridge\n"), expect: "miss" },
  { rule: "compose.pid_host", file: DC, content: svc('    pid: "host"\n'), expect: "hit" },
  { rule: "compose.pid_host", file: DC, content: svc("    pid: service:db\n"), expect: "miss" },
  { rule: "compose.ipc_host", file: DC, content: svc("    ipc: host\n"), expect: "hit" },
  { rule: "compose.ipc_host", file: DC, content: svc("    ipc: shareable\n"), expect: "miss" },
  { rule: "compose.docker_sock", file: DC, content: svc("    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n"), expect: "hit", line: 5 },
  { rule: "compose.docker_sock", file: DC, content: svc("    volumes:\n      - ./data:/data\n    command: echo docker.sock\n"), expect: "miss" },
  { rule: "compose.host_root_mount", file: DC, content: svc("    volumes:\n      - /:/host:ro\n"), expect: "hit", params: { path: "/" } },
  { rule: "compose.host_root_mount", file: DC, content: svc("    volumes:\n      - type: bind\n        source: /etc/\n        target: /h\n"), expect: "hit", params: { path: "/etc" } },
  { rule: "compose.host_root_mount", file: DC, content: svc("    volumes:\n      - /srv/app:/app\n"), expect: "miss" },
  { rule: "compose.db_port_public", file: DC, content: svc('    ports:\n      - "8080:80"\n      - "5432:5432"\n'), expect: "hit", line: 6, params: { port: 5432 } },
  { rule: "compose.db_port_public", file: DC, content: svc('    ports: ["6379:6379"]\n'), expect: "hit", params: { port: 6379 } },
  { rule: "compose.db_port_public", file: DC, content: svc("    ports:\n      - target: 3306\n        published: 3306\n"), expect: "hit", line: 5, params: { port: 3306 } },
  { rule: "compose.db_port_public", file: DC, content: svc('    ports:\n      - "127.0.0.1:5432:5432"\n      - "8080:80"\n      - target: 27017\n        host_ip: 127.0.0.1\n'), expect: "miss" },
  { rule: "compose.weak_db_password", file: DC, content: svc("    environment:\n      - POSTGRES_PASSWORD=postgres\n"), expect: "hit", line: 5, params: { variable: "POSTGRES_PASSWORD" } },
  { rule: "compose.weak_db_password", file: DC, content: svc('    environment:\n      MYSQL_ROOT_PASSWORD: "example"\n'), expect: "hit", params: { variable: "MYSQL_ROOT_PASSWORD" } },
  { rule: "compose.weak_db_password", file: DC, content: svc(`    environment:\n      POSTGRES_PASSWORD: \${PG_PASS}\n      MYSQL_PASSWORD: ${SECRET.password}\n`), expect: "miss" },
  { rule: "compose.db_no_auth", file: DC, content: svc("    environment:\n      POSTGRES_HOST_AUTH_METHOD: trust\n"), expect: "hit" },
  { rule: "compose.db_no_auth", file: DC, content: svc("    environment:\n      - MYSQL_ALLOW_EMPTY_PASSWORD=yes\n"), expect: "hit", params: { variable: "MYSQL_ALLOW_EMPTY_PASSWORD" } },
  { rule: "compose.db_no_auth", file: DC, content: svc("    environment:\n      POSTGRES_HOST_AUTH_METHOD: scram-sha-256\n"), expect: "miss" },
  { rule: "compose.cap_add", file: DC, content: svc("    cap_add:\n      - SYS_ADMIN\n"), expect: "hit", line: 5, params: { capability: "SYS_ADMIN" } },
  { rule: "compose.cap_add", file: DC, content: svc("    cap_add: [ALL]\n"), expect: "hit", params: { capability: "ALL" } },
  { rule: "compose.cap_add", file: DC, content: svc("    cap_add:\n      - NET_BIND_SERVICE\n"), expect: "miss" },
  { rule: "compose.security_opt_unconfined", file: DC, content: svc("    security_opt:\n      - seccomp:unconfined\n"), expect: "hit", line: 5 },
  { rule: "compose.security_opt_unconfined", file: DC, content: svc("    security_opt:\n      - no-new-privileges:true\n"), expect: "miss" },
  { rule: "compose.image_unpinned", file: DC, content: "services:\n  web:\n    image: nginx\n  db:\n    image: postgres:latest\n", expect: "hit", line: 3, params: { image: "nginx", reason: "untagged" } },
  { rule: "compose.image_unpinned", file: DC, content: "services:\n  web:\n    image: nginx:1.27\n  app:\n    image: ${REGISTRY}/app\n", expect: "miss" },

  // ---------------------------------------------------------------- actions
  { rule: "actions.unpinned_action", file: WF, content: wf("      - uses: some-org/deploy-action@v3\n"), expect: "hit", line: 9, params: { action: "some-org/deploy-action", ref: "v3" } },
  { rule: "actions.unpinned_action", file: WF, content: wf(`      - uses: some-org/deploy-action@${SHA}\n      - uses: ./.github/actions/local\n      - uses: docker://alpine:3.20\n      - uses: actions/setup-node@v4\n`), expect: "miss" },
  { rule: "actions.unpinned_first_party", file: WF, content: wf("      - name: node\n        uses: actions/setup-node@v4\n"), expect: "hit", line: 10, params: { action: "actions/setup-node", ref: "v4" } },
  { rule: "actions.unpinned_first_party", file: WF, content: wf(`      - uses: actions/setup-node@${SHA} # v4\n`), expect: "miss" },
  {
    rule: "actions.pr_target_checkout", file: ".github/workflows/pr.yaml", expect: "hit", line: 11,
    content: "on:\n  pull_request_target:\n    types: [opened]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - name: checkout\n        uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: npm test\n",
  },
  {
    rule: "actions.pr_target_checkout", file: ".github/workflows/pr.yaml", expect: "miss",
    content: "on: [pull_request]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n",
  },
  {
    rule: "actions.pr_target_checkout", file: ".github/workflows/label.yml", expect: "miss",
    content: "on: pull_request_target\njobs:\n  label:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/labeler@v5\n",
  },
  { rule: "actions.permissions_write_all", file: WF, content: wf("      - run: make\n", "permissions: write-all\n"), expect: "hit", line: 3 },
  { rule: "actions.permissions_write_all", file: WF, content: wf("      - run: make\n", "permissions: read-all\n"), expect: "miss" },
  { rule: "actions.no_permissions", file: WF, content: wf("      - run: make\n", ""), expect: "hit", line: null },
  { rule: "actions.no_permissions", file: WF, content: "on: push\njobs:\n  a:\n    permissions:\n      contents: read\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n", expect: "miss" },
  { rule: "actions.script_injection", file: WF, content: wf('      - run: echo "${{ github.event.issue.title }}"\n'), expect: "hit", line: 9, params: { expression: "github.event.issue.title" } },
  { rule: "actions.script_injection", file: WF, content: wf('      - name: branch\n        run: |\n          echo "start"\n          git push origin ${{ github.head_ref }}\n'), expect: "hit", line: 12, params: { expression: "github.head_ref" } },
  { rule: "actions.script_injection", file: WF, content: wf("      - uses: actions/github-script@v7\n        with:\n          script: console.log('${{ github.event.pull_request.body }}')\n"), expect: "hit" },
  { rule: "actions.script_injection", file: WF, content: wf('      - env:\n          TITLE: ${{ github.event.issue.title }}\n        run: echo "$TITLE ${{ github.sha }} ${{ github.event.issue.number }}"\n'), expect: "miss" },
  { rule: "actions.self_hosted_runner", file: WF, content: "on: push\njobs:\n  a:\n    runs-on: [self-hosted, linux]\n    steps:\n      - run: make\n", expect: "hit", line: 4 },
  { rule: "actions.self_hosted_runner", file: WF, content: "on: push\njobs:\n  a:\n    runs-on:\n      - self-hosted\n      - gpu\n", expect: "hit", line: 4 },
  { rule: "actions.self_hosted_runner", file: WF, content: wf("      - run: make\n"), expect: "miss" },
  { rule: "actions.secrets_inherit", file: WF, content: "on: push\njobs:\n  call:\n    uses: org/repo/.github/workflows/deploy.yml@main\n    secrets: inherit\n", expect: "hit", line: 5 },
  { rule: "actions.secrets_inherit", file: WF, content: "on: push\njobs:\n  call:\n    uses: ./.github/workflows/deploy.yml\n    secrets:\n      token: ${{ secrets.DEPLOY_TOKEN }}\n", expect: "miss" },
  { rule: "actions.unsecure_commands", file: WF, content: wf("      - run: make\n        env:\n          ACTIONS_ALLOW_UNSECURE_COMMANDS: true\n"), expect: "hit", line: 11 },
  { rule: "actions.unsecure_commands", file: WF, content: wf("      - run: make\n        env:\n          ACTIONS_ALLOW_UNSECURE_COMMANDS: false\n"), expect: "miss" },
  { rule: "actions.checkout_persist_credentials", file: WF, content: wf("      - uses: actions/checkout@v4\n      - run: make\n"), expect: "hit", line: 9 },
  { rule: "actions.checkout_persist_credentials", file: WF, content: wf(`      - uses: actions/checkout@${SHA}\n        with:\n          persist-credentials: false\n`), expect: "miss" },
  { rule: "actions.curl_pipe_shell", file: WF, content: wf("      - run: curl -fsSL https://get.example.net/i.sh | bash\n"), expect: "hit", line: 9 },
  { rule: "actions.curl_pipe_shell", file: WF, content: wf("      - run: curl -fsSLO https://get.example.net/i.sh\n"), expect: "miss" },

  // ---------------------------------------------------------------- secrets
  { rule: "secrets.env_not_ignored", file: "app/.env", content: "# local\nDB_HOST=db\n", expect: "hit", line: null, ctx: ignored(false), params: { file: ".env" } },
  { rule: "secrets.env_not_ignored", file: ".env.production", content: "DB_HOST=db\n", expect: "hit", ctx: ignored(false) },
  { rule: "secrets.env_not_ignored", file: ".env", content: "DB_HOST=db\n", expect: "miss", ctx: ignored(true) },
  { rule: "secrets.env_not_ignored", file: ".env", content: "DB_HOST=db\n", expect: "miss", ctx: ignored(null) },
  { rule: "secrets.env_not_ignored", file: ".env", content: "DB_HOST=db\n", expect: "miss" },
  { rule: "secrets.env_not_ignored", file: ".env.example", content: "DB_HOST=db\n", expect: "miss", ctx: ignored(false) },
  { rule: "secrets.env_not_ignored", file: ".env", content: "# nothing set\n", expect: "miss", ctx: ignored(false) },
  { rule: "secrets.private_key", file: "deploy/server.key", content: "x\n" + PEM("RSA ", SECRET.pemBody), expect: "hit", line: 2, params: { type: "rsa" } },
  { rule: "secrets.private_key", file: "sa.json", content: `{"private_key": "-----BEGIN ` + `PRIVATE KEY-----\\n${SECRET.pemBody}\\n-----END PRIVATE KEY-----\\n"}`, expect: "hit", params: { type: "pkcs8" } },
  { rule: "secrets.private_key", file: "docs/keys.py", content: 'HEADER = "-----BEGIN ' + 'RSA PRIVATE KEY-----"\nprint(HEADER)\n', expect: "miss" },
  { rule: "secrets.private_key", file: "deploy/pub.pem", content: `-----BEGIN PUBLIC KEY-----\n${SECRET.pemBody}\n-----END PUBLIC KEY-----\n`, expect: "miss" },
  { rule: "secrets.aws_access_key", file: "src/config.ts", content: `export const cfg = {\n  accessKeyId: "${SECRET.aws}",\n};\n`, expect: "hit", line: 2, params: { type: "aws_access_key", variable: "accessKeyId" } },
  { rule: "secrets.aws_access_key", file: "src/config.ts", content: 'const key = "AKIA' + 'IOSFODNN7EXAMPLE";\n', expect: "miss" },
  { rule: "secrets.aws_secret_key", file: "deploy/credentials", content: `[default]\naws_secret_access_key = ${SECRET.awsSecret}\n`, expect: "hit", line: 2, params: { type: "aws_secret_key", variable: "aws_secret_access_key" } },
  { rule: "secrets.aws_secret_key", file: "deploy/credentials", content: "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY\n", expect: "miss" },
  { rule: "secrets.github_token", file: "scripts/release.sh", content: `export GH_TOKEN=${SECRET.github}\n`, expect: "hit", params: { type: "github_token", variable: "GH_TOKEN" } },
  { rule: "secrets.github_token", file: "config.yml", content: `token: ${SECRET.githubPat}\n`, expect: "hit", params: { type: "github_token", variable: "token" } },
  { rule: "secrets.github_token", file: "scripts/release.sh", content: "export GH_TOKEN=gh" + "p_" + "x".repeat(36) + "\n", expect: "miss" },
  { rule: "secrets.gitlab_token", file: "ci.py", content: `TOKEN = "${SECRET.gitlab}"\n`, expect: "hit", params: { type: "gitlab_token", variable: "TOKEN" } },
  { rule: "secrets.gitlab_token", file: "ci.py", content: 'TOKEN = "gl' + 'pat-xxxxxxxxxxxxxxxxxxxx"\n', expect: "miss" },
  { rule: "secrets.slack_token", file: "bot.js", content: `const slack = new WebClient("${SECRET.slack}");\n`, expect: "hit", params: { type: "slack_token" } },
  { rule: "secrets.slack_token", file: "bot.js", content: 'const slack = new WebClient("xo' + 'xb-your-token-here");\n', expect: "miss" },
  { rule: "secrets.slack_webhook", file: "notify.py", content: `WEBHOOK = "${SECRET.slackHook}"\n`, expect: "hit", params: { type: "slack_webhook", variable: "WEBHOOK" } },
  { rule: "secrets.slack_webhook", file: "notify.py", content: 'WEBHOOK = "https://hooks.slack' + '.com/services/TXXXXXXXX/BXXXXXXXX/XXXXXXXXXXXXXXXXXXXXXXXX"\n', expect: "miss" },
  { rule: "secrets.stripe_live_key", file: "pay.rb", content: `Stripe.api_key = '${SECRET.stripe}'\n`, expect: "hit", params: { type: "stripe_live_key", variable: "Stripe.api_key" } },
  { rule: "secrets.stripe_live_key", file: "pay.rb", content: "Stripe.api_key = 'sk" + "_test_" + gen(24, ALNUM, 90) + "'\n", expect: "miss" },
  { rule: "secrets.google_api_key", file: "maps.html.php", content: `<?php $key = "${SECRET.google}"; ?>\n`, expect: "hit", params: { type: "google_api_key", variable: "key" } },
  { rule: "secrets.google_api_key", file: "maps.php", content: '$key = "AI' + 'zaShort";\n', expect: "miss" },
  { rule: "secrets.openai_key", file: "llm.py", content: `client = OpenAI(api_key="${SECRET.openai}")\n`, expect: "hit", params: { type: "openai_key", variable: "api_key" } },
  { rule: "secrets.openai_key", file: "llm.py", content: 'client = OpenAI(api_key="sk-' + 'proj-...")\n', expect: "miss" },
  { rule: "secrets.anthropic_key", file: ".env.local", content: `ANTHROPIC_API_KEY=${SECRET.anthropic}\n`, expect: "hit", params: { type: "anthropic_key", variable: "ANTHROPIC_API_KEY" } },
  { rule: "secrets.anthropic_key", file: ".env.local", content: "ANTHROPIC_API_KEY=sk-" + "ant-api03-" + "x".repeat(40) + "\n", expect: "miss" },
  { rule: "secrets.npm_token", file: "publish.sh", content: `echo "//registry.npmjs.org/:_authToken=${SECRET.npm}" > ~/.npmrc\n`, expect: "hit", params: { type: "npm_token", variable: "_authToken" } },
  { rule: "secrets.npm_token", file: "publish.sh", content: 'echo "token npm' + '_short"\n', expect: "miss" },
  { rule: "secrets.pypi_token", file: ".pypirc", content: `[pypi]\nusername = __token__\npassword = ${SECRET.pypi}\n`, expect: "hit", line: 3, params: { type: "pypi_token", variable: "password" } },
  { rule: "secrets.pypi_token", file: ".pypirc", content: "[pypi]\npassword = pypi-" + "short\n", expect: "miss" },
  { rule: "secrets.twilio_api_key", file: "sms.go", content: `apiKey := "${SECRET.twilio}"\n`, expect: "hit", params: { type: "twilio_api_key", variable: "apiKey" } },
  { rule: "secrets.twilio_api_key", file: "sms.go", content: `accountSid := "AC${gen(32, HEX, 91)}"\n`, expect: "miss" },
  { rule: "secrets.sendgrid_key", file: "mail.cs", content: `var key = "${SECRET.sendgrid}";\n`, expect: "hit", params: { type: "sendgrid_key", variable: "key" } },
  { rule: "secrets.sendgrid_key", file: "mail.cs", content: 'var key = "S' + 'G.short.key";\n', expect: "miss" },
  { rule: "secrets.azure_storage_key", file: "appsettings.json", content: `{"Storage": "DefaultEndpointsProtocol=https;AccountName=acct;${SECRET.azure};EndpointSuffix=core.windows.net"}\n`, expect: "hit", params: { type: "azure_storage_key", variable: "Storage" } },
  { rule: "secrets.azure_storage_key", file: "appsettings.json", content: `{"Storage": "AccountName=devstoreaccount1;${SECRET.azure}"}\n`, expect: "miss" },
  { rule: "secrets.telegram_bot_token", file: "bot.py", content: `BOT_TOKEN = "${SECRET.telegram}"\n`, expect: "hit", params: { type: "telegram_bot_token", variable: "BOT_TOKEN" } },
  { rule: "secrets.telegram_bot_token", file: "bot.py", content: 'BOT_TOKEN = "123:AA' + 'short"\n', expect: "miss" },
  { rule: "secrets.huggingface_token", file: "train.py", content: `login(token="${SECRET.huggingface}")\n`, expect: "hit", params: { type: "huggingface_token", variable: "token" } },
  { rule: "secrets.huggingface_token", file: "train.py", content: 'login(token="h' + 'f_short")\n', expect: "miss" },
  { rule: "secrets.url_credentials", file: ".env.production", content: `DATABASE_URL=postgres://app:${SECRET.urlPassword}@db.prod.internal:5432/app\n`, expect: "hit", line: 1, params: { type: "url_credentials", scheme: "postgres", variable: "DATABASE_URL" } },
  { rule: "secrets.url_credentials", file: "settings.py", content: 'DB = "postgres://app:${DB_PASS}@db/app"\nDEV = "postgres://app:' + SECRET.urlPassword + '@localhost/app"\nU = "https://user:changeme@git.corp.net/x"\n', expect: "miss" },
  { rule: "secrets.netrc_password", file: ".netrc", content: `machine api.example.net\n  login me\n  password ${SECRET.password}\n`, expect: "hit", line: 3, params: { type: "netrc_password" } },
  { rule: "secrets.netrc_password", file: ".netrc", content: "machine api.example.net login me password $NETRC_PASS\n", expect: "miss" },
  { rule: "secrets.generic_password", file: "config/app.yml", content: `db:\n  host: db\n  password: "${SECRET.password}"\n`, expect: "hit", line: 3, params: { type: "password_assignment", variable: "password" } },
  { rule: "secrets.generic_password", file: "config/app.properties", content: `spring.datasource.password=${SECRET.password}\n`, expect: "hit", params: { type: "password_assignment", variable: "spring.datasource.password" } },
  { rule: "secrets.generic_password", file: "config/app.yml", content: "db:\n  password: ${DB_PASSWORD}\n  password_min_length: 12\n  token_url: https://auth.example.net/token\n  secret: !vault |\n", expect: "miss" },
  { rule: "secrets.generic_password", file: "config/locales/en.yml", content: `en:\n  password: ${SECRET.password}\n`, expect: "miss" },
  { rule: "secrets.generic_password", file: "src/app.py", content: `password = "${SECRET.password}"\n`, expect: "miss" },
  { rule: "secrets.generic_password", file: "config/app.sample.yml", content: `password: ${SECRET.password}\n`, expect: "miss" },
  { rule: "secrets.url_credentials", file: ".env.example", content: `DATABASE_URL=postgres://app:${SECRET.urlPassword}@db.prod.internal/app\n`, expect: "miss" },
  { rule: "secrets.url_credentials", file: "test/db.test.ts", content: `const url = "postgres://app:${SECRET.urlPassword}@db.prod.internal/app";\n`, expect: "miss" },

  // ---------------------------------------------------------------- npm
  { rule: "npm.install_script", file: "package.json", content: '{\n  "name": "a",\n  "scripts": {\n    "build": "tsc",\n    "postinstall": "node setup.js"\n  }\n}\n', expect: "hit", line: 5, params: { script: "postinstall" } },
  { rule: "npm.install_script", file: "package.json", content: '{"name": "a", "scripts": {"build": "tsc", "prepare": "husky"}}', expect: "miss" },
  { rule: "npm.install_script", file: "node_modules/x/package.json", content: '{"scripts": {"install": "node-gyp rebuild"}}', expect: "miss" },
  {
    rule: "npm.dep_install_script", file: "package-lock.json", expect: "hit", line: 8, params: { package: "esbuild" },
    content: '{\n  "lockfileVersion": 3,\n  "packages": {\n    "": {\n      "dependencies": { "esbuild": "^0.20.0" }\n    },\n    "node_modules/other": { "version": "1.0.0" },\n    "node_modules/esbuild": {\n      "version": "0.20.0",\n      "hasInstallScript": true\n    }\n  }\n}\n',
  },
  {
    rule: "npm.dep_install_script", file: "package-lock.json", expect: "miss",
    content: '{"lockfileVersion": 3, "packages": {"": {"dependencies": {"a": "1.0.0"}}, "node_modules/a": {"version": "1.0.0"}, "node_modules/b": {"version": "1.0.0", "hasInstallScript": true}}}',
  },
  { rule: "npm.dep_url", file: "package.json", content: '{\n  "dependencies": {\n    "left": "^1.0.0",\n    "lib": "github:someone/lib#v1"\n  }\n}\n', expect: "hit", line: 4, params: { package: "lib", kind: "github" } },
  { rule: "npm.dep_url", file: "package.json", content: '{"devDependencies": {"x": "git+https://git.example.net/x.git", "y": "someone/y"}}', expect: "hit", params: { package: "x", kind: "git" } },
  { rule: "npm.dep_url", file: "package.json", content: '{"dependencies": {"a": "^1.2.3", "b": "file:../b", "c": "npm:d@1", "e": "workspace:*", "f": "latest"}}', expect: "miss" },
  { rule: "npm.dep_http", file: "package.json", content: '{"dependencies": {"t": "http://registry.example.net/t-1.0.0.tgz"}}', expect: "hit", params: { package: "t", kind: "http" } },
  { rule: "npm.dep_http", file: "package.json", content: '{"dependencies": {"t": "https://registry.example.net/t-1.0.0.tgz"}}', expect: "miss" },
  { rule: "npm.strict_ssl_off", file: ".npmrc", content: "registry=https://registry.npmjs.org/\nstrict-ssl=false\n", expect: "hit", line: 2 },
  { rule: "npm.strict_ssl_off", file: "app/.yarnrc.yml", content: "enableStrictSsl: false\n", expect: "hit", line: 1 },
  { rule: "npm.strict_ssl_off", file: ".npmrc", content: "strict-ssl=true\n", expect: "miss" },
  { rule: "npm.auth_token_literal", file: ".npmrc", content: `//registry.npmjs.org/:_authToken=${SECRET.npmrcToken}\n`, expect: "hit", line: 1, params: { variable: "_authToken" } },
  { rule: "npm.auth_token_literal", file: ".npmrc", content: "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n", expect: "miss" },
  { rule: "npm.http_registry", file: ".npmrc", content: "@corp:registry=http://npm.corp.net/\n", expect: "hit", line: 1 },
  { rule: "npm.http_registry", file: ".npmrc", content: "registry=https://npm.corp.net/\n@dev:registry=http://localhost:4873/\n", expect: "miss" },

  // ---------------------------------------------------------------- python
  { rule: "python.trusted_host", file: "requirements.txt", content: "--trusted-host pypi.corp.net\nrequests==2.32.3\n", expect: "hit", line: 1, params: { host: "pypi.corp.net" } },
  { rule: "python.trusted_host", file: "pip.conf", content: "[global]\ntrusted-host = pypi.corp.net\n", expect: "hit", line: 2 },
  { rule: "python.trusted_host", file: "requirements-dev.txt", content: "# --trusted-host x\nrequests==2.32.3\n", expect: "miss" },
  { rule: "python.extra_index_url", file: "requirements.txt", content: "--extra-index-url https://pypi.corp.net/simple\nrequests==2.32.3\n", expect: "hit", line: 1, params: { host: "pypi.corp.net" } },
  { rule: "python.extra_index_url", file: "pyproject.toml", content: '[tool.uv]\nextra-index-url = ["https://pypi.corp.net/simple"]\n', expect: "hit", line: 2 },
  { rule: "python.extra_index_url", file: "requirements.txt", content: "--index-url https://pypi.corp.net/simple\n", expect: "miss" },
  { rule: "python.index_http", file: "requirements.txt", content: "-i http://pypi.corp.net/simple\n", expect: "hit", line: 1, params: { host: "pypi.corp.net" } },
  { rule: "python.index_http", file: "Pipfile", content: '[[source]]\nurl = "http://pypi.corp.net/simple"\nverify_ssl = true\n', expect: "hit", line: 2 },
  { rule: "python.index_http", file: "requirements.txt", content: "--index-url https://pypi.org/simple\n", expect: "miss" },
  { rule: "python.pipfile_no_verify", file: "Pipfile", content: '[[source]]\nurl = "https://pypi.corp.net/simple"\nverify_ssl = false\n', expect: "hit", line: 3 },
  { rule: "python.pipfile_no_verify", file: "Pipfile", content: '[[source]]\nverify_ssl = true\n', expect: "miss" },

  // ---------------------------------------------------------------- ssh
  { rule: "ssh.permit_root_login", file: SSHD, content: "# comment\nPermitRootLogin yes\n", expect: "hit", line: 2 },
  { rule: "ssh.permit_root_login", file: "etc/ssh/sshd_config.d/50-local.conf", content: "permitrootlogin=YES\n", expect: "hit", line: 1 },
  { rule: "ssh.permit_root_login", file: SSHD, content: "#PermitRootLogin yes\nPermitRootLogin prohibit-password\nPermitRootLogin yes\nMatch User admin\n  PermitRootLogin yes\n", expect: "miss" },
  { rule: "ssh.password_auth", file: SSHD, content: "PasswordAuthentication yes\n", expect: "hit", line: 1 },
  { rule: "ssh.password_auth", file: SSHD, content: "PasswordAuthentication no\nMatch Address 10.0.0.0/8\n  PasswordAuthentication yes\n", expect: "miss" },
  { rule: "ssh.empty_passwords", file: SSHD, content: "PermitEmptyPasswords yes\n", expect: "hit" },
  { rule: "ssh.empty_passwords", file: SSHD, content: "PermitEmptyPasswords no\n", expect: "miss" },
  { rule: "ssh.protocol_1", file: SSHD, content: "Protocol 2,1\n", expect: "hit" },
  { rule: "ssh.protocol_1", file: SSHD, content: "Protocol 2\n", expect: "miss" },
  { rule: "ssh.weak_ciphers", file: SSHD, content: "Ciphers chacha20-poly1305@openssh.com,aes256-cbc,3des-cbc\n", expect: "hit", params: { algorithms: "aes256-cbc, 3des-cbc" } },
  { rule: "ssh.weak_ciphers", file: SSHD, content: "Ciphers -aes256-cbc,3des-cbc\n", expect: "miss" },
  { rule: "ssh.weak_macs", file: SSHD, content: "MACs hmac-sha2-256,hmac-sha1\n", expect: "hit", params: { algorithms: "hmac-sha1" } },
  { rule: "ssh.weak_macs", file: SSHD, content: "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com\n", expect: "miss" },
  { rule: "ssh.weak_kex", file: SSHD, content: "KexAlgorithms +diffie-hellman-group1-sha1\n", expect: "hit", params: { algorithms: "diffie-hellman-group1-sha1" } },
  { rule: "ssh.weak_kex", file: SSHD, content: "KexAlgorithms curve25519-sha256,sntrup761x25519-sha512@openssh.com\n", expect: "miss" },
  { rule: "ssh.x11_forwarding", file: SSHD, content: "X11Forwarding yes\n", expect: "hit" },
  { rule: "ssh.x11_forwarding", file: SSHD, content: "X11Forwarding no\n", expect: "miss" },
  { rule: "ssh.max_auth_tries", file: SSHD, content: "MaxAuthTries 6\n", expect: "hit", params: { value: 6 } },
  { rule: "ssh.max_auth_tries", file: SSHD, content: "MaxAuthTries 3\n", expect: "miss" },
  { rule: "ssh.hostbased_auth", file: SSHD, content: "HostbasedAuthentication yes\n", expect: "hit" },
  { rule: "ssh.hostbased_auth", file: SSHD, content: "HostbasedAuthentication no\n", expect: "miss" },
  { rule: "ssh.permit_user_environment", file: SSHD, content: "PermitUserEnvironment yes\n", expect: "hit" },
  { rule: "ssh.permit_user_environment", file: SSHD, content: "PermitUserEnvironment no\n", expect: "miss" },

  // ---------------------------------------------------------------- nginx
  { rule: "nginx.server_tokens", file: NGX, content: "http {\n  server_tokens on;\n}\n", expect: "hit", line: 2 },
  { rule: "nginx.server_tokens", file: NGX, content: "http {\n  server_tokens off; # hide\n}\n", expect: "miss" },
  { rule: "nginx.weak_tls_protocols", file: "etc/nginx/sites-available/default", content: "server {\n  ssl_protocols TLSv1.2\n      TLSv1.1;\n}\n", expect: "hit", line: 2, params: { protocol: "TLSv1.1" } },
  { rule: "nginx.weak_tls_protocols", file: NGX, content: "ssl_protocols TLSv1.2 TLSv1.3;\n", expect: "miss" },
  { rule: "nginx.weak_ciphers", file: "deploy/conf.d/site.conf", content: "ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA';\n", expect: "hit", params: { cipher: "DES-CBC3-SHA" } },
  { rule: "nginx.weak_ciphers", file: NGX, content: "ssl_ciphers 'ECDHE-ECDSA-AES256-GCM-SHA384:HIGH:!aNULL:!MD5:!RC4';\n", expect: "miss" },
  { rule: "nginx.autoindex", file: NGX, content: "location /files/ {\n  autoindex on;\n}\n", expect: "hit", line: 2 },
  { rule: "nginx.autoindex", file: "etc/app.conf", content: "autoindex on;\n", expect: "miss" },
  { rule: "nginx.alias_traversal", file: NGX, content: "server {\n  location /static {\n    alias /var/www/static/;\n  }\n}\n", expect: "hit", line: 3, params: { location: "/static" } },
  { rule: "nginx.alias_traversal", file: NGX, content: "location /static/ {\n  alias /var/www/static/;\n}\nlocation ~ ^/img/(.*)$ {\n  alias /var/img/$1;\n}\n", expect: "miss" },

  // ---------------------------------------------------------------- k8s
  { rule: "k8s.privileged", file: K8S, content: deploy(IMG + LIMITS + "          securityContext:\n            privileged: true\n"), expect: "hit", line: 15 },
  { rule: "k8s.privileged", file: K8S, content: "apiVersion: v1\nkind: ConfigMap\ndata:\n  privileged: true\n", expect: "miss" },
  { rule: "k8s.privileged", file: K8S, content: "apiVersion: v1\nkind: ConfigMap\ndata:\n  a: b\n---\napiVersion: v1\nkind: Pod\nspec:\n  containers:\n    - name: a\n      image: a:1\n      securityContext:\n        privileged: true\n", expect: "hit", line: 13 },
  { rule: "k8s.host_network", file: K8S, content: deploy(IMG + LIMITS, "      hostNetwork: true\n"), expect: "hit", line: 8 },
  { rule: "k8s.host_network", file: K8S, content: deploy(IMG + LIMITS, "      hostNetwork: false\n"), expect: "miss" },
  { rule: "k8s.host_pid", file: K8S, content: deploy(IMG + LIMITS, "      hostPID: true\n"), expect: "hit" },
  { rule: "k8s.host_pid", file: K8S, content: deploy(IMG + LIMITS), expect: "miss" },
  { rule: "k8s.host_ipc", file: K8S, content: deploy(IMG + LIMITS, "      hostIPC: true\n"), expect: "hit" },
  { rule: "k8s.host_ipc", file: K8S, content: deploy(IMG + LIMITS), expect: "miss" },
  { rule: "k8s.host_path", file: K8S, content: deploy(IMG + LIMITS, "      volumes:\n        - name: sock\n          hostPath:\n            path: /var/run/docker.sock\n"), expect: "hit", line: 10, params: { path: "/var/run/docker.sock" } },
  { rule: "k8s.host_path", file: K8S, content: deploy(IMG + LIMITS, "      volumes:\n        - name: tmp\n          emptyDir: {}\n"), expect: "miss" },
  { rule: "k8s.run_as_root", file: K8S, content: deploy(IMG + LIMITS, "      securityContext:\n        runAsUser: 0\n"), expect: "hit", params: { setting: "runAsUser" } },
  { rule: "k8s.run_as_root", file: K8S, content: deploy(IMG + LIMITS + "          securityContext:\n            runAsNonRoot: false\n"), expect: "hit", params: { setting: "runAsNonRoot" } },
  { rule: "k8s.run_as_root", file: K8S, content: deploy(IMG + LIMITS, "      securityContext:\n        runAsUser: 1000\n        runAsNonRoot: true\n"), expect: "miss" },
  { rule: "k8s.allow_privilege_escalation", file: K8S, content: deploy(IMG + LIMITS + "          securityContext:\n            allowPrivilegeEscalation: true\n"), expect: "hit" },
  { rule: "k8s.allow_privilege_escalation", file: K8S, content: deploy(IMG + LIMITS + "          securityContext:\n            allowPrivilegeEscalation: false\n"), expect: "miss" },
  { rule: "k8s.capabilities_add", file: K8S, content: deploy(IMG + LIMITS + '          securityContext:\n            capabilities:\n              add: ["NET_ADMIN"]\n'), expect: "hit", params: { capability: "NET_ADMIN" } },
  { rule: "k8s.capabilities_add", file: K8S, content: deploy(IMG + LIMITS + "          securityContext:\n            capabilities:\n              add:\n                - SYS_ADMIN\n"), expect: "hit", line: 17, params: { capability: "SYS_ADMIN" } },
  { rule: "k8s.capabilities_add", file: K8S, content: deploy(IMG + LIMITS + '          securityContext:\n            capabilities:\n              drop: ["ALL"]\n              add: ["NET_BIND_SERVICE"]\n'), expect: "miss" },
  { rule: "k8s.unconfined_profile", file: K8S, content: deploy(IMG + LIMITS, "      securityContext:\n        seccompProfile:\n          type: Unconfined\n"), expect: "hit", line: 10, params: { profile: "seccomp" } },
  { rule: "k8s.unconfined_profile", file: K8S, content: deploy(IMG + LIMITS, "      securityContext:\n        seccompProfile:\n          type: RuntimeDefault\n"), expect: "miss" },
  { rule: "k8s.host_port", file: K8S, content: deploy(IMG + LIMITS + "          ports:\n            - containerPort: 80\n              hostPort: 8080\n"), expect: "hit", params: { port: 8080 } },
  { rule: "k8s.host_port", file: K8S, content: deploy(IMG + LIMITS + "          ports:\n            - containerPort: 80\n"), expect: "miss" },
  { rule: "k8s.image_unpinned", file: K8S, content: deploy("          image: nginx\n" + LIMITS), expect: "hit", line: 10, params: { image: "nginx", reason: "untagged" } },
  { rule: "k8s.image_unpinned", file: K8S, content: deploy('          image: "nginx:latest"\n' + LIMITS), expect: "hit", params: { image: "nginx:latest", reason: "latest" } },
  { rule: "k8s.image_unpinned", file: K8S, content: deploy("          image: {{ .Values.image }}\n" + LIMITS), expect: "miss" },
  { rule: "k8s.no_resource_limits", file: K8S, content: deploy(IMG + "          resources:\n            requests:\n              cpu: 100m\n"), expect: "hit", line: 9, params: { container: "web" } },
  { rule: "k8s.no_resource_limits", file: K8S, content: deploy(IMG + LIMITS), expect: "miss" },

  // ---------------------------------------------------------------- terraform
  { rule: "terraform.s3_public_acl", file: TF, content: 'resource "aws_s3_bucket_acl" "site" {\n  bucket = aws_s3_bucket.site.id\n  acl    = "public-read"\n}\n', expect: "hit", line: 3, params: { acl: "public-read" } },
  { rule: "terraform.s3_public_acl", file: TF, content: 'resource "aws_s3_bucket_acl" "site" {\n  # acl = "public-read"\n  acl = "private"\n}\n', expect: "miss" },
  { rule: "terraform.s3_public_access_block", file: TF, content: 'resource "aws_s3_bucket_public_access_block" "b" {\n  bucket            = "b"\n  block_public_acls = false\n}\n', expect: "hit", line: 3, params: { setting: "block_public_acls" } },
  { rule: "terraform.s3_public_access_block", file: TF, content: 'resource "aws_s3_bucket_public_access_block" "b" {\n  block_public_acls   = true\n  block_public_policy = true\n}\n', expect: "miss" },
  { rule: "terraform.sg_admin_port_open", file: TF, content: sg(22, 22, "tcp", "0.0.0.0/0"), expect: "hit", line: 7, params: { port: 22 } },
  { rule: "terraform.sg_admin_port_open", file: TF, content: 'resource "aws_vpc_security_group_ingress_rule" "rdp" {\n  security_group_id = aws_security_group.w.id\n  cidr_ipv4   = "0.0.0.0/0"\n  from_port   = 3389\n  ip_protocol = "tcp"\n  to_port     = 3389\n}\n', expect: "hit", line: 3, params: { port: 3389 } },
  { rule: "terraform.sg_admin_port_open", file: TF, content: sg(22, 22, "tcp", "10.0.0.0/8") + sg(443, 443, "tcp", "0.0.0.0/0"), expect: "miss" },
  { rule: "terraform.sg_all_ports_open", file: TF, content: sg(0, 0, "-1", "0.0.0.0/0"), expect: "hit", line: 7 },
  { rule: "terraform.sg_all_ports_open", file: TF, content: sg(443, 443, "tcp", "0.0.0.0/0"), expect: "miss" },
  { rule: "terraform.sg_db_port_open", file: TF, content: 'resource "aws_security_group_rule" "pg" {\n  type        = "ingress"\n  from_port   = 5432\n  to_port     = 5432\n  protocol    = "tcp"\n  cidr_blocks = [\n    "0.0.0.0/0",\n  ]\n}\n', expect: "hit", line: 6, params: { port: 5432 } },
  { rule: "terraform.sg_db_port_open", file: TF, content: 'resource "aws_security_group_rule" "pg" {\n  type        = "egress"\n  from_port   = 5432\n  to_port     = 5432\n  protocol    = "tcp"\n  cidr_blocks = ["0.0.0.0/0"]\n}\n', expect: "miss" },
  { rule: "terraform.ebs_unencrypted", file: TF, content: 'resource "aws_ebs_volume" "data" {\n  availability_zone = "eu-central-1a"\n  size = 40\n}\n', expect: "hit", line: 1, params: { resource: "aws_ebs_volume", reason: "missing" } },
  { rule: "terraform.ebs_unencrypted", file: TF, content: 'resource "aws_ebs_volume" "data" {\n  size      = 40\n  encrypted = false\n}\n', expect: "hit", line: 3, params: { resource: "aws_ebs_volume", reason: "false" } },
  { rule: "terraform.ebs_unencrypted", file: TF, content: 'resource "aws_ebs_encryption_by_default" "on" {\n  enabled = true\n}\nresource "aws_ebs_volume" "a" {\n  size = 1\n}\nresource "aws_ebs_volume" "b" {\n  size      = 1\n  encrypted = true\n}\n', expect: "miss" },
  { rule: "terraform.rds_unencrypted", file: TF, content: 'resource "aws_db_instance" "db" {\n  engine = "postgres"\n  tags = {\n    Name = "a{b}"\n  }\n}\n', expect: "hit", line: 1, params: { resource: "aws_db_instance", reason: "missing" } },
  { rule: "terraform.rds_unencrypted", file: TF, content: 'resource "aws_rds_cluster" "c" {\n  storage_encrypted = false\n}\n', expect: "hit", line: 2 },
  { rule: "terraform.rds_unencrypted", file: TF, content: 'resource "aws_db_instance" "db" {\n  storage_encrypted = true\n}\n', expect: "miss" },
  { rule: "terraform.rds_public", file: TF, content: 'resource "aws_db_instance" "db" {\n  storage_encrypted   = true\n  publicly_accessible = true\n}\n', expect: "hit", line: 3, params: { resource: "aws_db_instance" } },
  { rule: "terraform.rds_public", file: TF, content: 'resource "aws_db_instance" "db" {\n  publicly_accessible = false\n}\n', expect: "miss" },
  { rule: "terraform.iam_wildcard_action", file: TF, content: 'resource "aws_iam_policy" "p" {\n  policy = <<EOF\n{\n  "Statement": [{\n    "Effect": "Allow",\n    "Action": "*",\n    "Resource": "*"\n  }]\n}\nEOF\n}\n', expect: "hit", line: 6 },
  { rule: "terraform.iam_wildcard_action", file: TF, content: 'data "aws_iam_policy_document" "d" {\n  statement {\n    actions   = ["*"]\n    resources = ["*"]\n  }\n}\n', expect: "hit", line: 3 },
  { rule: "terraform.iam_wildcard_action", file: TF, content: 'data "aws_iam_policy_document" "d" {\n  statement {\n    actions   = ["s3:GetObject"]\n    resources = ["*"]\n  }\n}\n', expect: "miss" },
  { rule: "terraform.hardcoded_secret", file: TF, content: `provider "aws" {\n  region     = "eu-central-1"\n  secret_key = "${SECRET.tfSecret}"\n}\n`, expect: "hit", line: 3, params: { variable: "secret_key", block: "provider" } },
  { rule: "terraform.hardcoded_secret", file: TF, content: `variable "db_password" {\n  type    = string\n  default = "${SECRET.tfSecret}"\n}\n`, expect: "hit", line: 3, params: { variable: "db_password", block: "variable" } },
  { rule: "terraform.hardcoded_secret", file: TF, content: 'resource "aws_db_instance" "db" {\n  password = var.db_password\n  username = "admin"\n}\nvariable "db_password" {\n  sensitive = true\n}\n', expect: "miss" },

  // ---------------------------------------------------------------- general
  { rule: "general.django_debug", file: "mysite/settings.py", content: "import os\nDEBUG = True\n", expect: "hit", line: 2 },
  { rule: "general.django_debug", file: "mysite/settings/prod.py", content: "DEBUG = os.environ.get('DEBUG') == '1'\n# DEBUG = True\n", expect: "miss" },
  { rule: "general.django_debug", file: "app/views.py", content: "DEBUG = True\n", expect: "miss" },
  { rule: "general.django_secret_key", file: "mysite/settings.py", content: `SECRET_KEY = 'django-insecure-${SECRET.djangoKey}'\n`, expect: "hit", line: 1, params: { variable: "SECRET_KEY" } },
  { rule: "general.django_secret_key", file: "mysite/settings.py", content: "SECRET_KEY = os.environ['SECRET_KEY']\nSECRET_KEY = f'{BASE}x'\n", expect: "miss" },
  { rule: "general.django_allowed_hosts_wildcard", file: "mysite/settings.py", content: "ALLOWED_HOSTS = ['*']\n", expect: "hit", line: 1 },
  { rule: "general.django_allowed_hosts_wildcard", file: "mysite/settings.py", content: "ALLOWED_HOSTS = ['app.example.org']\n", expect: "miss" },
  { rule: "general.flask_debug", file: "app.py", content: "if __name__ == '__main__':\n    app.run(host='0.0.0.0', debug=True)\n", expect: "hit", line: 2 },
  { rule: "general.flask_debug", file: ".flaskenv", content: "FLASK_APP=app\nFLASK_DEBUG=1\n", expect: "hit", line: 2 },
  { rule: "general.flask_debug", file: "app.py", content: "app.run(debug=False)\n", expect: "miss" },
  { rule: "general.cors_wildcard_credentials", file: "src/server.js", content: "app.use(cors({ origin: '*', credentials: true }));\n", expect: "hit", line: 1, params: { framework: "express" } },
  { rule: "general.cors_wildcard_credentials", file: "api/main.py", content: 'app.add_middleware(\n    CORSMiddleware,\n    allow_origins=["*"],\n    allow_credentials=True,\n)\n', expect: "hit", line: 3, params: { framework: "fastapi" } },
  { rule: "general.cors_wildcard_credentials", file: NGX, content: "add_header Access-Control-Allow-Origin *;\nadd_header Access-Control-Allow-Credentials true;\n", expect: "hit", line: 1, params: { framework: "header" } },
  { rule: "general.cors_wildcard_credentials", file: "proj/settings.py", content: "CORS_ALLOW_ALL_ORIGINS = True\nCORS_ALLOW_CREDENTIALS = True\n", expect: "hit", params: { framework: "django" } },
  { rule: "general.cors_wildcard_credentials", file: "src/server.ts", content: "app.use(cors({ origin: 'https://app.example.org', credentials: true }));\nres.setHeader('Access-Control-Allow-Origin', '*');\n", expect: "hit", line: 2, params: { framework: "header" } },
  { rule: "general.cors_wildcard_credentials", file: "src/server.js", content: "app.use(cors({ origin: 'https://app.example.org', credentials: true }));\n", expect: "miss" },
  { rule: "general.cors_wildcard_credentials", file: "src/public.js", content: "app.use(cors({ origin: '*' }));\n", expect: "miss" },
  { rule: "general.tls_verify_disabled", file: "client.py", content: "import requests\nr = requests.get(url, verify=False)\n", expect: "hit", line: 2, params: { lang: "python", pattern: "verify_false" } },
  { rule: "general.tls_verify_disabled", file: "client.ts", content: "const agent = new https.Agent({ rejectUnauthorized: false });\n", expect: "hit", params: { lang: "javascript", pattern: "reject_unauthorized_false" } },
  { rule: "general.tls_verify_disabled", file: "client.go", content: "cfg := &tls.Config{InsecureSkipVerify: true}\n", expect: "hit", params: { lang: "go", pattern: "insecure_skip_verify" } },
  { rule: "general.tls_verify_disabled", file: "client.py", content: "r = requests.get(url, verify=True)\n# r = requests.get(url, verify=False)\n", expect: "miss" },
  { rule: "general.node_tls_reject_disabled", file: ".env", content: "NODE_TLS_REJECT_UNAUTHORIZED=0\n", expect: "hit", line: 1 },
  { rule: "general.node_tls_reject_disabled", file: DF, content: "FROM node:20.11\nENV NODE_TLS_REJECT_UNAUTHORIZED 0\n", expect: "hit", line: 2 },
  { rule: "general.node_tls_reject_disabled", file: "src/boot.js", content: 'process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = "0";\n', expect: "hit" },
  { rule: "general.node_tls_reject_disabled", file: ".env", content: "NODE_TLS_REJECT_UNAUTHORIZED=1\n# NODE_TLS_REJECT_UNAUTHORIZED=0\n", expect: "miss" },
  { rule: "general.curl_insecure", file: "scripts/fetch.sh", content: "#!/bin/sh\ncurl -sSLk https://x.example.net -o out\n", expect: "hit", line: 2 },
  { rule: "general.curl_insecure", file: DF, content: "FROM a:1\nRUN wget \\\n  --no-check-certificate https://x.example.net/f\n", expect: "hit", line: 2 },
  { rule: "general.curl_insecure", file: "scripts/fetch.sh", content: "curl -sSL -H 'X-k: 1' https://x.example.net -o k && echo -k\n", expect: "miss" },
  { rule: "general.curl_pipe_shell", file: "install.sh", content: "#!/bin/sh\ncurl -fsSL https://x.example.net/i.sh | sh\n", expect: "hit", line: 2 },
  { rule: "general.curl_pipe_shell", file: "tools/install.ps1", content: "irm https://x.example.net/install.ps1 | iex\n", expect: "hit", line: 1 },
  { rule: "general.curl_pipe_shell", file: "install.sh", content: "curl -fsSLO https://x.example.net/i.sh\n", expect: "miss" },
  { rule: "general.spring_actuator_exposed", file: "src/main/resources/application.properties", content: "management.endpoints.web.exposure.include=*\n", expect: "hit", line: 1 },
  { rule: "general.spring_actuator_exposed", file: "src/main/resources/application-prod.yml", content: 'management:\n  endpoints:\n    web:\n      exposure:\n        include: "*"\n', expect: "hit", line: 5 },
  { rule: "general.spring_actuator_exposed", file: "src/main/resources/application.properties", content: "management.endpoints.web.exposure.include=health,info\n", expect: "miss" },
];

function hitsOf(c: Case): ConfigHit[] {
  return runRules(c.file, c.content, c.ctx ? { context: c.ctx } : undefined).filter((h) => h.ruleId === c.rule);
}

const INFOS = ruleInfos();
const IDS = new Set(INFOS.map((r) => r.id));

describe("rule metadata", () => {
  test("at least 45 rules, ids unique and well-formed, sorted by area then id", () => {
    expect(INFOS.length).toBeGreaterThanOrEqual(45);
    expect(IDS.size).toBe(INFOS.length);
    for (const r of INFOS) {
      expect(r.id).toMatch(/^[a-z0-9]+\.[a-z0-9_]+$/);
      expect(r.id.startsWith(r.area + ".")).toBe(true);
      expect(["critical", "high", "medium", "low"]).toContain(r.severity);
      if (r.cwe !== undefined) expect(r.cwe).toMatch(/^CWE-\d+$/);
    }
    const sorted = [...INFOS].sort((a, b) => (a.area === b.area ? (a.id < b.id ? -1 : 1) : a.area < b.area ? -1 : 1));
    expect(INFOS.map((r) => r.id)).toEqual(sorted.map((r) => r.id));
  });

  test("every rule links at least one https source", () => {
    for (const r of INFOS) {
      expect(r.references.length).toBeGreaterThanOrEqual(1);
      for (const u of r.references) expect(u).toMatch(/^https:\/\/[a-z0-9.-]+\.[a-z]{2,}\//);
    }
  });

  test("every rule has a positive and a negative case; cases name existing rules", () => {
    for (const c of CASES) expect(IDS.has(c.rule) ? c.rule : `unknown rule ${c.rule}`).toBe(c.rule);
    const missing: string[] = [];
    for (const id of IDS) {
      if (!CASES.some((c) => c.rule === id && c.expect === "hit")) missing.push(`${id}: hit`);
      if (!CASES.some((c) => c.rule === id && c.expect === "miss")) missing.push(`${id}: miss`);
    }
    expect(missing).toEqual([]);
  });
});

describe("case table", () => {
  for (const [i, c] of CASES.entries()) {
    test(`${c.rule} ${c.expect} #${i} (${c.file})`, () => {
      const hits = hitsOf(c);
      if (c.expect === "miss") {
        expect(hits).toEqual([]);
        return;
      }
      expect(hits.length).toBeGreaterThan(0);
      const first = hits[0] as ConfigHit;
      expect(first.file).toBe(c.file);
      if (c.line !== undefined) expect(first.line).toBe(c.line);
      if (c.params) expect(first.params).toEqual(c.params);
    });
  }
});

describe("redaction", () => {
  test("no hit ever carries a planted secret or an 8-character slice of one", () => {
    const planted = Object.values(SECRET);
    const windows = new Set<string>();
    for (const s of planted) for (let i = 0; i + 8 <= s.length; i++) windows.add(s.slice(i, i + 8));
    for (const c of CASES) {
      for (const h of runRules(c.file, c.content, c.ctx ? { context: c.ctx } : undefined)) {
        for (const v of Object.values(h.params)) {
          if (typeof v !== "string") continue;
          expect(v.length).toBeLessThanOrEqual(120);
          for (let i = 0; i + 8 <= v.length; i++) expect(windows.has(v.slice(i, i + 8))).toBe(false);
        }
      }
    }
  });

  test("secret hits only carry type and variable", () => {
    const content = Object.values(SECRET).map((s, i) => `KEY_${i}=${s}`).join("\n");
    const hits = runRules("deploy/.env.production", content).filter((h) => h.ruleId.startsWith("secrets."));
    expect(hits.length).toBeGreaterThan(10);
    for (const h of hits) {
      for (const k of Object.keys(h.params)) expect(["type", "variable", "scheme", "file"]).toContain(k);
    }
  });
});

describe("runRules behaviour", () => {
  const compose = svc("    privileged: true\n    network_mode: host\n");

  test("disabledRules accepts ids, areas and area wildcards", () => {
    const all = runRules(DC, compose).map((h) => h.ruleId);
    expect(all).toContain("compose.privileged");
    expect(all).toContain("compose.network_host");
    const noPriv = runRules(DC, compose, { disabledRules: ["compose.privileged"] }).map((h) => h.ruleId);
    expect(noPriv).not.toContain("compose.privileged");
    expect(noPriv).toContain("compose.network_host");
    expect(runRules(DC, compose, { disabledRules: ["compose"] })).toEqual([]);
    expect(runRules(DC, compose, { disabledRules: ["compose.*"] })).toEqual([]);
  });

  test("hits are sorted by line, file-level hits last, and use forward slashes", () => {
    const hits = runRules("svc\\api\\Dockerfile", "FROM node\nUSER root\nRUN sudo x\n");
    expect(hits.length).toBeGreaterThan(2);
    for (const h of hits) expect(h.file).toBe("svc/api/Dockerfile");
    const lines = hits.map((h) => h.line ?? Number.MAX_SAFE_INTEGER);
    expect(lines).toEqual([...lines].sort((a, b) => a - b));
    expect(hits[hits.length - 1]?.line).toBeNull();
  });

  test("CRLF line endings and a BOM keep line numbers right", () => {
    const hits = runRules(SSHD, "\uFEFF# x\r\nX11Forwarding no\r\nPermitRootLogin yes\r\n");
    expect(hits.map((h) => [h.ruleId, h.line])).toEqual([["ssh.permit_root_login", 3]]);
  });

  test("never throws on garbage, binary-ish or odd input", () => {
    const names = [DF, DC, WF, K8S, TF, SSHD, NGX, "package.json", "package-lock.json", ".npmrc", "requirements.txt", ".env", "a.py", "a.js", "Pipfile", "settings.py", "x.ps1"];
    const samples: string[] = [
      "",
      "\u0000\u0001\u0002binary\u0000",
      "{".repeat(5000),
      "[".repeat(5000) + "]".repeat(10),
      '"'.repeat(3000),
      "- - - - -\n  - :\n:::\n---\n...\n",
      "\uD800\uDFFF\uFFFD\u202E" + "ż".repeat(1000),
      "resource {\n}}}}}\n{{{{\n<<EOF\n",
      "FROM\nUSER\nENV =\nARG\nCOPY\nADD\n",
      gen(20_000, "{}[]():;=\"'` \n\t\\-|#$@*!<>abc0123456789", 77),
    ];
    for (const n of names) {
      for (const s of samples) {
        let r: unknown;
        expect(() => {
          r = runRules(n, s, { context: { isGitIgnored: () => false } });
        }).not.toThrow();
        expect(Array.isArray(r)).toBe(true);
      }
      expect(runRules(n, null as unknown as string)).toEqual([]);
      expect(runRules(n, 42 as unknown as string)).toEqual([]);
    }
  });

  test("a throwing gitignore callback is contained", () => {
    const ctx: RuleContext = {
      isGitIgnored: () => {
        throw new Error("boom");
      },
    };
    expect(runRules(".env", "A=b\n", { context: ctx })).toEqual([]);
  });
});

describe("wantsFile", () => {
  test("accepts files rules read and rejects the rest", () => {
    const yes = [
      "Dockerfile", "svc/Dockerfile.prod", "x.dockerfile", "docker-compose.override.yml", "compose.yaml", ".github/workflows/ci.yml",
      ".env", "app/.env.local", "package.json", "package-lock.json", ".npmrc", "requirements-dev.txt", "pip.conf", "Pipfile",
      "etc/ssh/sshd_config", "etc/ssh/sshd_config.d/10-x.conf", "etc/nginx/nginx.conf", "etc/nginx/sites-enabled/default",
      "k8s/deploy.yaml", "main.tf", "prod.tfvars", "src/app.py", "src/index.ts", "keys/id_rsa", "deploy/server.pem",
      "C:/repo/app/settings.py", "/home/u/repo/.git-credentials",
    ];
    const no = [
      "README.md", "logo.png", "dist/app.min.js", "dist/app.js.map", "yarn.lock", "Cargo.lock", "notes.txt", "pnpm-lock.yaml",
    ];
    for (const p of yes) expect([p, wantsFile(p, 1000)]).toEqual([p, true]);
    for (const p of no) expect([p, wantsFile(p, 1000)]).toEqual([p, false]);
  });

  test("size limits: 1 MB for most files, larger lockfiles allowed", () => {
    expect(wantsFile("src/app.py", 1024 * 1024)).toBe(true);
    expect(wantsFile("src/app.py", 1024 * 1024 + 1)).toBe(false);
    expect(wantsFile("package-lock.json", 8 * 1024 * 1024)).toBe(true);
    expect(wantsFile("package-lock.json", 64 * 1024 * 1024)).toBe(false);
    expect(wantsFile("", 10)).toBe(false);
  });
});

describe("performance", () => {
  const names = [DF, DC, WF, K8S, TF, SSHD, NGX, ".npmrc", "requirements.txt", ".env", "src/app.py", "src/app.js", "src/settings.py", "x.sh", "package.json"];

  test("a 1 MB pathological line is handled in under a second", () => {
    const line = ("curl ${{ github.event." + "a".repeat(40) + ":AA-----BEGIN AKIA " + '"=:'.repeat(20) + " |").repeat(9000).slice(0, 1024 * 1024);
    for (const n of names) {
      const t0 = performance.now();
      runRules(n, line, { context: { isGitIgnored: () => false } });
      expect([n, performance.now() - t0 < 1000]).toEqual([n, true]);
    }
  });

  test("1 MB of adversarial lines just under the line cap stays under a second", () => {
    const chunks = [
      "a".repeat(19_999),
      "curl ".repeat(3_999),
      "${{ github.event.".repeat(1_100),
      "x://".repeat(4_999),
      "- ".repeat(9_999),
      " ".repeat(19_990) + ":",
      "AKIA".repeat(4_999),
      "sk-ant-".repeat(2_800),
      '"a":'.repeat(4_999),
      "FROM a\\".repeat(2_500),
      "-k ".repeat(6_600),
      "{[(".repeat(6_600),
      "password=".repeat(2_200),
      "Access-Control-Allow-Origin ".repeat(700),
      "@:/".repeat(6_600),
    ];
    const lines: string[] = [];
    let size = 0;
    for (let i = 0; size < 1024 * 1024; i++) {
      const l = chunks[i % chunks.length] as string;
      lines.push(l);
      size += l.length + 1;
    }
    const content = lines.join("\n");
    for (const n of names) {
      const t0 = performance.now();
      runRules(n, content, { context: { isGitIgnored: () => false } });
      expect([n, performance.now() - t0 < 1000]).toEqual([n, true]);
    }
  });
});
