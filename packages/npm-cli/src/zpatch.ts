#!/usr/bin/env node
import { spawn } from "node:child_process";
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";
import { constants, createReadStream, createWriteStream } from "node:fs";
import { access, lstat, mkdir, mkdtemp, open, readdir, readFile, realpath, rename, rm, statfs } from "node:fs/promises";
import { createServer } from "node:http";
import { availableParallelism, homedir, machine, release, totalmem } from "node:os";
import { dirname, join, resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import { Readable, Transform, Writable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { pathToFileURL } from "node:url";
import { createGunzip } from "node:zlib";

const defaultBase = resolve(join(homedir(), ".zpatch"));
const base = resolve(process.env.ZPATCH_HOME || defaultBase);
const customHome = Boolean(process.env.ZPATCH_HOME && resolve(process.env.ZPATCH_HOME) !== defaultBase);
const bin = join(base, "bin");
const credentials = join(base, "credentials.json");
const profilesFile = join(base, "profiles.json");
const sessionsDir = join(base, "sessions");
const vaultDir = join(base, "vault");
const cacheDir = join(base, "cache");
const vaultService = "zpatch-cockpit";
const sha256 = /^[0-9a-f]{64}$/;
const versionPattern = /^[a-zA-Z0-9][\w.-]{0,63}$/;
const profileNamePattern = /^[a-z][a-z0-9-]{0,31}$/;
const secureNames = /^(?:BREVO_API_KEY|GOOGLE_APPLICATION_CREDENTIALS|GOOGLE_API_KEY|CLOUDFLARE_API_TOKEN|APPWRITE_API_KEY|ZPATCH_LICENSE|ZPATCH_TOKEN|ZPATCH_SIGNING_KEY|ZPATCH_BRIDGE_SECRET|ZPATCH_GCS_.*)$/;
const gatewayDefault = "https://usnode.zainriaz.dev";
const hubDefault = "https://hub.zainriaz.dev";

type ReleaseNote = {
  version: string;
  date: string;
  title: string;
  highlights: string[];
};

export const CHANGELOG: ReleaseNote[] = [
  {
    version: "0.7.26",
    date: "2026-12-30",
    title: "Your Hub can move",
    highlights: [
      "Servers are known by their own ID, so one that moved to a new address or SSH name stays the same server.",
      "Say once where your Hub runs: press f on /servers, or run zpatch servers hub NAME.",
      "Servers behind another server work in /fleet, with ProxyJump or ProxyCommand.",
    ],
  },
  {
    version: "0.7.25",
    date: "2026-12-28",
    title: "The same tools on many servers",
    highlights: [
      "/install: choose the tools first, then the servers, and install all of it in one go.",
      "Go, C, C++, Rust and Java now install on servers like Fly Sprites too.",
      "Leave the page while it works: /install brings you back, with a log for every server.",
      "Enter alone no longer deletes, and zpatch asks before it quits during an installation.",
    ],
  },
  {
    version: "0.7.24",
    date: "2026-12-27",
    title: "All your servers on one page",
    highlights: [
      "/servers, or Ctrl+G: every server and your Hub, with what each one has and lacks.",
      "Install, update or start what is missing on a server, right from that page.",
      "Use the whole cockpit on your Hub or any other server, and switch back at any time.",
      "An ended Hub sign-in is renewed where you are, and your work goes on.",
    ],
  },
  {
    version: "0.7.23",
    date: "2026-12-27",
    title: "Your tools on every server",
    highlights: [
      "A tool you build and approve once on your Hub runs on all your servers.",
      "/hub-studio sets up the Hub for your tools and their languages.",
      "zpatch fleet update brings the agents on your servers up to date, one server first.",
      "A failed or paused rollout says why, in the server's own words.",
    ],
  },
  {
    version: "0.7.22",
    date: "2026-12-26",
    title: "Sign-in fixed",
    highlights: [
      "The copy-code sign-in to the Hub works in /fleet, /account and zpatch login --hub --copy-code.",
      "Open in browser and Copy link are buttons on the /fleet sign-in page.",
      "The sign-in link opens and copies whole, wherever you click it.",
      "Pasting a code on /account and the mouse on /clients work.",
    ],
  },
  {
    version: "0.7.21",
    date: "2026-12-26",
    title: "Server packages",
    highlights: [
      "zpatch installs what your servers need: /fleet shows what each one lacks, such as 7-Zip, and adds it when you press Enter.",
      "Open /packages later to look again, or add a package of your own by name.",
      "Nothing is removed, no service is restarted, and the server finishes even if your connection drops.",
      "From a shell: zpatch fleet packages all, then zpatch fleet packages add SERVER.",
    ],
  },
  {
    version: "0.7.20",
    date: "2026-12-26",
    title: "MCPs in your AI clients",
    highlights: [
      "Open /clients to set up the Hub, Tool Studio and Docs MCPs in Claude Code, Codex, Cursor, Antigravity, Copilot, OpenCode, Gemini CLI and Devin, one press each.",
      "New: the Docs MCP. Your agents look up how zpatch works before they build.",
      "Signing in is its own step and asks before it opens your browser.",
      "Fixed on Windows: agents keep their Tool Studio after updates. If you connected one with v0.7.19, run zpatch clients add studio once.",
    ],
  },
  {
    version: "0.7.19",
    date: "2026-12-26",
    title: "Tool Studio",
    highlights: [
      "Your coding agent can build its own tools: tested in a sandbox, approved by you where it matters, live in every connected agent without a restart.",
      "Open /studio to switch any tool on or off, sort, edit and publish tools, and install the languages they are written in.",
      "Run a studio next to a Hub to share tools with the whole team.",
      "Native builds for Intel Macs, next to Apple silicon.",
    ],
  },
  {
    version: "0.7.18",
    date: "2026-12-26",
    title: "One Row per Server in Fleet Setup",
    highlights: [
      "Fleet setup lists each server once, so probing a host that is already on the Hub finishes instead of running for ever.",
      "The cursor and an open trust panel stay on their server when the node list changes.",
    ],
  },
  {
    version: "0.7.17",
    date: "2026-12-26",
    title: "Clear Roles in Fleet Setup",
    highlights: [
      "Fleet setup shows each host's role and its live status in separate columns, so a spoke that is online still reads as a spoke.",
      "Marking a row as the Hub now says that setup skips it and installs nothing there.",
    ],
  },
  {
    version: "0.7.16",
    date: "2026-12-25",
    title: "Sign-ins Survive a Server Restart",
    highlights: [
      "A server restart in the middle of a token refresh no longer signs you out. Real replays still do.",
      "If the account cannot be checked for a moment, the server asks the app to try again and keeps the login.",
    ],
  },
  {
    version: "0.7.15",
    date: "2026-12-24",
    title: "Signed Agent Updates, Readable Docs for Agents",
    highlights: [
      "Fleet agents can update themselves from a signed release, and go back to the previous binary if a check fails.",
      "The launcher opens sessions that the cockpit sealed on Windows, and zpatch programs no longer refresh the same session at the same time.",
      "Release downloads use signed, single-use tickets.",
      "The docs' llms.txt links work, and agents get clean Markdown for every page.",
    ],
  },
  {
    version: "0.7.14",
    date: "2026-12-12",
    title: "Docs Page Analytics, Public Release",
    highlights: [
      "Ships v0.7.13 to every channel: docs MCP analytics, the Codex docs-mcp fix and the sparse-copy disk fix.",
      "Cookieless, self-hosted page analytics for the docs (Umami on the Hub, first-party paths only).",
      "The docs MCP report prints its PDF on the server, splits server errors from client errors and never projects from less than a day of data.",
      "The MCP tool table reads correctly in the Markdown that agents get.",
    ],
  },
  {
    version: "0.7.13",
    date: "2026-12-11",
    title: "Docs MCP Analytics",
    highlights: [
      "Docs MCP analytics: a private per-request access log, a load test that measures the warm cache against no cache in CPU, memory and bytes, and a Firecrawl-written report printed to PDF.",
      "Codex shows the docs MCP as connected: use https://docs-mcp.zainriaz.dev/mcp, which needs no sign-in.",
      "Atomic copy no longer fills the disk when the source is a sparse file.",
    ],
  },
  {
    version: "0.7.12",
    date: "2026-12-11",
    title: "Docs Search Fix",
    highlights: [
      "Docs MCP search: asking which tools the docs MCP has now returns the Tools section, because multi-word aliases such as Model Context Protocol count only as a whole.",
      "Includes v0.7.11 (Hub only until now): the docs MCP's own host and the new Connect your agent page.",
    ],
  },
  {
    version: "0.7.11",
    date: "2026-12-11",
    title: "Docs MCP Launch",
    highlights: [
      "The docs MCP has its own host, https://docs-mcp.zainriaz.dev/mcp, with no OAuth metadata, so Codex connects without a login prompt.",
      "Connect your agent shows real agent icons, each client's exact config file for your OS, a merge that keeps your other servers, one-click Cursor and VS Code installs, and a prompt your agent can follow.",
      "Sharper docs MCP answers: find_patterns returns only strong matches with scores, kinds accepts everyday names, and include_text says when a section came back whole.",
    ],
  },
  {
    version: "0.7.10",
    date: "2026-12-11",
    title: "Connect Your Agent",
    highlights: [
      "The docs announce the docs MCP and open with it, and a four-step flow connects Claude Code, Codex, Cursor, VS Code, OpenCode, Gemini CLI or Antigravity, with a live search right on the page.",
      "The local stack keeps the cache engine that owns its data, so installing Valkey next to it no longer stops the platform.",
    ],
  },
  {
    version: "0.7.9",
    date: "2026-12-11",
    title: "Go Security Update",
    highlights: [
      "Built with Go 1.27.5 and golang.org/x/net v0.64.0, fixing six Go advisories published on 11 December 2026.",
      "The cockpit shows its real version in /whats-new and zpatch map headers (it said 0.7.5).",
    ],
  },
  {
    version: "0.7.8",
    date: "2026-12-11",
    title: "Docs MCP Fixes",
    highlights: [
      "The docs MCP accepts bundles with embeddings again: the model is matched by the SHA-256 of its weights, not its name.",
      "Opening hub.zainriaz.dev/docs/mcp in a browser shows the docs page again; MCP clients still get the endpoint.",
    ],
  },
  {
    version: "0.7.7",
    date: "2026-12-10",
    title: "Docs MCP, Codebase Map & Agent Skills",
    highlights: [
      "Added a read-only docs MCP at hub.zainriaz.dev/docs/mcp: search, pages, workflows, slides and design patterns from a signed bundle, with a Valkey warm cache.",
      "Added `zpatch map`, a token-budgeted map of any codebase's definitions and most-used symbols, with a local MCP server (`zpatch map --mcp`).",
      "Added the zpatch-docs-research, zpatch-mcp-builder and zpatch-codebase-map skills and the zpatch-docs agent plugin for Claude Code, Codex, OpenCode, Gemini CLI and Antigravity.",
      "Docs pages now answer `Accept: text/markdown` with Markdown, and Firecrawl renders the live pages at build time.",
    ],
  },
  {
    version: "0.7.6",
    date: "2026-12-10",
    title: "Public Docs Platform, Fleet Hub Infrastructure in Git & Update Loop Fix",
    highlights: [
      "Fixed a runaway `zpatch update --check` loop on provisioned nodes, where the cockpit handed update back to the native CLI; hand-offs are now marked and never repeat.",
      "Updated serde_json to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650).",
      "Rebuilt the public docs at hub.zainriaz.dev/docs with lossless 4K slides served from the docs host, share cards, and versioned link previews.",
      "Added the Fleet Hub host configuration to git (units, settings templates, checksummed install with rollback, headless spoke enrollment, encrypted R2 backups).",
    ],
  },
  {
    version: "0.7.5",
    date: "2026-12-05",
    title: "CLI Auth Vault, Redis State Cache, Live Fleet DB Sync & Setup Hub",
    highlights: [
      "Eliminated duplicate `zpatch update` downloads via verified legacy bundle digest backfill, persisted refresh tokens, and automatic npm launcher drift checks.",
      "Added OS keychain envelope encryption (Windows Credential Manager, macOS Keychain, Linux Secret Service, and 0600 headless fallback) with multi-profile support (`zpatch login`, `logout`, `whoami`, `profile`).",
      "Added 5-minute Redis state caching (`GET /api/cli/state` + ETag `304`), `O(1)` generation invalidation, Redis Pub/Sub SSE push (`/api/cli/events`), Appwrite Realtime WebSocket listener, and CLI activity logging.",
      "Connected `/fleet`, `/lifecycle`, `/setup`, and `/mcp` directly to live Hub DB & Appwrite `fleet_node_index` state with search, sort, filters, and node detail/revoke dialogs.",
      "Rebuilt `/setup` (`zpatch setup`) as an end-to-end interactive Workflow Hub indexing all shipped features with a live onboarding checklist.",
      "Fixed AI Chat `Post \"/api/v1/chat/stream\": unsupported protocol scheme \"\"` in local mode and fixed double `.zpatch` path & dropped discovery events in `/lifecycle`.",
      "Accelerated `zpatch optimize` on Windows/WSL/Linux/macOS by caching WMI/CIM/sysctl lookups inside the 24h cache window, merging PowerShell probes into one timed call, and removing per-4KiB `posix_fadvise` thrashing; enabled local `/optimize` in the TUI.",
      "Added `zpatch --uninstall`, `zpatch whats-new` / `changelog` (`--whats-new`), and `/whats-new` TUI screen with first-run update banner.",
    ],
  },
  {
    version: "0.7.4",
    date: "2026-12-05",
    title: "Repo-Wide CI & Lint Hardening and Full Fleet Rollout",
    highlights: [
      "Cleared every Biome, TypeScript, and Go diagnostic repo-wide (0 errors, 0 warnings).",
      "Fixed R1 `tui.Box` command-palette wait loop in `cockpit.py`, 100x32 focused dashboard card title clipping, `fleetLab` goroutine drain, and bounded `agent-bridge` SIGTERM shutdown.",
      "Added per-refresh-token in-flight lock and 30s concurrency grace window in `auth-server`.",
      "Rolled out v0.7.4 across usnode (including `zpatch-platform.service` with 24h access TTL), usnode1-usnode4, sg1-sg4, GCS, and npm.",
    ],
  },
  {
    version: "0.7.3",
    date: "2026-12-05",
    title: "Software & Fleet Lifecycle Suite and zpatcher Alias",
    highlights: [
      "Added `zpatcher` binary alias alongside `zpatch` and plain `zpatch` auto-login on first run.",
      "Introduced 3-tab `/lifecycle` screen (Nodes removal, Hub-only removal preserving Cloudflare Tunnel, Software verify/update/uninstall).",
      "Added `zpatch status`, `zpatch uninstall`, `zpatch update --check/--force/--json`, and `zpatch config hub`.",
    ],
  },
  {
    version: "0.7.2",
    date: "2026-12-04",
    title: "Rolling 24h Access Tokens & ChaiUI Glassmorphism Auth Portal",
    highlights: [
      "Raised rolling access JWT lifetime to 24h with 30-day consent grants and browser sessions.",
      "Shipped ChaiUI x Apple Glassmorphism (Dark & Light) web console embedded in `zpatch-auth`.",
      "Raised Appwrite live `user_profiles.max_token_ttl_seconds` schema cap to 2,592,000s (30 days).",
    ],
  },
];

async function readLauncherVersion(): Promise<string> {
  try {
    const raw = await readFile(new URL("../package.json", import.meta.url), "utf8");
    const parsed = JSON.parse(raw);
    return typeof parsed?.version === "string" ? parsed.version : "unknown";
  } catch {
    return "unknown";
  }
}

export function compareSemver(a: string, b: string): number {
  const parse = (v: string) => v.replace(/^v/, "").split("-")[0].split(".").map(n => Number.parseInt(n, 10) || 0);
  const pa = parse(a);
  const pb = parse(b);
  for (let i = 0; i < 3; i++) {
    if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) > (pb[i] ?? 0) ? 1 : -1;
  }
  return 0;
}

function scrubEnv(extra?: Record<string, string>): Record<string, string | undefined> {
  const clean = Object.fromEntries(Object.entries(process.env).filter(([key]) => !secureNames.test(key)));
  return extra ? { ...clean, ...extra } : clean;
}

function runSubprocess(program: string, args: string[], opts: { stdin?: string; timeoutMs?: number; env?: Record<string, string | undefined> } = {}): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise(resolveRun => {
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(program, args, {
        stdio: [opts.stdin !== undefined ? "pipe" : "ignore", "pipe", "pipe"],
        env: opts.env ?? scrubEnv(),
        windowsHide: true,
      });
    } catch {
      return resolveRun({ code: null, stdout: "", stderr: "spawn failed" });
    }
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill();
      resolveRun({ code: null, stdout, stderr: "timeout" });
    }, opts.timeoutMs ?? 8_000);
    child.stdout?.on("data", (chunk: Buffer) => {
      if (stdout.length < 65536) stdout += chunk.toString("utf8");
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      if (stderr.length < 16384) stderr += chunk.toString("utf8");
    });
    child.once("error", () => {
      clearTimeout(timer);
      resolveRun({ code: null, stdout, stderr: "error" });
    });
    child.once("exit", (code: number | null) => {
      clearTimeout(timer);
      resolveRun({ code, stdout, stderr });
    });
    if (opts.stdin !== undefined && child.stdin) {
      child.stdin.on("error", () => {});
      child.stdin.end(opts.stdin, "utf8");
    }
  });
}

function verifyNativeVersion(executable: string): Promise<string | null> {
  return runSubprocess(executable, ["--version"], { timeoutMs: 5_000 }).then(({ code, stdout }) => {
    if (code !== 0) return null;
    const match = stdout.trim().match(/^zpatch\s+([0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9.-]+)?)$/);
    return match ? match[1] : null;
  });
}

export function detectDevice(os: string, arch: string, glibc?: string, objects = "") {
  const platform = `${os}-${arch}`;
  if (!["linux-x64", "linux-arm64", "darwin-arm64", "darwin-x64", "win32-x64"].includes(platform))
    throw Error("supported platforms are linux-x64, linux-arm64, darwin-arm64, darwin-x64 and win32-x64");
  if (os !== "linux") return { platform, arch, libc: null };
  const libc = glibc ? "glibc" : /(?:ld-musl-|libc\.musl-)/.test(objects) ? "musl" : null;
  if (!libc) throw Error("could not determine Linux libc");
  return { platform, arch, libc };
}

async function device() {
  if (process.platform !== "linux") return detectDevice(process.platform, process.arch);
  const report = process.report.getReport() as { header?: { glibcVersionRuntime?: string }; sharedObjects?: string[] };
  const maps = report.header?.glibcVersionRuntime ? "" : await readFile("/proc/self/maps", "utf8").catch(() => "");
  return detectDevice(process.platform, process.arch, report.header?.glibcVersionRuntime, [...(report.sharedObjects ?? []), maps].join("\n"));
}

type Credentials = {
  gateway: string;
  hub?: string;
  profile?: string;
  version: string;
  platform: string;
  sha256: string;
  bundle_sha256?: string;
  install?: string;
  token?: string;
  token_ref?: "keychain" | "file" | "legacy";
  vault_backend?: string;
  expires: number;
  grant_expires?: number;
  username?: string;
  email?: string;
  access_mode?: string;
  scopes?: string[];
  issuer?: string;
  resource?: string;
};

type Session = {
  token: string;
  expires: number;
  refresh_token?: string;
  client_id?: string;
  issuer?: string;
  token_endpoint?: string;
  revocation_endpoint?: string;
  userinfo_endpoint?: string;
  resource?: string;
  scopes?: string[];
  grant_expires?: number;
  username?: string;
  display_name?: string;
  email?: string;
  access_mode?: string;
  fleet_team?: string;
  fleet_actor?: string;
  hub_id?: string;
  provider?: string;
};

type ProfileMeta = {
  name: string;
  gateway: string;
  hub: string;
  issuer?: string;
  username?: string;
  display_name?: string;
  email?: string;
  access_mode?: string;
  fleet_team?: string;
  vault_kind?: string;
  vault_backend?: string;
  updated_at: string;
};

type ProfileIndex = {
  version: 1;
  active: string;
  profiles: Record<string, ProfileMeta>;
};

type KeyRecord = {
  zpatch_session_key: 1;
  generation: string;
  key: string;
};

type SealedEnvelope = {
  v: 1;
  profile: string;
  generation: string;
  nonce: string;
  tag: string;
  data: string;
};

type InstallOptions = {
  checkOnly?: boolean;
  force?: boolean;
  json?: boolean;
  isUpdate?: boolean;
  reauth?: boolean;
  noSelfUpdate?: boolean;
  profile?: string;
  loginTarget?: "gateway" | "hub";
};

async function digest(path: string) {
  const hash = createHash("sha256");
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest("hex");
}

function loopback(url: URL) {
  return ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
}

function endpoint(raw: string) {
  const url = new URL(raw);
  if ((url.protocol !== "https:" && !(url.protocol === "http:" && loopback(url))) ||
      url.username || url.password || url.search || url.hash || url.pathname !== "/")
    throw Error("gateway and issuer must be HTTPS origins (HTTP is allowed on loopback)");
  return url;
}

async function atomicWritePrivate(path: string, content: string) {
  await privateDirectory(dirname(path), true);
  const tmp = join(dirname(path), `.tmp-${randomBytes(10).toString("hex")}`);
  try {
    const out = await open(tmp, "wx", 0o600);
    try {
      await out.writeFile(content, "utf8");
      await out.sync();
    } finally {
      await out.close();
    }
    await rename(tmp, path);
  } finally {
    await rm(tmp, { force: true }).catch(() => {});
  }
}

async function readCredentialsFile(): Promise<Credentials | null> {
  return readFile(credentials, "utf8")
    .then(raw => JSON.parse(raw) as Credentials)
    .catch((error: NodeJS.ErrnoException) => {
      if (error.code === "ENOENT") return null;
      throw error;
    });
}

async function readProfileIndex(): Promise<ProfileIndex> {
  try {
    const raw = await readFile(profilesFile, "utf8");
    const parsed = JSON.parse(raw) as Partial<ProfileIndex>;
    if (parsed && typeof parsed.active === "string" && parsed.profiles && typeof parsed.profiles === "object") {
      return { version: 1, active: profileNamePattern.test(parsed.active) ? parsed.active : "default", profiles: parsed.profiles };
    }
  } catch { /* Initialize fresh profile index on demand. */ }
  return { version: 1, active: "default", profiles: {} };
}

async function writeProfileIndex(index: ProfileIndex) {
  await atomicWritePrivate(profilesFile, `${JSON.stringify(index, null, 2)}\n`);
}

function validateProfileName(name: string): string {
  const cleaned = name.trim().toLowerCase();
  if (!profileNamePattern.test(cleaned)) {
    throw Error("profile name must match ^[a-z][a-z0-9-]{0,31}$");
  }
  return cleaned;
}

function sessionVaultKeyName(profile: string, kind: "gateway" | "hub" = "gateway"): string {
  return kind === "hub" ? `hub-${profile}` : `session-${profile}`;
}

function shouldUseOSKeychain(): boolean {
  const mode = (process.env.ZPATCH_VAULT || "").trim().toLowerCase();
  if (mode === "file" || mode === "session") return false;
  if (mode === "keychain") return true;
  // Never touch the user's real OS keychain during isolated temporary-home test runs.
  if (customHome) return false;
  return true;
}

async function findCockpitHelper(): Promise<string | null> {
  const saved = await readCredentialsFile().catch(() => null);
  if (!saved?.install) return null;
  const name = process.platform === "win32" ? "zpatch-cockpit.exe" : "zpatch-cockpit";
  const candidate = join(saved.install, name);
  const ok = await lstat(candidate).then(st => st.isFile(), () => false);
  return ok ? candidate : null;
}

async function osVaultGet(entry: string): Promise<{ value: string; backend: string } | null> {
  if (!shouldUseOSKeychain()) return null;
  if (process.platform === "darwin") {
    const res = await runSubprocess("/usr/bin/security", ["find-generic-password", "-s", vaultService, "-a", entry, "-w"]);
    if (res.code === 0 && res.stdout.trim()) return { value: res.stdout.trim(), backend: "macOS Keychain" };
    return null;
  }
  if (process.platform === "linux") {
    if (!process.env.DBUS_SESSION_BUS_ADDRESS && !process.env.XDG_RUNTIME_DIR) return null;
    const res = await runSubprocess("secret-tool", ["lookup", "service", vaultService, "name", entry]);
    if (res.code === 0 && res.stdout.trim()) return { value: res.stdout.trim(), backend: "Linux Secret Service" };
    return null;
  }
  if (process.platform === "win32") {
    const helper = await findCockpitHelper();
    if (helper) {
      const res = await runSubprocess(helper, ["vault", "get", entry], { timeoutMs: 4_000 });
      if (res.code === 0 && res.stdout.trim()) return { value: res.stdout.trim(), backend: "Windows Credential Manager" };
    }
  }
  return null;
}

async function osVaultSet(entry: string, value: string): Promise<string | null> {
  if (!shouldUseOSKeychain()) return null;
  if (process.platform === "darwin") {
    const script = `add-generic-password -U -s ${vaultService} -a ${entry} -w "${value.replace(/["\\]/g, "\\$&")}"\n`;
    const res = await runSubprocess("/usr/bin/security", ["-i"], { stdin: script });
    if (res.code === 0) return "macOS Keychain";
    return null;
  }
  if (process.platform === "linux") {
    if (!process.env.DBUS_SESSION_BUS_ADDRESS && !process.env.XDG_RUNTIME_DIR) return null;
    const res = await runSubprocess("secret-tool", ["store", `--label=zpatch (${entry})`, "service", vaultService, "name", entry], { stdin: value });
    if (res.code === 0) return "Linux Secret Service";
    return null;
  }
  if (process.platform === "win32") {
    const helper = await findCockpitHelper();
    if (helper) {
      const res = await runSubprocess(helper, ["vault", "set", entry], { stdin: value, timeoutMs: 4_000 });
      if (res.code === 0) return "Windows Credential Manager";
    }
  }
  return null;
}

async function osVaultDelete(entry: string): Promise<void> {
  if (!shouldUseOSKeychain()) return;
  if (process.platform === "darwin") {
    await runSubprocess("/usr/bin/security", ["delete-generic-password", "-s", vaultService, "-a", entry]).catch(() => {});
  } else if (process.platform === "linux") {
    if (process.env.DBUS_SESSION_BUS_ADDRESS || process.env.XDG_RUNTIME_DIR) {
      await runSubprocess("secret-tool", ["clear", "service", vaultService, "name", entry]).catch(() => {});
    }
  } else if (process.platform === "win32") {
    const helper = await findCockpitHelper();
    if (helper) {
      await runSubprocess(helper, ["vault", "delete", entry], { timeoutMs: 4_000 }).catch(() => {});
    }
  }
}

// On Windows the cockpit and zpatch Desktop seal `vault/<entry>.key` with DPAPI
// for the current user (entropy "zpatch-cockpit/vault/v1",
// services/tui-go/internal/state/vault_windows.go). The launcher's own file
// vault writes plain JSON (0600). Read both, so a session sealed by the
// cockpit or the desktop opens here and is never mistaken for a missing key.
const dpapiEntropy = "zpatch-cockpit/vault/v1";

async function readVaultKeyFile(path: string): Promise<string> {
  const raw = await readFile(path);
  const text = raw.toString("utf8").trimStart();
  if (text.startsWith("{")) return raw.toString("utf8");
  if (process.platform !== "win32") throw Error("vault key file is not JSON");
  const powershell = join(process.env.SystemRoot || "C:/Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const script = "Add-Type -AssemblyName System.Security;" +
    "$b=[Convert]::FromBase64String([Console]::In.ReadToEnd().Trim());" +
    `$e=[Text.Encoding]::UTF8.GetBytes('${dpapiEntropy}');` +
    "[Console]::Out.Write([Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Unprotect($b,$e,'CurrentUser')))";
  const res = await runSubprocess(powershell, ["-NoProfile", "-NonInteractive", "-Command", script], {
    stdin: raw.toString("base64"),
    timeoutMs: 15_000,
    env: { SystemRoot: process.env.SystemRoot, PATH: process.env.PATH, USERPROFILE: process.env.USERPROFILE, APPDATA: process.env.APPDATA, LOCALAPPDATA: process.env.LOCALAPPDATA, TEMP: process.env.TEMP, TMP: process.env.TMP },
  });
  if (res.code !== 0 || !res.stdout.trim()) throw Error("DPAPI could not open the vault key file");
  return Buffer.from(res.stdout.trim(), "base64").toString("utf8");
}

async function readOrCreateVaultKey(entry: string): Promise<{ record: KeyRecord; kind: "keychain" | "file"; backend: string }> {
  const fromOS = await osVaultGet(entry);
  if (fromOS) {
    try {
      const parsed = JSON.parse(fromOS.value) as KeyRecord;
      if (parsed.zpatch_session_key === 1 && parsed.generation && Buffer.from(parsed.key, "base64").length === 32) {
        return { record: parsed, kind: "keychain", backend: fromOS.backend };
      }
    } catch { /* Replace unreadable record below. */ }
  }
  const keyPath = join(vaultDir, `${entry}.key`);
  try {
    const raw = await readVaultKeyFile(keyPath);
    const parsed = JSON.parse(raw) as KeyRecord;
    if (parsed.zpatch_session_key === 1 && parsed.generation && Buffer.from(parsed.key, "base64").length === 32) {
      // Promote to OS keychain once the native helper is available.
      const promoted = await osVaultSet(entry, raw);
      if (promoted) {
        await rm(keyPath, { force: true }).catch(() => {});
        return { record: parsed, kind: "keychain", backend: promoted };
      }
      return { record: parsed, kind: "file", backend: "owner-only file (0600)" };
    }
  } catch { /* Generate fresh key below. */ }
  const record: KeyRecord = {
    zpatch_session_key: 1,
    generation: randomBytes(12).toString("hex"),
    key: randomBytes(32).toString("base64"),
  };
  const serialized = JSON.stringify(record);
  const backend = await osVaultSet(entry, serialized);
  if (backend) {
    await rm(keyPath, { force: true }).catch(() => {});
    return { record, kind: "keychain", backend };
  }
  await atomicWritePrivate(keyPath, serialized);
  return { record, kind: "file", backend: "owner-only file (0600)" };
}

async function saveSealedSession(profile: string, session: Session, kind: "gateway" | "hub" = "gateway"): Promise<{ ref: "keychain" | "file"; backend: string }> {
  const entry = sessionVaultKeyName(profile, kind);
  const { record, kind: ref, backend } = await readOrCreateVaultKey(entry);
  const key = Buffer.from(record.key, "base64");
  const nonce = randomBytes(12);
  const aad = Buffer.from(`zpatch/session/v1\0${entry}\0${record.generation}`, "utf8");
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(aad);
  const plain = Buffer.from(JSON.stringify(session), "utf8");
  const encrypted = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();
  const env: SealedEnvelope = {
    v: 1,
    profile: entry,
    generation: record.generation,
    nonce: nonce.toString("base64"),
    tag: tag.toString("base64"),
    data: encrypted.toString("base64"),
  };
  await atomicWritePrivate(join(sessionsDir, `${entry}.session.json`), JSON.stringify(env));
  return { ref, backend };
}

async function loadSealedSession(profile: string, kind: "gateway" | "hub" = "gateway"): Promise<{ session: Session; ref: "keychain" | "file"; backend: string } | null> {
  const entry = sessionVaultKeyName(profile, kind);
  const sessionPath = join(sessionsDir, `${entry}.session.json`);
  let env: SealedEnvelope;
  try {
    env = JSON.parse(await readFile(sessionPath, "utf8")) as SealedEnvelope;
  } catch {
    return null;
  }
  if (env.v !== 1 || env.profile !== entry || !env.generation) return null;
  let record: KeyRecord | null = null;
  let ref: "keychain" | "file" = "file";
  let backend = "owner-only file (0600)";
  const fromOS = await osVaultGet(entry);
  if (fromOS) {
    try {
      const parsed = JSON.parse(fromOS.value) as KeyRecord;
      if (parsed.generation === env.generation) {
        record = parsed;
        ref = "keychain";
        backend = fromOS.backend;
      }
    } catch { /* Try file fallback below. */ }
  }
  if (!record) {
    try {
      const parsed = JSON.parse(await readVaultKeyFile(join(vaultDir, `${entry}.key`))) as KeyRecord;
      if (parsed.generation === env.generation) record = parsed;
    } catch {
      return null;
    }
  }
  if (!record) return null;
  try {
    const key = Buffer.from(record.key, "base64");
    const nonce = Buffer.from(env.nonce, "base64");
    const tag = Buffer.from(env.tag, "base64");
    const data = Buffer.from(env.data, "base64");
    const aad = Buffer.from(`zpatch/session/v1\0${entry}\0${env.generation}`, "utf8");
    const decipher = createDecipheriv("aes-256-gcm", key, nonce);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    const plain = Buffer.concat([decipher.update(data), decipher.final()]).toString("utf8");
    const parsed = JSON.parse(plain) as Session;
    if (typeof parsed.token !== "string" || !parsed.token) return null;
    return { session: parsed, ref, backend };
  } catch {
    return null;
  }
}

async function deleteSealedSession(profile: string, kind: "gateway" | "hub" = "gateway") {
  const entry = sessionVaultKeyName(profile, kind);
  await osVaultDelete(entry);
  await rm(join(vaultDir, `${entry}.key`), { force: true }).catch(() => {});
  await rm(join(sessionsDir, `${entry}.session.json`), { force: true }).catch(() => {});
}

async function jsonRequest(url: URL, opts: RequestInit = {}) {
  const response = await fetch(url, { ...opts, redirect: "error", signal: AbortSignal.timeout(20_000) });
  if (!response.ok) {
    await response.body?.cancel();
    throw Error(`request failed with HTTP ${response.status}`);
  }
  const chunks: Uint8Array[] = [];
  let size = 0;
  if (!response.body) throw Error("missing JSON response");
  const reader = response.body.getReader();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > 256 * 1024) throw Error("oversized JSON response");
      chunks.push(value);
    }
  } finally {
    await reader.cancel();
  }
  try { return JSON.parse(Buffer.concat(chunks).toString("utf8")); }
  catch { throw Error("invalid JSON response"); }
}

function post(payload: Record<string, unknown>): RequestInit {
  return { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload) };
}

async function privateInput(label: string, signal?: AbortSignal) {
  if (!process.stdin.isTTY) throw Error("set ZPATCH_TOKEN or ZPATCH_LICENSE for unattended login");
  const prompt = createInterface({
    input: process.stdin, terminal: true,
    output: new Writable({ write(_chunk, _encoding, done) { done(); } }),
  });
  const cancelled = new AbortController();
  prompt.once("SIGINT", () => cancelled.abort());
  prompt.once("close", () => cancelled.abort());
  try {
    const answer = prompt.question("", { signal: signal ? AbortSignal.any([signal, cancelled.signal]) : cancelled.signal });
    process.stderr.write(label);
    return await answer;
  } catch (error) {
    if (cancelled.signal.aborted && !signal?.aborted) throw Error("Sign-in cancelled.");
    throw error;
  }
  finally { prompt.close(); process.stderr.write("\n"); }
}

export function browserCommand(platform: string, url: string, env: NodeJS.ProcessEnv) {
  if (env.SSH_CONNECTION || env.SSH_TTY || env.SSH_CLIENT) return null;
  if (platform === "win32") return ["rundll32.exe", "url.dll,FileProtocolHandler", url];
  if (platform === "darwin") return ["open", url];
  if (env.WSL_DISTRO_NAME) return ["rundll32.exe", "url.dll,FileProtocolHandler", url];
  if (env.DISPLAY || env.WAYLAND_DISPLAY) return ["xdg-open", url];
  return null;
}

function openBrowser(url: URL): Promise<boolean> {
  const command = browserCommand(process.platform, url.href, process.env);
  if (!command) return Promise.resolve(false);
  const [program, ...args] = command;
  return new Promise(resolveOpen => {
    const child = spawn(program, args, { stdio: "ignore", windowsHide: true });
    child.once("error", () => resolveOpen(false));
    child.once("spawn", () => resolveOpen(true));
    child.unref();
  });
}

export function terminalCode(input: string, redirect: URL, issuer: string, state: string): string | undefined {
  const value = input.trim();
  if (value.length > 2048) return;
  try {
    if (redirect.protocol === "https:") {
      if (!/^[A-Za-z0-9_-]+$/.test(value)) return;
      const result = JSON.parse(Buffer.from(value, "base64url").toString("utf8"));
      if (result?.iss === issuer && result?.state === state && typeof result?.code === "string" &&
          /^[A-Za-z0-9_-]{43}$/.test(result.code)) return result.code;
    } else {
      const url = new URL(value);
      if (url.origin === redirect.origin && url.pathname === redirect.pathname && !url.username && !url.password &&
          !url.hash && !url.searchParams.has("error") &&
          url.searchParams.getAll("state").length === 1 && url.searchParams.get("state") === state &&
          url.searchParams.getAll("iss").length === 1 && url.searchParams.get("iss") === issuer &&
          url.searchParams.getAll("code").length === 1) {
        const code = url.searchParams.get("code");
        if (code && /^[A-Za-z0-9_-]{43}$/.test(code)) return code;
      }
    }
  } catch { /* Ask for a code from the current sign-in attempt. */ }
}

async function readTerminalCode(redirect: URL, issuer: string, state: string, signal: AbortSignal) {
  const manual = redirect.protocol === "https:";
  for (;;) {
    const input = await privateInput(manual ? "Paste authorization code (hidden), then press Enter: " :
      "If the browser cannot return here, paste the full callback URL (hidden), then press Enter: ", signal);
    const code = terminalCode(input, redirect, issuer, state);
    if (code) return code;
    console.error("That response does not match this sign-in. Copy it from the browser or verified email for this terminal.");
  }
}

async function enrichUserInfo(session: Session): Promise<Session> {
  if (!session.userinfo_endpoint || !session.token) return session;
  try {
    const info = await jsonRequest(new URL(session.userinfo_endpoint), {
      headers: { Authorization: `Bearer ${session.token}` },
    });
    if (typeof info.username === "string") session.username = info.username;
    else if (typeof info.sub === "string") session.username = info.sub;
    if (typeof info.display_name === "string") session.display_name = info.display_name;
    if (typeof info.email === "string") session.email = info.email;
    if (typeof info.access_mode === "string") session.access_mode = info.access_mode;
    if (typeof info.fleet_team === "string") session.fleet_team = info.fleet_team;
    if (typeof info.fleet_actor === "string") session.fleet_actor = info.fleet_actor;
    if (typeof info.hub_id === "string") session.hub_id = info.hub_id;
    if (typeof info.identity_provider === "string") session.provider = info.identity_provider;
    if (Array.isArray(info.scopes)) session.scopes = info.scopes.filter((s: unknown): s is string => typeof s === "string");
    if (typeof info.grant_expires_at === "string") {
      const ts = Date.parse(info.grant_expires_at);
      if (Number.isFinite(ts)) session.grant_expires = Math.floor(ts / 1000);
    }
  } catch { /* Older auth servers may not expose /userinfo yet. */ }
  return session;
}

async function recordRemoteActivity(session: Session, action: string, target: string, status = "ok", clientVersion = "") {
  if (!session.issuer || !session.token) return;
  try {
    const url = new URL("/api/cli/activity", session.issuer);
    const res = await fetch(url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${session.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        action,
        target,
        status,
        client_version: clientVersion,
        platform: `${process.platform}-${process.arch}`,
      }),
      redirect: "error",
      signal: AbortSignal.timeout(3_000),
    });
    await res.body?.cancel();
  } catch { /* Activity logging is strictly best-effort and non-blocking. */ }
}

async function refreshSession(current: Session): Promise<Session | null> {
  if (!current.refresh_token || !current.token_endpoint || !current.client_id) return null;
  try {
    const params = new URLSearchParams({
      grant_type: "refresh_token",
      client_id: current.client_id,
      refresh_token: current.refresh_token,
    });
    if (current.resource) params.set("resource", current.resource);
    const rotated = await jsonRequest(new URL(current.token_endpoint), {
      method: "POST",
      body: params,
    });
    if (typeof rotated.access_token !== "string" || !Number.isFinite(rotated.expires_in)) return null;
    const next: Session = {
      ...current,
      token: rotated.access_token,
      expires: Math.floor(Date.now() / 1000) + rotated.expires_in,
      refresh_token: typeof rotated.refresh_token === "string" ? rotated.refresh_token : current.refresh_token,
    };
    if (typeof rotated.scope === "string" && rotated.scope.trim()) {
      next.scopes = rotated.scope.trim().split(/\s+/);
    }
    return next;
  } catch {
    return null;
  }
}

async function revokeSessionRemote(current: Session): Promise<boolean> {
  if (!current.revocation_endpoint || !current.client_id) return false;
  const tok = current.refresh_token || current.token;
  if (!tok) return false;
  try {
    const params = new URLSearchParams({
      client_id: current.client_id,
      token: tok,
      token_type_hint: current.refresh_token ? "refresh_token" : "access_token",
    });
    const res = await fetch(new URL(current.revocation_endpoint), {
      method: "POST",
      body: params,
      redirect: "error",
      signal: AbortSignal.timeout(6_000),
    });
    await res.body?.cancel();
    return res.ok;
  } catch {
    return false;
  }
}

export async function oauth(
  server: URL,
  launchBrowser: ((url: URL) => Promise<boolean>) | false = openBrowser,
  forceCode = false,
  requestedScope?: string,
): Promise<Session> {
  const resource = new URL("/mcp", server).href;
  const prm = await jsonRequest(new URL("/.well-known/oauth-protected-resource/mcp", server));
  if (prm.resource !== resource || typeof prm.authorization_servers?.[0] !== "string")
    throw Error("gateway did not identify its OAuth issuer");
  const issuer = endpoint(prm.authorization_servers[0]);
  if (server.protocol === "https:" && issuer.protocol !== "https:")
    throw Error("remote OAuth requires HTTPS");
  const metadata = await jsonRequest(new URL("/.well-known/oauth-authorization-server", issuer));
  if (metadata.issuer !== issuer.origin) throw Error("unexpected OAuth issuer");
  function oauthEndpoint(value: unknown) {
    if (typeof value !== "string") throw Error("OAuth endpoint unavailable");
    const url = new URL(value);
    if (url.origin !== issuer.origin || url.username || url.password || url.hash)
      throw Error("unexpected OAuth endpoint");
    return url;
  }
  const supportedScopes: string[] = Array.isArray(prm.scopes_supported) ? prm.scopes_supported : [];
  const isFleetResource = supportedScopes.some(s => s.startsWith("zpatch:fleet."));
  const scope = requestedScope || (isFleetResource ? "zpatch:fleet.read zpatch:fleet.write zpatch:fleet.admin" : "zpatch:read");

  const state = randomBytes(32).toString("base64url");
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  if (forceCode && !process.stdin.isTTY) throw Error("Copy-code sign-in requires an interactive terminal.");
  const remote = process.stdin.isTTY && !browserCommand(process.platform, issuer.href, process.env);
  let redirect: URL;
  const handoff = metadata.zpatch_terminal_redirect_uri;
  const manual = (forceCode || remote) && handoff !== undefined;
  if (forceCode && !manual) throw Error("This sign-in server does not support copy-code sign-in.");
  let receive: ((code: string) => void) | undefined;
  let decline: ((error: Error) => void) | undefined;
  let accepted = false;
  const callback = createServer((request, response) => {
    const url = new URL(`http://127.0.0.1/${(request.url ?? "").replace(/^\/+/, "")}`);
    const valid = request.method === "GET" && request.headers.host === callbackHost && !accepted && receive &&
      url.pathname === "/callback" && url.searchParams.getAll("state").length === 1 &&
      url.searchParams.get("state") === state && url.searchParams.getAll("iss").length === 1 &&
      url.searchParams.get("iss") === issuer.origin;
    const codes = url.searchParams.getAll("code");
    response.setHeader("Connection", "close");
    response.setHeader("Cache-Control", "no-store");
    response.setHeader("Content-Type", "text/plain; charset=utf-8");
    if (!valid) {
      response.writeHead(400).end("Invalid callback.");
    } else if (!codes.length && url.searchParams.has("error")) {
      accepted = true;
      response.writeHead(400).end("Sign-in was not completed. Return to the terminal.");
      decline?.(Error("sign-in denied"));
    } else if (codes.length !== 1 || !codes[0] || url.searchParams.has("error")) {
      response.writeHead(400).end("Invalid callback.");
    } else {
      accepted = true;
      response.writeHead(200).end("Approval received. Return to your terminal to continue.");
      receive?.(codes[0]);
    }
  });
  let callbackHost = "";
  try {
    if (manual) {
      redirect = oauthEndpoint(handoff);
      if (redirect.protocol !== "https:" || redirect.pathname !== "/cli/terminal" || redirect.search)
        throw Error("unexpected terminal sign-in endpoint");
    } else {
      await new Promise<void>((ready, fail) => {
        callback.once("error", fail);
        callback.listen(0, "127.0.0.1", ready);
      });
      const address = callback.address();
      if (!address || typeof address === "string") throw Error("cannot start OAuth callback");
      callbackHost = `127.0.0.1:${address.port}`;
      redirect = new URL(`http://${callbackHost}/callback`);
    }
    const registration = await jsonRequest(oauthEndpoint(metadata.registration_endpoint), post({
      client_name: "zpatch CLI", redirect_uris: [redirect.href], token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"], response_types: ["code"],
    }));
    if (typeof registration.client_id !== "string") throw Error("OAuth registration rejected");
    const authorize = oauthEndpoint(metadata.authorization_endpoint);
    authorize.search = new URLSearchParams({
      client_id: registration.client_id, redirect_uri: redirect.href, resource, state,
      response_type: "code", scope, code_challenge: challenge, code_challenge_method: "S256",
    }).toString();
    console.error(`Sign-in link for this terminal:\n${authorize.href}`);
    if (manual) console.error("Open the link on any device and approve access. Copy the code shown after approval.");
    const input = new AbortController();
    const waiting = new Promise<string>((accept, reject) => { receive = accept; decline = reject; });
    const timer = setTimeout(() => decline?.(Error("Sign-in timed out. Start a new attempt with `zpatch login`.")),
      manual ? 10 * 60_000 : 180_000);
    if (launchBrowser && !(manual && remote)) {
      void launchBrowser(authorize).catch(() => false).then(opened => {
        if (!accepted && !input.signal.aborted)
          console.error(opened ? "Opened your default browser. Waiting for approval." : "Open the sign-in link to approve.");
      });
    }
    let code: string;
    try {
      code = await (process.stdin.isTTY ?
        Promise.race([waiting, readTerminalCode(redirect, issuer.origin, state, input.signal)]) : waiting);
    } finally {
      accepted = true;
      clearTimeout(timer);
      input.abort();
    }
    console.error("Browser approval received. Completing sign-in…");
    const tokenEndpoint = oauthEndpoint(metadata.token_endpoint);
    const tokenResp = await jsonRequest(tokenEndpoint, {
      method: "POST", body: new URLSearchParams({
        grant_type: "authorization_code", client_id: registration.client_id, code,
        redirect_uri: redirect.href, resource, code_verifier: verifier,
      }),
    });
    if (typeof tokenResp.access_token !== "string" || !Number.isFinite(tokenResp.expires_in))
      throw Error("invalid OAuth token response");
    const session: Session = {
      token: tokenResp.access_token,
      expires: Math.floor(Date.now() / 1000) + tokenResp.expires_in,
      refresh_token: typeof tokenResp.refresh_token === "string" ? tokenResp.refresh_token : undefined,
      client_id: registration.client_id,
      issuer: issuer.origin,
      token_endpoint: tokenEndpoint.href,
      revocation_endpoint: typeof metadata.revocation_endpoint === "string" ? oauthEndpoint(metadata.revocation_endpoint).href : undefined,
      userinfo_endpoint: typeof metadata.userinfo_endpoint === "string" ? oauthEndpoint(metadata.userinfo_endpoint).href : `${issuer.origin}/userinfo`,
      resource,
      scopes: typeof tokenResp.scope === "string" && tokenResp.scope.trim() ? tokenResp.scope.trim().split(/\s+/) : scope.split(/\s+/),
    };
    return enrichUserInfo(session);
  } finally {
    callback.close();
    callback.closeIdleConnections();
  }
}

async function resolveSavedSession(profile: string, saved?: Credentials | null): Promise<Session | null> {
  const sealed = await loadSealedSession(profile, "gateway");
  if (sealed) return sealed.session;
  if (saved?.token) {
    return {
      token: saved.token,
      expires: saved.expires,
      username: saved.username,
      email: saved.email,
      access_mode: saved.access_mode,
      scopes: saved.scopes,
      issuer: saved.issuer,
      resource: saved.resource,
      grant_expires: saved.grant_expires,
    };
  }
  return null;
}

async function authenticate(
  server: URL,
  profile: string,
  saved?: Credentials | null,
  noBrowser = false,
  forceCode = false,
  reauth = false,
): Promise<{ session: Session; refreshed: boolean }> {
  if (process.env.ZPATCH_TOKEN) return { session: { token: process.env.ZPATCH_TOKEN, expires: 0 }, refreshed: false };
  const now = Math.floor(Date.now() / 1000);
  if (!reauth && saved?.gateway === server.origin) {
    const existing = await resolveSavedSession(profile, saved);
    if (existing) {
      if (existing.expires > now + 30) {
        return { session: existing, refreshed: false };
      }
      if (existing.refresh_token) {
        const rotated = await refreshSession(existing);
        if (rotated) return { session: rotated, refreshed: true };
      }
    }
  }
  if (!loopback(server) && !process.env.ZPATCH_LICENSE) {
    const fresh = await oauth(server, noBrowser ? false : openBrowser, forceCode);
    return { session: fresh, refreshed: true };
  }
  const license = process.env.ZPATCH_LICENSE || await privateInput("License: ");
  const session = await jsonRequest(new URL("/auth/login", server), post({ license }));
  if (typeof session.token !== "string" || !Number.isFinite(session.expires))
    throw Error("invalid login response");
  return { session: { token: session.token, expires: session.expires }, refreshed: true };
}

async function privateDirectory(path: string, create = true) {
  if (create) await mkdir(path, { recursive: true, mode: 0o700 });
  const st = await lstat(path);
  if (!st.isDirectory() || (process.platform !== "win32" &&
      (st.uid !== process.getuid?.() || (st.mode & 0o077) !== 0)))
    throw Error("installation directories must be private and owned by the current user (0700)");
}

function downloadURL(raw: unknown, server: URL) {
  if (typeof raw !== "string") throw Error("invalid download URL");
  const url = new URL(raw, server);
  const gcs = url.origin === "https://storage.googleapis.com" &&
    /^\/[a-z0-9][a-z0-9.-]+\/releases\/(?:linux-x64|linux-arm64|darwin-arm64|darwin-x64|win32-x64)\/[0-9A-Za-z.-]+\/bundle\.tar\.gz$/.test(url.pathname) &&
    url.searchParams.get("X-Goog-Algorithm") === "GOOG4-RSA-SHA256" && url.searchParams.has("X-Goog-Signature");
  const local = url.origin === server.origin && url.pathname.startsWith("/download/");
  if ((!gcs && !local) || url.username || url.password || url.hash) throw Error("unexpected download origin or path");
  return url;
}

async function checkSpace(directory: string, need: bigint) {
  const info = await statfs(directory, { bigint: true });
  const free = info.bavail * info.bsize;
  if (free < need) throw Error("insufficient disk space for download and extraction");
  return free;
}

async function extractBundle(path: string, destination: string, limit: number) {
  const input = createReadStream(path);
  const archive = createGunzip();
  const onError = (error: Error) => archive.destroy(error);
  input.on("error", onError);
  input.pipe(archive);
  const iterator = archive[Symbol.asyncIterator]();
  let current = Buffer.alloc(0);
  let at = 0;
  const names = new Set<string>();
  async function read(n: number): Promise<Buffer> {
    const result = Buffer.allocUnsafe(n);
    let used = 0;
    while (used < n) {
      if (at === current.length) {
        const next = await iterator.next();
        if (next.done) throw Error("truncated release archive");
        current = next.value;
        at = 0;
      }
      const size = Math.min(current.length - at, n - used);
      current.copy(result, used, at, at + size);
      at += size;
      used += size;
    }
    return result;
  }
  function field(header: Buffer, start: number, end: number) {
    return header.subarray(start, end).toString("ascii").split("\0")[0];
  }
  function number(header: Buffer, start: number, end: number) {
    const value = field(header, start, end).trim();
    if (!/^[0-7]+$/.test(value)) throw Error("invalid release archive header");
    return Number.parseInt(value, 8);
  }
  let extracted = 0;
  try {
    for (;;) {
      const header = await read(512);
      if (header.every(byte => byte === 0)) {
        if (!(await read(512)).every(byte => byte === 0)) throw Error("invalid archive terminator");
        if (!current.subarray(at).every(byte => byte === 0)) throw Error("unexpected archive content");
        let trailing = current.length - at;
        for (let next = await iterator.next(); !next.done; next = await iterator.next()) {
          trailing += next.value.length;
          if (trailing > 1 << 20 || !next.value.every((byte: number) => byte === 0))
            throw Error("unexpected archive content");
        }
        break;
      }
      const type = header[156];
      const name = field(header, 0, 100);
      const parts = name.split("/");
      const size = number(header, 124, 136);
      const mode = number(header, 100, 108);
      extracted += size;
      const checksum = header.reduce((sum, byte, index) => sum + (index >= 148 && index < 156 ? 32 : byte), 0);
      if (number(header, 148, 156) !== checksum || size < 0 || extracted > limit ||
          field(header, 345, 500) || (type !== 0 && type !== 48) ||
          parts.some(part => !/^[A-Za-z0-9_.@-]+$/.test(part) || part === "." || part.endsWith(".") ||
                             /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(part)) ||
          names.has(name.toLowerCase()) || names.size >= 4096)
        throw Error("invalid or oversized release archive entry");
      names.add(name.toLowerCase());
      const target = join(destination, ...parts);
      await mkdir(dirname(target), { recursive: true, mode: 0o700 });
      async function* payload() {
        for (let remaining = size; remaining > 0;) {
          const length = Math.min(remaining, 65536);
          yield await read(length);
          remaining -= length;
        }
      }
      await pipeline(payload(), createWriteStream(target, { flags: "wx", mode: (mode & 0o111) ? 0o700 : 0o600 }));
      const padding = (512 - size % 512) % 512;
      if (padding) await read(padding);
    }
  } finally {
    input.destroy();
    archive.destroy();
  }
}

async function installDirectory() {
  let current = base;
  for (;;) {
    try {
      await access(current, constants.F_OK);
      return current;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT" || current === dirname(current)) throw error;
      current = dirname(current);
    }
  }
}

async function configuredHubOrigin(saved?: Credentials | null): Promise<string> {
  if (process.env.ZPATCH_HUB_URL?.trim()) return endpoint(process.env.ZPATCH_HUB_URL.trim()).origin;
  try {
    const raw = await readFile(join(base, "config.json"), "utf8");
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (typeof parsed?.hub === "string" && parsed.hub.trim()) return endpoint(parsed.hub.trim()).origin;
  } catch { /* Use saved or built-in hub default. */ }
  return saved?.hub || hubDefault;
}

async function persistAuthAndMetadata(
  profile: string,
  meta: Omit<Credentials, "token" | "token_ref" | "vault_backend">,
  session: Session,
) {
  let ref: "keychain" | "file" = "file";
  let backend = "owner-only file (0600)";
  if (session.token && !process.env.ZPATCH_TOKEN) {
    const saved = await saveSealedSession(profile, session, "gateway");
    ref = saved.ref;
    backend = saved.backend;
  }
  const credPayload: Credentials = {
    ...meta,
    profile,
    token_ref: ref,
    vault_backend: backend,
    expires: session.expires,
    grant_expires: session.grant_expires,
    username: session.username ?? meta.username,
    email: session.email ?? meta.email,
    access_mode: session.access_mode ?? meta.access_mode,
    scopes: session.scopes ?? meta.scopes,
    issuer: session.issuer ?? meta.issuer,
    resource: session.resource ?? meta.resource,
  };
  await atomicWritePrivate(credentials, JSON.stringify(credPayload, null, 2));
  const index = await readProfileIndex();
  index.active = profile;
  index.profiles[profile] = {
    name: profile,
    gateway: meta.gateway,
    hub: meta.hub || hubDefault,
    issuer: credPayload.issuer,
    username: credPayload.username,
    display_name: session.display_name,
    email: credPayload.email,
    access_mode: credPayload.access_mode,
    fleet_team: session.fleet_team,
    vault_kind: ref,
    vault_backend: backend,
    updated_at: new Date().toISOString(),
  };
  await writeProfileIndex(index);
  return { ref, backend };
}

async function maybeUpgradeLauncher(launcherVersion: string, remoteVersion: string, server: URL, opts: InstallOptions) {
  if (opts.noSelfUpdate || process.env.ZPATCH_NO_SELF_UPDATE === "1" || loopback(server)) return;
  if (launcherVersion === "unknown" || compareSemver(launcherVersion, remoteVersion) >= 0) return;
  const selfPath = fileURLToPathSafe(import.meta.url);
  if (!selfPath || (!selfPath.includes("node_modules") && !opts.isUpdate)) return;
  if (!opts.json) {
    console.error(`Launcher @zainriazdev/zpatch ${launcherVersion} is behind ${remoteVersion}. Upgrading global npm launcher…`);
  }
  const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";
  const res = await runSubprocess(npmCmd, ["install", "-g", `@zainriazdev/zpatch@${remoteVersion}`], { timeoutMs: 90_000 });
  if (res.code === 0) {
    if (!opts.json) console.error(`Upgraded global launcher to @zainriazdev/zpatch@${remoteVersion}.`);
  } else if (!opts.json) {
    console.error(`Note: could not auto-upgrade global npm launcher (${launcherVersion} -> ${remoteVersion}). Run: npm install -g @zainriazdev/zpatch@latest`);
  }
}

function fileURLToPathSafe(href: string): string {
  try {
    const u = new URL(href);
    return u.pathname;
  } catch {
    return "";
  }
}

async function install(deviceInfo: Awaited<ReturnType<typeof device>>, saved?: Credentials | null, noBrowser = false, forceCode = false, opts: InstallOptions = {}) {
  const { platform, arch } = deviceInfo;
  const index = await readProfileIndex();
  const profile = validateProfileName(opts.profile || process.env.ZPATCH_PROFILE || saved?.profile || index.active || "default");
  const profileMeta = index.profiles[profile];
  const server = endpoint(process.env.ZPATCH_GATEWAY || saved?.gateway || profileMeta?.gateway || gatewayDefault);
  const hub = await configuredHubOrigin(saved);
  const requested = process.env.ZPATCH_VERSION;
  if (requested && !versionPattern.test(requested)) throw Error("invalid version");
  const launcherVersion = await readLauncherVersion();
  const directory = await installDirectory();
  await access(directory, constants.W_OK);
  await checkSpace(directory, 16n << 20n);
  if (!opts.json) {
    console.error(`Preparing zpatch for ${platform}${deviceInfo.libc ? ` (${deviceInfo.libc})` : ""} with Node.js ${process.versions.node} (launcher ${launcherVersion}, profile ${profile}).`);
  }
  const { session, refreshed } = await authenticate(server, profile, saved, noBrowser, forceCode, Boolean(opts.reauth));
  const releasePath = requested ? `/releases/${platform}/${requested}` : `/releases/latest?platform=${platform}`;
  const meta = await jsonRequest(new URL(releasePath, server), { headers: { Authorization: `Bearer ${session.token}` } });
  const size = meta.size_bytes ?? meta.bytes;
  const version = meta.version ?? requested;
  if (typeof version !== "string" || !versionPattern.test(version) || (requested && version !== requested) ||
      (meta.platform !== undefined && meta.platform !== platform) || (meta.arch !== undefined && meta.arch !== arch) ||
      (meta.format !== undefined && !["bundle.tar.gz", "zpatch"].includes(meta.format)) ||
      !sha256.test(meta.sha256) || !Number.isSafeInteger(size) || size <= 0 ||
      (meta.expires_at !== undefined && !(Date.parse(meta.expires_at) > Date.now())))
    throw Error("invalid release manifest");

  // Verification gate: check whether this exact release is already installed and verified locally.
  let localExecutable: string | null = null;
  let verifiedLocalVersion: string | null = null;
  if (saved) {
    localExecutable = await installed(saved, platform).catch(() => null);
    if (localExecutable) verifiedLocalVersion = await verifyNativeVersion(localExecutable);
  }
  const localVersionMatches = Boolean(
    saved && localExecutable && saved.version === version &&
    (verifiedLocalVersion === null || verifiedLocalVersion === version)
  );
  const bundleDigestMatches = Boolean(saved?.bundle_sha256 && saved.bundle_sha256 === meta.sha256);
  const binaryDigestMatches = Boolean(typeof meta.binary_sha256 === "string" && sha256.test(meta.binary_sha256) && saved?.sha256 === meta.binary_sha256);
  // Pre-0.7.3 launchers did not record bundle_sha256; avoid redundant duplicate re-download when binary --version and sha256 verify cleanly.
  const legacyVerifiedMatch = Boolean(!saved?.bundle_sha256 && localVersionMatches && (verifiedLocalVersion === version || binaryDigestMatches));
  const upToDate = localVersionMatches && (bundleDigestMatches || legacyVerifiedMatch);
  const launcherBehind = launcherVersion !== "unknown" && compareSemver(launcherVersion, version) < 0;

  if (opts.checkOnly) {
    if (refreshed && saved && localExecutable) {
      await persistAuthAndMetadata(profile, {
        gateway: server.origin,
        hub,
        version: saved.version,
        platform: saved.platform,
        sha256: saved.sha256,
        bundle_sha256: legacyVerifiedMatch ? meta.sha256 : saved.bundle_sha256,
        install: saved.install,
        expires: session.expires,
      }, session).catch(() => {});
    }
    const report = {
      profile,
      launcher_version: launcherVersion,
      launcher_update_available: launcherBehind,
      platform,
      gateway: server.origin,
      hub,
      installed_version: saved?.version ?? null,
      verified_binary_version: verifiedLocalVersion,
      installed_sha256: saved?.sha256 ?? null,
      installed_bundle_sha256: saved?.bundle_sha256 ?? (legacyVerifiedMatch ? meta.sha256 : null),
      remote_version: version,
      remote_bundle_sha256: meta.sha256,
      up_to_date: upToDate,
      legacy_backfilled: legacyVerifiedMatch,
    };
    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else if (upToDate) {
      const driftNote = launcherBehind ? ` (npm launcher ${launcherVersion} -> run npm install -g @zainriazdev/zpatch@latest)` : "";
      console.log(`Up to date: zpatch ${version} (${platform}, sha256 ${saved?.sha256.slice(0, 12)}, launcher ${launcherVersion})${driftNote}.`);
    } else {
      const current = verifiedLocalVersion ?? saved?.version ?? "not installed";
      console.log(`Update available: installed ${current} -> remote ${version} (${platform}, launcher ${launcherVersion}). Run \`zpatch update\`.`);
    }
    if (!upToDate) process.exitCode = 10;
    return;
  }

  if (!opts.force && upToDate && saved && (opts.isUpdate || !opts.reauth)) {
    const needsPersist = refreshed || legacyVerifiedMatch || Boolean(saved.token) || saved.hub !== hub;
    if (needsPersist) {
      await persistAuthAndMetadata(profile, {
        gateway: server.origin,
        hub,
        version: saved.version,
        platform: saved.platform,
        sha256: saved.sha256,
        bundle_sha256: meta.sha256,
        install: saved.install,
        expires: session.expires,
      }, session);
    }
    await maybeUpgradeLauncher(launcherVersion, version, server, opts);
    const note = legacyVerifiedMatch ? " · verified & backfilled bundle digest" : "";
    const who = session.username ? ` · signed in as ${session.username}` : "";
    if (opts.json) {
      console.log(JSON.stringify({ status: "up_to_date", version, platform, sha256: saved.sha256, bundle_sha256: meta.sha256, launcher_version: launcherVersion, profile, backfilled: legacyVerifiedMatch }, null, 2));
    } else {
      console.log(`Already up to date: zpatch ${version} (${platform}, sha256 ${saved.sha256.slice(0, 12)}, launcher ${launcherVersion}${note}${who}). Pass --force to reinstall.`);
    }
    return;
  }

  const isBundle = meta.format === "bundle.tar.gz";
  const unpacked = meta.unpacked_bytes ?? (isBundle ? size * 20 + (64 << 20) : size);
  if (!Number.isSafeInteger(unpacked) || unpacked <= 0) throw Error("invalid extraction size");
  await privateDirectory(base);
  await privateDirectory(bin);
  await checkSpace(bin, BigInt(size) + BigInt(unpacked) + BigInt(16 << 20));
  const url = downloadURL(meta.url, server);
  if (!opts.json) {
    console.error(`Downloading zpatch ${version} for ${platform} (${(size / 1048576).toFixed(1)} MiB)…`);
  }
  const locked = await mkdtemp(join(bin, "release-"));
  const stage = await mkdtemp(join(bin, ".download-")).catch(async error => {
    await rm(locked, { recursive: true, force: true });
    throw error;
  });
  const tmp = join(stage, "download");
  let committed = false;
  try {
    let response: Response;
    try { response = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(600_000) }); }
    catch { throw Error("download failed"); }
    if (!response.ok || !response.body) {
      await response.body?.cancel();
      throw Error("download failed");
    }
    const hash = createHash("sha256");
    let received = 0;
    let reported = 0;
    const meter = new Transform({
      transform(chunk, _encoding, done) {
        received += chunk.length;
        if (received > size) return done(Error("oversized download"));
        hash.update(chunk);
        const progress = Math.floor(received * 100 / size);
        if (!opts.json && process.stderr.isTTY && progress >= reported + 10 && progress < 100) {
          reported = progress;
          console.error(`Downloaded ${progress}%`);
        }
        done(null, chunk);
      },
    });
    await pipeline(Readable.fromWeb(response.body as Parameters<typeof Readable.fromWeb>[0]), meter,
                   createWriteStream(tmp, { flags: "wx", mode: 0o700 }));
    if (received !== size || hash.digest("hex") !== meta.sha256) throw Error("binary SHA-256 mismatch");
    if (!opts.json) console.error("Download verified. Installing zpatch…");

    const executable = join(locked, process.platform === "win32" ? "zpatch.exe" : "zpatch");
    if (isBundle) await extractBundle(tmp, locked, unpacked);
    else await rename(tmp, executable);
    if (!(await lstat(executable)).isFile()) throw Error("release has no regular zpatch binary");
    const execDigest = await digest(executable);
    const verified = await verifyNativeVersion(executable);
    if (verified !== null && verified !== version) {
      throw Error(`installed binary reported version ${verified}, expected ${version}`);
    }
    const vaultInfo = await persistAuthAndMetadata(profile, {
      gateway: server.origin,
      hub,
      version,
      platform,
      sha256: execDigest,
      bundle_sha256: meta.sha256,
      install: locked,
      expires: session.expires,
    }, session);
    committed = true;
    // Prune older superseded release directories while preserving the previous one for rollback.
    const keep = new Set([resolve(locked), ...(saved?.install ? [resolve(saved.install)] : [])]);
    for (const entry of await readdir(bin).catch(() => [] as string[])) {
      if (!entry.startsWith("release-")) continue;
      const full = resolve(join(bin, entry));
      if (!keep.has(full)) await rm(full, { recursive: true, force: true }).catch(() => {});
    }
    void recordRemoteActivity(session, opts.isUpdate ? "cli.update" : "cli.install", `v${version}`, "ok", version);
    await maybeUpgradeLauncher(launcherVersion, version, server, opts);
    const verifyNote = verified ? ` · verified binary ${verified}` : "";
    if (opts.json) {
      console.log(JSON.stringify({ status: "installed", version, platform, sha256: execDigest, bundle_sha256: meta.sha256, profile, vault: vaultInfo.backend }, null, 2));
    } else {
      console.log(`Installed zpatch ${version} for ${platform} (sha256 ${execDigest.slice(0, 12)}${verifyNote} · vault ${vaultInfo.backend})`);
    }
  } finally {
    await rm(stage, { recursive: true, force: true });
    if (!committed) await rm(locked, { recursive: true, force: true });
  }
}

async function installed(config: Credentials, platform: string) {
  await privateDirectory(base, false);
  if (config.platform !== platform || !sha256.test(config.sha256))
    throw Error("invalid installation; run zpatch login");
  const dir = config.install;
  if (dir && ![base, bin].includes(dirname(resolve(dir))))
    throw Error("invalid installation directory");
  if (dir && dirname(resolve(dir)) === bin) await privateDirectory(bin, false);
  if (dir) await privateDirectory(dir, false);
  const executable = dir ? join(dir, process.platform === "win32" ? "zpatch.exe" : "zpatch") : join(base, `zpatch-${config.sha256}`);
  if (!(await lstat(executable)).isFile() || (await digest(executable)) !== config.sha256)
    throw Error("installed binary checksum mismatch");
  return executable;
}

function validateTarget(value: unknown): asserts value is string {
  if (typeof value !== "string" || Buffer.from(value).toString("utf8") !== value || Buffer.byteLength(value, "utf8") > 65535 ||
    /[\\:\p{Cc}]/u.test(value) || value.split("/").some(part => !part.trim() || part === "." || part === ".."))
    throw Error("invalid ZIP target: use a filename or a relative internal path");
}

async function archiveConfig(args: string[]) {
  const [action, key, value] = args;
  const supportedKey = key === "default-target" || key === "hub";
  if (!supportedKey || !(
    action === "set" && args.length === 3 ||
    action === "reset" && args.length === 2 ||
    action === "get" && (args.length === 2 || args.length === 3 && value === "--json")
  )) throw Error("Usage: zpatch config get|set|reset <default-target|hub> [value] [--json]");

  const configured = join(base, "config.json");
  const readConfig = async (): Promise<Record<string, unknown>> => {
    const raw = await readFile(configured, "utf8").catch((error: NodeJS.ErrnoException) => {
      if (error.code === "ENOENT") return "{}";
      throw error;
    });
    const data = JSON.parse(raw);
    if (!data || typeof data !== "object" || Array.isArray(data)) throw Error("config.json must contain a JSON object");
    return data;
  };

  if (key === "hub") {
    if (action === "get") {
      let hub: unknown = process.env.ZPATCH_HUB_URL?.trim() || undefined;
      let source = "env";
      if (hub === undefined) {
        const config = await readConfig();
        const present = Object.hasOwn(config, "hub");
        hub = present ? config.hub : hubDefault;
        source = present ? "config" : "builtin_default";
      }
      const normalized = endpoint(String(hub)).origin;
      console.log(value === "--json" ? JSON.stringify({ hub: normalized, hub_source: source }) : normalized);
      return;
    }
    const normalized = action === "set" ? endpoint(value).origin : undefined;
    await privateDirectory(base, true);
    const data = await readConfig();
    if (action === "set") data.hub = normalized;
    else if (!Object.hasOwn(data, "hub")) return;
    else delete data.hub;
    await atomicWritePrivate(configured, `${JSON.stringify(data, null, 2)}\n`);
    return;
  }

  if (action === "get") {
    let target: unknown = process.env.ZPATCH_DEFAULT_TARGET ?? process.env.ZPATCH_TARGET;
    let source = "env";
    if (target === undefined) {
      const config = await readConfig();
      const present = Object.hasOwn(config, "default_target");
      target = present ? config.default_target : "123.txt";
      source = present ? "config" : "builtin_default";
    }
    validateTarget(target);
    console.log(value === "--json" ? JSON.stringify({ target, target_source: source }) : target);
    return;
  }

  if (action === "set") validateTarget(value);
  await privateDirectory(base, true);
  const data = await readConfig();
  if (action === "set") data.default_target = value;
  else if (!Object.hasOwn(data, "default_target")) return;
  else delete data.default_target;
  await atomicWritePrivate(configured, `${JSON.stringify(data, null, 2)}\n`);
}

function formatRemaining(epochSec?: number): string {
  if (!epochSec || epochSec <= 0) return "unknown";
  const diff = epochSec - Math.floor(Date.now() / 1000);
  if (diff <= 0) return "expired";
  if (diff >= 86400) return `${Math.floor(diff / 86400)}d ${Math.floor((diff % 86400) / 3600)}h`;
  if (diff >= 3600) return `${Math.floor(diff / 3600)}h ${Math.floor((diff % 3600) / 60)}m`;
  return `${Math.max(1, Math.floor(diff / 60))}m`;
}

async function inspectionState(platform: string, overrideProfile?: string) {
  const launcherVersion = await readLauncherVersion();
  const saved = await readCredentialsFile();
  const index = await readProfileIndex();
  const profile = validateProfileName(overrideProfile || process.env.ZPATCH_PROFILE || saved?.profile || index.active || "default");
  const gwSession = await loadSealedSession(profile, "gateway");
  const hubSession = await loadSealedSession(profile, "hub");
  let health: "verified" | "missing" | "invalid" = "missing";
  let executable: string | null = null;
  let verifiedVersion: string | null = null;
  let cockpitInstalled = false;
  if (saved) {
    try {
      executable = await installed(saved, platform);
      health = "verified";
      verifiedVersion = await verifyNativeVersion(executable);
      const cockpitName = process.platform === "win32" ? "zpatch-cockpit.exe" : "zpatch-cockpit";
      const cockpitPath = join(dirname(executable), cockpitName);
      cockpitInstalled = await lstat(cockpitPath).then(st => st.isFile(), () => false);
    } catch {
      health = "invalid";
    }
  }
  const activeSession = hubSession?.session ?? gwSession?.session;
  const now = Math.floor(Date.now() / 1000);
  const expires = activeSession?.expires ?? saved?.expires ?? 0;
  return {
    profile,
    launcher_version: launcherVersion,
    installation: health,
    installed_version: saved?.version ?? null,
    verified_binary_version: verifiedVersion,
    binary_path: executable,
    binary_sha256: saved?.sha256 ?? null,
    bundle_sha256: saved?.bundle_sha256 ?? null,
    cockpit_installed: cockpitInstalled,
    gateway: saved?.gateway ?? index.profiles[profile]?.gateway ?? process.env.ZPATCH_GATEWAY ?? gatewayDefault,
    hub: await configuredHubOrigin(saved),
    signed_in: Boolean((activeSession || saved?.token) && (expires === 0 || expires > now || activeSession?.refresh_token)),
    hub_signed_in: Boolean(hubSession && (hubSession.session.expires > now || hubSession.session.refresh_token)),
    username: activeSession?.username ?? saved?.username ?? index.profiles[profile]?.username ?? null,
    email: activeSession?.email ?? saved?.email ?? index.profiles[profile]?.email ?? null,
    access_mode: activeSession?.access_mode ?? saved?.access_mode ?? index.profiles[profile]?.access_mode ?? null,
    scopes: activeSession?.scopes ?? saved?.scopes ?? [],
    has_refresh_token: Boolean(activeSession?.refresh_token),
    token_expires: expires || null,
    token_remaining: expires ? formatRemaining(expires) : null,
    grant_expires: activeSession?.grant_expires ?? saved?.grant_expires ?? null,
    vault_kind: hubSession?.ref ?? gwSession?.ref ?? saved?.token_ref ?? (saved?.token ? "legacy" : "none"),
    vault_backend: hubSession?.backend ?? gwSession?.backend ?? saved?.vault_backend ?? (saved?.token ? "legacy credentials.json" : "none"),
  };
}

async function logoutCommand(args: string[], overrideProfile?: string) {
  const allowed = new Set(["--all", "--local-only", "--json"]);
  for (const arg of args) {
    if (!allowed.has(arg)) throw Error("Usage: zpatch logout [--profile NAME] [--all] [--local-only] [--json]");
  }
  const all = args.includes("--all");
  const localOnly = args.includes("--local-only");
  const jsonFlag = args.includes("--json");
  const index = await readProfileIndex();
  const saved = await readCredentialsFile();
  const targets = all
    ? Array.from(new Set(["default", index.active, ...Object.keys(index.profiles)]))
    : [validateProfileName(overrideProfile || process.env.ZPATCH_PROFILE || saved?.profile || index.active || "default")];

  let revokedCount = 0;
  for (const prof of targets) {
    for (const kind of ["gateway", "hub"] as const) {
      const loaded = await loadSealedSession(prof, kind);
      if (loaded) {
        if (!localOnly && await revokeSessionRemote(loaded.session)) revokedCount++;
        await deleteSealedSession(prof, kind);
      }
    }
    if (index.profiles[prof]) {
      delete index.profiles[prof].username;
      delete index.profiles[prof].email;
      delete index.profiles[prof].access_mode;
      delete index.profiles[prof].vault_kind;
      delete index.profiles[prof].vault_backend;
      index.profiles[prof].updated_at = new Date().toISOString();
    }
  }
  if (saved && (all || (saved.profile || "default") === targets[0])) {
    const cleaned: Credentials = { ...saved, expires: 0 };
    delete cleaned.token;
    delete cleaned.username;
    delete cleaned.email;
    delete cleaned.access_mode;
    delete cleaned.scopes;
    delete cleaned.grant_expires;
    cleaned.token_ref = undefined;
    cleaned.vault_backend = undefined;
    await atomicWritePrivate(credentials, JSON.stringify(cleaned, null, 2));
  }
  if (Object.keys(index.profiles).length > 0) await writeProfileIndex(index);
  // Drop local cached remote state so signed-out sessions never show stale private data.
  await rm(cacheDir, { recursive: true, force: true }).catch(() => {});
  if (jsonFlag) {
    console.log(JSON.stringify({ ok: true, profiles: targets, revoked_remote: revokedCount, local_only: localOnly }, null, 2));
  } else {
    const remoteNote = localOnly ? " (local only)" : ` (${revokedCount} remote session${revokedCount === 1 ? "" : "s"} revoked)`;
    console.log(`Signed out of profile${targets.length > 1 ? "s" : ""} ${targets.join(", ")}${remoteNote}. Keychain tokens and local state cache cleared.`);
  }
}

async function whoamiCommand(args: string[], platform: string, overrideProfile?: string) {
  const jsonFlag = args.includes("--json");
  if (args.some(a => a !== "--json")) throw Error("Usage: zpatch whoami [--profile NAME] [--json]");
  const state = await inspectionState(platform, overrideProfile);
  if (jsonFlag) {
    console.log(JSON.stringify(state, null, 2));
    if (!state.signed_in) process.exitCode = 1;
    return;
  }
  console.log(`profile         : ${state.profile}`);
  console.log(`signed in       : ${state.signed_in ? "yes" : "no"}${state.hub_signed_in ? " (hub + gateway)" : ""}`);
  if (state.username) console.log(`account         : ${state.username}${state.email ? ` <${state.email}>` : ""}`);
  if (state.access_mode) console.log(`access mode     : ${state.access_mode}`);
  if (state.scopes.length) console.log(`scopes          : ${state.scopes.join(" ")}`);
  if (state.token_remaining) console.log(`token TTL       : ${state.token_remaining}${state.has_refresh_token ? " (auto-refresh enabled)" : ""}`);
  console.log(`credential vault: ${state.vault_backend}`);
  console.log(`fleet hub       : ${state.hub}`);
  console.log(`release gateway : ${state.gateway}`);
  console.log(`cli version     : native ${state.verified_binary_version ?? state.installed_version ?? "not installed"} · launcher ${state.launcher_version}`);
  if (!state.signed_in) process.exitCode = 1;
}

async function profileCommand(args: string[]) {
  const [sub, ...rest] = args;
  const jsonFlag = rest.includes("--json");
  const pos = rest.filter(a => a !== "--json");
  const index = await readProfileIndex();
  if (!sub || sub === "list") {
    const names = Array.from(new Set(["default", index.active, ...Object.keys(index.profiles)])).sort();
    const list = names.map(name => ({
      active: name === index.active,
      ...(index.profiles[name] ?? { name, gateway: gatewayDefault, hub: hubDefault, updated_at: "" }),
    }));
    if (jsonFlag) {
      console.log(JSON.stringify({ active: index.active, profiles: list }, null, 2));
      return;
    }
    for (const item of list) {
      const mark = item.active ? "*" : " ";
      const who = item.username ? `${item.username}${item.access_mode ? ` (${item.access_mode})` : ""}` : "signed out";
      console.log(`${mark} ${item.name.padEnd(14)} ${who.padEnd(28)} hub=${item.hub}`);
    }
    return;
  }
  if (sub === "use" && pos.length === 1) {
    const name = validateProfileName(pos[0]);
    if (!index.profiles[name]) {
      index.profiles[name] = { name, gateway: gatewayDefault, hub: hubDefault, updated_at: new Date().toISOString() };
    }
    index.active = name;
    await writeProfileIndex(index);
    console.log(`Active profile switched to "${name}".`);
    return;
  }
  if (sub === "create" && pos.length >= 1) {
    const name = validateProfileName(pos[0]);
    const hub = pos[1] ? endpoint(pos[1]).origin : hubDefault;
    const gw = pos[2] ? endpoint(pos[2]).origin : gatewayDefault;
    index.profiles[name] = { name, hub, gateway: gw, updated_at: new Date().toISOString() };
    index.active = name;
    await writeProfileIndex(index);
    console.log(`Created and activated profile "${name}" (hub ${hub}, gateway ${gw}).`);
    return;
  }
  if (sub === "delete" && pos.length === 1) {
    const name = validateProfileName(pos[0]);
    await deleteSealedSession(name, "gateway");
    await deleteSealedSession(name, "hub");
    delete index.profiles[name];
    if (index.active === name) index.active = Object.keys(index.profiles)[0] || "default";
    await writeProfileIndex(index);
    console.log(`Deleted profile "${name}" and removed its stored keychain credentials.`);
    return;
  }
  throw Error("Usage: zpatch profile list|use <name>|create <name> [hub-url] [gateway-url]|delete <name> [--json]");
}

async function whatsNewCommand(args: string[]) {
  const allowed = new Set(["--all", "--json"]);
  if (args.some(a => !allowed.has(a))) throw Error("Usage: zpatch whats-new [--all] [--json]");
  const all = args.includes("--all");
  const jsonFlag = args.includes("--json");
  const items = all ? CHANGELOG : CHANGELOG.slice(0, 1);
  if (jsonFlag) {
    console.log(JSON.stringify({ current: CHANGELOG[0].version, releases: items }, null, 2));
    return;
  }
  for (const rel of items) {
    console.log(`zpatch v${rel.version} (${rel.date}) — ${rel.title}`);
    for (const h of rel.highlights) console.log(`  • ${h}`);
    if (all) console.log("");
  }
  if (!all) console.log("\nPass --all to view older releases, or open `/whats-new` in the interactive TUI.");
}

async function uninstallCommand(args: string[]) {
  const allowed = new Set(["--keep-config", "--keep-keychain", "--purge", "--dry-run", "--global", "--yes", "-y"]);
  for (const arg of args) {
    if (!allowed.has(arg)) throw Error("Usage: zpatch uninstall [--keep-config] [--keep-keychain] [--purge] [--dry-run] [--global] [--yes]");
  }
  const keepConfig = args.includes("--keep-config") && !args.includes("--purge");
  const keepKeychain = args.includes("--keep-keychain") && !args.includes("--purge");
  const dryRun = args.includes("--dry-run");
  const removeGlobal = args.includes("--global");
  const yes = args.includes("--yes") || args.includes("-y");
  const exists = await lstat(base).then(st => st.isDirectory(), () => false);
  if (!exists && !removeGlobal) {
    console.log(`zpatch is not installed in ${base}.`);
    console.log("To also remove the global npm shim (if installed), run: npm uninstall -g @zainriazdev/zpatch");
    return;
  }
  const entries = exists ? await readdir(base).catch(() => [] as string[]) : [];
  const removable = entries.filter(name => !(keepConfig && name === "config.json"));
  if (removable.length === 0 && !removeGlobal) {
    console.log(`No zpatch binaries or credentials found in ${base}.`);
    console.log("To also remove the global npm shim (if installed), run: npm uninstall -g @zainriazdev/zpatch");
    return;
  }
  if (dryRun) {
    console.log(`Dry run — would remove from ${base}: ${removable.join(", ") || "(none)"}`);
    console.log(`  keep config.json : ${keepConfig}`);
    console.log(`  clear keychain   : ${!keepKeychain}`);
    console.log(`  npm uninstall -g : ${removeGlobal}`);
    return;
  }
  if (!yes) {
    if (!process.stdin.isTTY) throw Error("Pass --yes to uninstall non-interactively.");
    const prompt = createInterface({ input: process.stdin, output: process.stderr });
    try {
      const answer = await prompt.question(`Uninstall zpatch local binaries, cache, and keychain credentials from ${base}? Type "uninstall" to confirm: `);
      if (answer.trim().toLowerCase() !== "uninstall") {
        console.error("Uninstall cancelled.");
        process.exitCode = 1;
        return;
      }
    } finally {
      prompt.close();
    }
  }
  if (!keepKeychain) {
    const index = await readProfileIndex();
    const profs = Array.from(new Set(["default", index.active, ...Object.keys(index.profiles)]));
    for (const p of profs) {
      await osVaultDelete(sessionVaultKeyName(p, "gateway")).catch(() => {});
      await osVaultDelete(sessionVaultKeyName(p, "hub")).catch(() => {});
    }
    await osVaultDelete("cache-key").catch(() => {});
  }
  for (const name of removable) {
    await rm(join(base, name), { recursive: true, force: true });
  }
  const remaining = await readdir(base).catch(() => [] as string[]);
  if (remaining.length === 0) {
    await rm(base, { recursive: true, force: true }).catch(() => {});
  }
  console.log(`Uninstalled local zpatch files from ${base}${keepConfig ? " (kept config.json)" : ""}${keepKeychain ? " (kept keychain)" : ""}.`);
  if (removeGlobal) {
    const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";
    const res = await runSubprocess(npmCmd, ["uninstall", "-g", "@zainriazdev/zpatch"], { timeoutMs: 60_000 });
    if (res.code === 0) {
      console.log("Removed global npm package @zainriazdev/zpatch.");
    } else {
      console.log("Could not remove global npm shim automatically. Run: npm uninstall -g @zainriazdev/zpatch");
    }
  } else {
    console.log("To also remove the global npm shim, run: npm uninstall -g @zainriazdev/zpatch");
  }
}

function extractGlobalProfile(rawArgs: string[]): { profile?: string; args: string[] } {
  let profile: string | undefined;
  const out: string[] = [];
  for (let i = 0; i < rawArgs.length; i++) {
    const arg = rawArgs[i];
    if (arg === "--profile" && i + 1 < rawArgs.length) {
      profile = validateProfileName(rawArgs[++i]);
    } else if (arg.startsWith("--profile=")) {
      profile = validateProfileName(arg.slice("--profile=".length));
    } else {
      out.push(arg);
    }
  }
  return { profile, args: out };
}

async function loginHubCommand(profile: string, hubRaw: string | undefined, noBrowser: boolean, forceCode: boolean) {
  const saved = await readCredentialsFile();
  const origin = endpoint(hubRaw || await configuredHubOrigin(saved));
  const session = await oauth(origin, noBrowser ? false : openBrowser, forceCode);
  const vaultInfo = await saveSealedSession(profile, session, "hub");
  const index = await readProfileIndex();
  index.active = profile;
  const prev = index.profiles[profile] ?? { name: profile, gateway: saved?.gateway ?? gatewayDefault, hub: origin.origin, updated_at: "" };
  index.profiles[profile] = {
    ...prev,
    hub: origin.origin,
    issuer: session.issuer ?? prev.issuer,
    username: session.username ?? prev.username,
    display_name: session.display_name ?? prev.display_name,
    email: session.email ?? prev.email,
    access_mode: session.access_mode ?? prev.access_mode,
    fleet_team: session.fleet_team ?? prev.fleet_team,
    vault_kind: vaultInfo.ref,
    vault_backend: vaultInfo.backend,
    updated_at: new Date().toISOString(),
  };
  await writeProfileIndex(index);
  const launcherVersion = await readLauncherVersion();
  void recordRemoteActivity(session, "cli.login", origin.origin, "ok", launcherVersion);
  const who = session.username ? ` as ${session.username}` : "";
  console.log(`Signed in to Fleet Hub ${origin.origin}${who} (profile ${profile} · vault ${vaultInfo.backend} · TTL ${formatRemaining(session.expires)}).`);
}

async function main() {
  if (Number(process.versions.node.split(".")[0]) < 22) throw Error("Install Node.js 22 or newer to run zpatch.");
  const { profile: flagProfile, args } = extractGlobalProfile(process.argv.slice(2));
  if (args[0] === "config") return archiveConfig(args.slice(1));
  if (args[0] === "uninstall" || args[0] === "--uninstall") return uninstallCommand(args.slice(1));
  if (args[0] === "whats-new" || args[0] === "changelog" || args[0] === "--whats-new") return whatsNewCommand(args.slice(1));
  if (args[0] === "profile") return profileCommand(args.slice(1));
  if (args[0] === "logout") return logoutCommand(args.slice(1), flagProfile);

  const system = await device();
  if (args[0] === "whoami") return whoamiCommand(args.slice(1), system.platform, flagProfile);

  const login = args[0] === "login";
  const isUpdate = args[0] === "update";
  const isStatus = args[0] === "status" || args[0] === "version";
  if (isStatus) {
    const jsonFlag = args.slice(1).includes("--json");
    if (args.slice(1).some(a => a !== "--json")) throw Error(`Usage: zpatch ${args[0]} [--json]`);
    const state = await inspectionState(system.platform, flagProfile);
    if (jsonFlag) {
      console.log(JSON.stringify({ ...system, ...state }, null, 2));
    } else {
      console.log(`zpatch launcher : ${state.launcher_version} (@zainriazdev/zpatch)`);
      console.log(`native binary   : ${state.verified_binary_version ?? state.installed_version ?? "not installed"} (${state.installation})`);
      if (state.binary_sha256) console.log(`binary sha256   : ${state.binary_sha256}`);
      if (state.binary_path) console.log(`install path    : ${state.binary_path}`);
      console.log(`cockpit binary  : ${state.cockpit_installed ? "present" : "missing"}`);
      console.log(`active profile  : ${state.profile} (${state.signed_in ? (state.username || "signed in") : "signed out"}${state.token_remaining ? ` · TTL ${state.token_remaining}` : ""})`);
      console.log(`credential vault: ${state.vault_backend}`);
      console.log(`release gateway : ${state.gateway}`);
      console.log(`fleet hub       : ${state.hub}${state.hub_signed_in ? " (authenticated)" : ""}`);
    }
    if (state.installation === "invalid") process.exitCode = 3;
    return;
  }
  if (isUpdate) {
    const updateFlags = args.slice(1);
    const allowedUpdate = new Set(["--no-browser", "--copy-code", "--check", "--force", "--json", "--no-self-update", "--reauth"]);
    if (updateFlags.some(a => !allowedUpdate.has(a))) {
      throw Error("Usage: zpatch update [--check] [--force] [--json] [--no-self-update] [--reauth] [--no-browser] [--copy-code]");
    }
    const saved = await readCredentialsFile().catch(() => null);
    return install(system, saved, updateFlags.includes("--no-browser"), updateFlags.includes("--copy-code"), {
      checkOnly: updateFlags.includes("--check"),
      force: updateFlags.includes("--force"),
      json: updateFlags.includes("--json"),
      noSelfUpdate: updateFlags.includes("--no-self-update"),
      reauth: updateFlags.includes("--reauth"),
      profile: flagProfile,
      isUpdate: true,
    });
  }

  const interactive = process.stdin.isTTY && process.stdout.isTTY;
  let onboard = false;
  if (login) {
    const loginArgs = args.slice(1);
    let noBrowser = false;
    let forceCode = false;
    let reauth = false;
    let hubOnly = false;
    let hubURL: string | undefined;
    for (let i = 0; i < loginArgs.length; i++) {
      const a = loginArgs[i];
      if (a === "--no-browser") noBrowser = true;
      else if (a === "--copy-code") forceCode = true;
      else if (a === "--reauth" || a === "--force") reauth = true;
      else if (a === "--hub") {
        hubOnly = true;
        if (i + 1 < loginArgs.length && !loginArgs[i + 1].startsWith("--")) hubURL = loginArgs[++i];
      } else if (a.startsWith("--hub=")) {
        hubOnly = true;
        hubURL = a.slice("--hub=".length);
      } else {
        throw Error("Usage: zpatch login [--hub [URL]] [--profile NAME] [--reauth] [--no-browser] [--copy-code]");
      }
    }
    const index = await readProfileIndex();
    const prof = validateProfileName(flagProfile || process.env.ZPATCH_PROFILE || index.active || "default");
    if (hubOnly) {
      await loginHubCommand(prof, hubURL, noBrowser, forceCode);
      return;
    }
    const existing = await readCredentialsFile().catch(() => null);
    await install(system, existing, noBrowser, forceCode, { reauth, profile: prof });
    if (!interactive) return;
    onboard = true;
  }

  const installFlags = args;
  const installOnlyFlags = installFlags.length > 0 && installFlags.every(arg => arg === "--no-browser" || arg === "--copy-code");
  const noBrowser = installOnlyFlags && installFlags.includes("--no-browser");
  const forceCode = installOnlyFlags && installFlags.includes("--copy-code");

  if (args[0] === "doctor") {
    const directory = await installDirectory();
    const space = await statfs(directory, { bigint: true });
    const writable = await access(directory, constants.W_OK).then(() => true, () => false);
    const state = await inspectionState(system.platform, flagProfile);
    console.log(JSON.stringify({ ...system, os: process.platform, os_release: release(), hardware_arch: machine(),
      node_version: process.versions.node, logical_cpus: availableParallelism(), memory_bytes: totalmem(),
      free_bytes: (space.bavail * space.bsize).toString(), install_directory_writable: writable, ...state }));
    if (state.installation === "invalid") process.exitCode = 3;
    return;
  }
  let config = await readCredentialsFile();
  if (config === null) {
    const setup = "Run `zpatch login` (or plain `zpatch` / `zpatcher`) to sign in and install zpatch. Then run `zpatch` again.";
    if (args.length === 1 && ["--help", "-h"].includes(args[0])) return console.log(setup);
    if (args.length && !installOnlyFlags) throw Error(setup);
    await install(system, null, noBrowser, forceCode, { profile: flagProfile });
    onboard = interactive;
    config = await readCredentialsFile();
    if (!config) throw Error("installation metadata missing after sign-in");
  }
  let executable: string;
  try {
    executable = await installed(config, system.platform);
  } catch (error) {
    const missingBin = (error as NodeJS.ErrnoException)?.code === "ENOENT";
    if (missingBin && (args.length === 0 || installOnlyFlags)) {
      await install(system, null, noBrowser, forceCode, { profile: flagProfile });
      onboard = interactive;
      config = await readCredentialsFile();
      if (!config) throw Error("installation metadata missing after sign-in");
      executable = await installed(config, system.platform);
    } else {
      throw error;
    }
  }
  const launcherVersion = await readLauncherVersion();
  const activeProfile = flagProfile || process.env.ZPATCH_PROFILE || config.profile || (await readProfileIndex()).active || "default";
  const cleanEnv = scrubEnv({
    ZPATCH_BINARY_SHA256: process.env.ZPATCH_BINARY_SHA256 || config.sha256,
    ZPATCH_LAUNCHER_VERSION: launcherVersion,
    ZPATCH_PROFILE: activeProfile,
  });
  const hubOrigin = await configuredHubOrigin(config);
  if (hubOrigin && !cleanEnv.ZPATCH_HUB_URL) cleanEnv.ZPATCH_HUB_URL = hubOrigin;
  const child = spawn(executable, onboard ? ["setup"] : installOnlyFlags ? [] : args, { stdio: "inherit", env: cleanEnv });
  for (const signal of ["SIGINT", "SIGTERM"] as const) process.on(signal, () => child.kill(signal));
  process.exitCode = await new Promise<number>((resolveExit, reject) => {
    child.once("error", reject);
    child.once("exit", (code, signal) => resolveExit(code ?? (signal === "SIGINT" ? 130 : 143)));
  });
}

if (process.argv[1] && pathToFileURL(await realpath(process.argv[1])).href === import.meta.url) {
  main().catch((error: Error) => {
    console.error(error.message);
    process.exitCode = 3;
  });
}
