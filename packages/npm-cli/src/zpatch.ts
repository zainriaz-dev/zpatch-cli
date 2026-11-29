#!/usr/bin/env node
import { createHash, randomBytes } from "node:crypto";
import { createReadStream, createWriteStream } from "node:fs";
import { access, lstat, mkdir, mkdtemp, open, readFile, rename, rm, statfs, writeFile, realpath } from "node:fs/promises";
import { createServer } from "node:http";
import { availableParallelism, homedir, machine, release, totalmem } from "node:os";
import { constants } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { Writable, Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline/promises";
import { pathToFileURL } from "node:url";
import { createGunzip } from "node:zlib";

const base = resolve(process.env.ZPATCH_HOME || join(homedir(), ".zpatch"));
const bin = join(base, "bin");
const credentials = join(base, "credentials.json");
const sha256 = /^[0-9a-f]{64}$/;
const versionPattern = /^[a-zA-Z0-9][\w.-]{0,63}$/;
const secureNames = /^(?:BREVO_API_KEY|GOOGLE_APPLICATION_CREDENTIALS|GOOGLE_API_KEY|CLOUDFLARE_API_TOKEN|APPWRITE_API_KEY|ZPATCH_LICENSE|ZPATCH_TOKEN|ZPATCH_SIGNING_KEY|ZPATCH_BRIDGE_SECRET|ZPATCH_GCS_.*)$/;
const gatewayDefault = "https://usnode.zainriaz.dev";

export function detectDevice(os: string, arch: string, glibc?: string, objects = "") {
  const platform = os + "-" + arch;
  if (!["linux-x64", "linux-arm64", "darwin-arm64", "win32-x64"].includes(platform))
    throw Error("supported platforms are linux-x64, linux-arm64, darwin-arm64 and win32-x64");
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

type Credentials = { gateway: string; version: string; platform: string; sha256: string; install?: string; token: string; expires: number };
type Session = Pick<Credentials, "token" | "expires">;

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

async function jsonRequest(url: URL, opts: RequestInit = {}) {
  const response = await fetch(url, { ...opts, redirect: "error", signal: AbortSignal.timeout(20_000) });
  if (!response.ok) {
    await response.body?.cancel();
    throw Error("request failed with HTTP " + response.status);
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
      if (size > 128 * 1024) throw Error("oversized JSON response");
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
  return new Promise(resolve => {
    const child = spawn(program, args, { stdio: "ignore", windowsHide: true });
    child.once("error", () => resolve(false));
    child.once("spawn", () => resolve(true));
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

export async function oauth(server: URL, launchBrowser: ((url: URL) => Promise<boolean>) | false = openBrowser, forceCode = false): Promise<Session> {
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
    const url = new URL("http://127.0.0.1/" + (request.url ?? "").replace(/^\/+/, ""));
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
      response.writeHead(200).end("Approval received. Return to your terminal to see download and verification progress.");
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
      callbackHost = "127.0.0.1:" + address.port;
      redirect = new URL("http://" + callbackHost + "/callback");
    }
    const registration = await jsonRequest(oauthEndpoint(metadata.registration_endpoint), post({
      client_name: "zpatch launcher", redirect_uris: [redirect.href], token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"], response_types: ["code"],
    }));
    if (typeof registration.client_id !== "string") throw Error("OAuth registration rejected");
    const authorize = oauthEndpoint(metadata.authorization_endpoint);
    authorize.search = new URLSearchParams({
      client_id: registration.client_id, redirect_uri: redirect.href, resource, state,
      response_type: "code", scope: "zpatch:read", code_challenge: challenge, code_challenge_method: "S256",
    }).toString();
    console.error("Sign-in link for this terminal:\n" + authorize.href);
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
    const session = await jsonRequest(oauthEndpoint(metadata.token_endpoint), {
      method: "POST", body: new URLSearchParams({
        grant_type: "authorization_code", client_id: registration.client_id, code,
        redirect_uri: redirect.href, resource, code_verifier: verifier,
      }),
    });
    if (typeof session.access_token !== "string" || !Number.isFinite(session.expires_in))
      throw Error("invalid OAuth token response");
    return { token: session.access_token, expires: Math.floor(Date.now() / 1000) + session.expires_in };
  } finally {
    callback.close();
    callback.closeIdleConnections();
  }
}

async function authenticate(server: URL, saved?: Credentials, noBrowser = false, forceCode = false): Promise<Session> {
  if (process.env.ZPATCH_TOKEN) return { token: process.env.ZPATCH_TOKEN, expires: 0 };
  if (saved?.gateway === server.origin && saved.expires > Date.now() / 1000 + 10)
    return { token: saved.token, expires: saved.expires };
  if (!loopback(server) && !process.env.ZPATCH_LICENSE) return oauth(server, noBrowser ? false : openBrowser, forceCode);
  const license = process.env.ZPATCH_LICENSE || await privateInput("License: ");
  const session = await jsonRequest(new URL("/auth/login", server), post({ license }));
  if (typeof session.token !== "string" || !Number.isFinite(session.expires))
    throw Error("invalid login response");
  return session;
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
    /^\/[a-z0-9][a-z0-9.-]+\/releases\/(?:linux-x64|linux-arm64|darwin-arm64|win32-x64)\/[0-9A-Za-z.-]+\/bundle\.tar\.gz$/.test(url.pathname) &&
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
    return parseInt(value, 8);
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

async function install(deviceInfo: Awaited<ReturnType<typeof device>>, saved?: Credentials, noBrowser = false, forceCode = false) {
  const { platform, arch } = deviceInfo;
  const server = endpoint(process.env.ZPATCH_GATEWAY || saved?.gateway || gatewayDefault);
  const requested = process.env.ZPATCH_VERSION;
  if (requested && !versionPattern.test(requested)) throw Error("invalid version");
  const directory = await installDirectory();
  await access(directory, constants.W_OK);
  await checkSpace(directory, 16n << 20n);
  console.error(`Preparing zpatch for ${platform}${deviceInfo.libc ? ` (${deviceInfo.libc})` : ""} with Node.js ${process.versions.node}.`);
  const session = await authenticate(server, saved, noBrowser, forceCode);
  const release = requested ? "/releases/" + platform + "/" + requested : "/releases/latest?platform=" + platform;
  const meta = await jsonRequest(new URL(release, server), { headers: { Authorization: "Bearer " + session.token } });
  const size = meta.size_bytes ?? meta.bytes;
  const version = meta.version ?? requested;
  if (typeof version !== "string" || !versionPattern.test(version) || (requested && version !== requested) ||
      (meta.platform !== undefined && meta.platform !== platform) || (meta.arch !== undefined && meta.arch !== arch) ||
      (meta.format !== undefined && !["bundle.tar.gz", "zpatch"].includes(meta.format)) ||
      !sha256.test(meta.sha256) || !Number.isSafeInteger(size) || size <= 0 ||
      (meta.expires_at !== undefined && !(Date.parse(meta.expires_at) > Date.now())))
    throw Error("invalid release manifest");
  const isBundle = meta.format === "bundle.tar.gz";
  const unpacked = meta.unpacked_bytes ?? (isBundle ? size * 20 + (64 << 20) : size);
  if (!Number.isSafeInteger(unpacked) || unpacked <= 0) throw Error("invalid extraction size");
  await privateDirectory(base);
  await privateDirectory(bin);
  await checkSpace(bin, BigInt(size) + BigInt(unpacked) + BigInt(16 << 20));
  const url = downloadURL(meta.url, server);
  console.error(`Downloading zpatch ${version} for ${platform} (${(size / 1048576).toFixed(1)} MiB)…`);
  const locked = await mkdtemp(join(bin, "release-"));
  const stage = await mkdtemp(join(bin, ".download-")).catch(async error => {
    await rm(locked, { recursive: true, force: true });
    throw error;
  });
  const tmp = join(stage, "download"), cred = join(stage, "credentials.json");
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
    let received = 0, reported = 0;
    const meter = new Transform({
      transform(chunk, _encoding, done) {
        received += chunk.length;
        if (received > size) return done(Error("oversized download"));
        hash.update(chunk);
        const progress = Math.floor(received * 100 / size);
        if (process.stderr.isTTY && progress >= reported + 10 && progress < 100) {
          reported = progress;
          console.error(`Downloaded ${progress}%`);
        }
        done(null, chunk);
      },
    });
    await pipeline(Readable.fromWeb(response.body as Parameters<typeof Readable.fromWeb>[0]), meter,
                   createWriteStream(tmp, { flags: "wx", mode: 0o700 }));
    if (received !== size || hash.digest("hex") !== meta.sha256) throw Error("binary SHA-256 mismatch");
    console.error("Download verified. Installing zpatch…");

    const executable = join(locked, process.platform === "win32" ? "zpatch.exe" : "zpatch");
    if (isBundle) await extractBundle(tmp, locked, unpacked);
    else await rename(tmp, executable);
    if (!(await lstat(executable)).isFile()) throw Error("release has no regular zpatch binary");
    await writeFile(cred, JSON.stringify({ gateway: server.origin, version, platform, sha256: await digest(executable),
      install: locked, ...session }), { flag: "wx", mode: 0o600 });
    await rename(cred, credentials);
    committed = true;
    console.log("Installed zpatch " + version + " for " + platform);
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
  const executable = dir ? join(dir, process.platform === "win32" ? "zpatch.exe" : "zpatch") : join(base, "zpatch-" + config.sha256);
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
  if (key !== "default-target" || !(
    action === "set" && args.length === 3 ||
    action === "reset" && args.length === 2 ||
    action === "get" && (args.length === 2 || args.length === 3 && value === "--json")
  )) throw Error("Usage: zpatch config get default-target [--json], set default-target <name>, or reset default-target");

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
  const tmp = join(base, ".config-" + randomBytes(12).toString("hex"));
  try {
    const out = await open(tmp, "wx", 0o600);
    try {
      await out.writeFile(JSON.stringify(data, null, 2) + "\n");
      await out.sync();
    } finally {
      await out.close();
    }
    await rename(tmp, configured);
  } finally {
    await rm(tmp, { force: true });
  }
}

async function main() {
  if (Number(process.versions.node.split(".")[0]) < 22) throw Error("Install Node.js 22 or newer to run zpatch.");
  const args = process.argv.slice(2);
  if (args[0] === "config") return archiveConfig(args.slice(1));
  const system = await device();
  const login = args[0] === "login";
  const installFlags = login || args[0] === "update" ? args.slice(1) : args;
  const installOnlyFlags = installFlags.length > 0 && installFlags.every(arg => arg === "--no-browser" || arg === "--copy-code");
  const noBrowser = installOnlyFlags && installFlags.includes("--no-browser");
  const forceCode = installOnlyFlags && installFlags.includes("--copy-code");
  const interactive = process.stdin.isTTY && process.stdout.isTTY;
  let onboard = false;
  if (login) {
    if (installFlags.length && !installOnlyFlags) throw Error("Usage: zpatch login [--no-browser] [--copy-code]");
    await install(system, undefined, noBrowser, forceCode);
    if (!interactive) return;
    onboard = true;
  }
  if (args[0] === "update") {
    const saved = await readFile(credentials, "utf8").then(content => JSON.parse(content)).catch(() => undefined);
    return install(system, saved, noBrowser, forceCode);
  }
  if (args[0] === "doctor") {
    const directory = await installDirectory();
    const space = await statfs(directory, { bigint: true });
    const writable = await access(directory, constants.W_OK).then(() => true, () => false);
    const health = await readFile(credentials, "utf8").then(content => installed(JSON.parse(content), system.platform)).then(() => "verified").catch((error: NodeJS.ErrnoException) => error.code === "ENOENT" ? "missing" : "invalid");
    console.log(JSON.stringify({ ...system, os: process.platform, os_release: release(), hardware_arch: machine(),
      node_version: process.versions.node, logical_cpus: availableParallelism(), memory_bytes: totalmem(),
      free_bytes: (space.bavail * space.bsize).toString(), install_directory_writable: writable, installation: health }));
    if (health === "invalid") process.exitCode = 3;
    return;
  }
  let content = await readFile(credentials, "utf8").catch((error: NodeJS.ErrnoException) => {
    if (error.code === "ENOENT") return null;
    throw error;
  });
  if (content === null) {
    const setup = "Run `zpatch login` to sign in and install zpatch. Then run `zpatch` again.";
    if (args.length === 1 && ["--help", "-h"].includes(args[0])) return console.log(setup);
    if (args.length && !installOnlyFlags) throw Error(setup);
    await install(system, undefined, noBrowser, forceCode);
    onboard = interactive;
    content = await readFile(credentials, "utf8");
  }
  const config = JSON.parse(content) as Credentials;
  const executable = await installed(config, system.platform);
  const cleanEnv = Object.fromEntries(Object.entries(process.env).filter(([key]) => !secureNames.test(key)));
  cleanEnv.ZPATCH_BINARY_SHA256 ||= config.sha256;
  const child = spawn(executable, onboard ? ["onboard"] : installOnlyFlags ? [] : args, { stdio: "inherit", env: cleanEnv });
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
