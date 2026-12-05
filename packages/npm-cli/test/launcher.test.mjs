import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { chmod, copyFile, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { browserCommand, detectDevice, oauth, terminalCode } from "../build/zpatch.js";

const launcher = fileURLToPath(new URL("../build/zpatch.js", import.meta.url));

test("interactive OAuth uses a loopback callback and S256 PKCE", async () => {
  let origin, redirectURI, authorization;
  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString("utf8");
    const path = new URL(req.url, origin).pathname;
    if (path === "/.well-known/oauth-protected-resource/mcp") {
      res.end(JSON.stringify({ resource: origin + "/mcp", authorization_servers: [origin] }));
    } else if (path === "/.well-known/oauth-authorization-server") {
      res.end(JSON.stringify({ issuer: origin, registration_endpoint: origin + "/register",
        authorization_endpoint: origin + "/authorize", token_endpoint: origin + "/token" }));
    } else if (path === "/register") {
      const registration = JSON.parse(body);
      redirectURI = registration.redirect_uris[0];
      assert.match(redirectURI, /^http:\/\/127\.0\.0\.1:\d+\/callback$/);
      res.end(JSON.stringify({ client_id: "fixture-client" }));
    } else if (path === "/token") {
      const form = new URLSearchParams(body);
      assert.equal(form.get("redirect_uri"), redirectURI);
      assert.equal(form.get("resource"), origin + "/mcp");
      assert.equal(form.get("code"), "fixture-code");
      assert.equal(createHash("sha256").update(form.get("code_verifier")).digest("base64url"),
        authorization.searchParams.get("code_challenge"));
      res.end(JSON.stringify({ access_token: "fixture-access", expires_in: 60 }));
    } else {
      res.writeHead(404).end();
    }
  });
  try {
    await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
    origin = "http://127.0.0.1:" + server.address().port;
    let callbackChecks;
    const session = await oauth(new URL(origin), async url => {
      authorization = url;
      const callback = new URL(redirectURI);
      const state = authorization.searchParams.get("state");
      callback.search = new URLSearchParams({ code: "fixture-code", state: "wrong-state", iss: origin }).toString();
      callbackChecks = fetch(callback).then(async rejected => {
        assert.equal(rejected.status, 400);
        await rejected.text();
        callback.searchParams.set("state", state);
        callback.searchParams.append("state", state);
        const duplicate = await fetch(callback);
        assert.equal(duplicate.status, 400);
        await duplicate.text();
        callback.searchParams.set("state", state);
        const approved = await fetch(callback);
        assert.equal(approved.status, 200);
        assert.match(await approved.text(), /Approval received/);
      });
      return true;
    });
    await callbackChecks;
    assert.equal(authorization.searchParams.get("code_challenge_method"), "S256");
    assert.equal(session.token, "fixture-access");
  } finally {
    server.close();
  }
});

test("browser opening uses platform handlers and leaves SSH and headless sessions manual", () => {
  const url = "https://example.invalid/authorize?one=1&two=2";
  assert.deepEqual(browserCommand("win32", url, {}), ["rundll32.exe", "url.dll,FileProtocolHandler", url]);
  assert.deepEqual(browserCommand("darwin", url, {}), ["open", url]);
  assert.deepEqual(browserCommand("linux", url, { WAYLAND_DISPLAY: "wayland-0" }), ["xdg-open", url]);
  assert.deepEqual(browserCommand("linux", url, { WSL_DISTRO_NAME: "Ubuntu" }), ["rundll32.exe", "url.dll,FileProtocolHandler", url]);
  assert.equal(browserCommand("linux", url, {}), null);
  assert.equal(browserCommand("win32", url, { SSH_CONNECTION: "connected" }), null);
});

test("pasted authorization responses must match the current issuer and terminal", () => {
  const issuer = "https://auth.example.test";
  const state = "current-terminal";
  const code = "a".repeat(43);
  const redirect = new URL(issuer + "/cli/terminal");
  const encode = (data) => Buffer.from(JSON.stringify(data)).toString("base64url");
  const valid = { iss: issuer, state, code };
  assert.equal(terminalCode(encode(valid), redirect, issuer, state), code);
  assert.equal(terminalCode(encode({ ...valid, state: "stale" }), redirect, issuer, state), undefined);
  assert.equal(terminalCode(encode({ ...valid, iss: "https://other.example.test" }), redirect, issuer, state), undefined);
  assert.equal(terminalCode(encode({ ...valid, code: "short" }), redirect, issuer, state), undefined);

  const loopback = new URL("http://127.0.0.1:34567/callback");
  const url = new URL(loopback);
  url.search = new URLSearchParams(valid).toString();
  assert.equal(terminalCode(url.href, loopback, issuer, state), code);
  url.searchParams.append("code", code);
  assert.equal(terminalCode(url.href, loopback, issuer, state), undefined);
  url.searchParams.set("code", code);
  url.port = "34568";
  assert.equal(terminalCode(url.href, loopback, issuer, state), undefined);
});

test("OS, architecture and libc support matrix", () => {
  for (const arch of ["x64", "arm64"]) {
    assert.deepEqual(detectDevice("linux", arch, "2.36"), { platform: "linux-" + arch, arch, libc: "glibc" });
    assert.equal(detectDevice("linux", arch, undefined, "/lib/ld-musl-aarch64.so.1").libc, "musl");
  }
  assert.equal(detectDevice("win32", "x64").platform, "win32-x64");
  assert.equal(detectDevice("darwin", "arm64").platform, "darwin-arm64");
  assert.throws(() => detectDevice("linux", "x64"), /determine Linux libc/);
  for (const [os, arch] of [["freebsd", "x64"], ["linux", "ia32"], ["darwin", "x64"], ["win32", "arm64"]]) {
    assert.throws(() => detectDevice(os, arch), /supported platforms/);
  }
});

function run(args, env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [launcher, ...args], { env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
    let out = "", err = "";
    child.stdout.on("data", chunk => { out += chunk; });
    child.stderr.on("data", chunk => { err += chunk; });
    child.on("error", reject);
    child.on("exit", code => resolve({ code, out, err }));
  });
}

function tarEntry(name, data) {
  const header = Buffer.alloc(512);
  header.write(name, 0);
  header.write("0000755\0", 100);
  header.write(data.length.toString(8).padStart(11, "0") + "\0", 124);
  header.fill(32, 148, 156);
  header[156] = 48;
  header.write("ustar\0", 257);
  const checksum = header.reduce((sum, v) => sum + v, 0);
  header.write(checksum.toString(8).padStart(6, "0") + "\0 ", 148);
  return Buffer.concat([header, data, Buffer.alloc((512 - data.length % 512) % 512)]);
}

test("archive defaults can be managed offline before login", async () => {
  const home = await mkdtemp(join(tmpdir(), "zpatch-config-test-"));
  const env = { ZPATCH_HOME: home, ZPATCH_DEFAULT_TARGET: undefined, ZPATCH_TARGET: undefined };
  const get = async (extra = {}) => {
    const result = await run(["config", "get", "default-target", "--json"], {...env, ...extra});
    assert.equal(result.code, 0, result.err);
    return JSON.parse(result.out);
  };
  try {
    assert.deepEqual(await get(), { target: "123.txt", target_source: "builtin_default" });
    assert.equal((await run(["config", "set", "default-target", "books/meta.txt"], env)).code, 0);
    assert.deepEqual(await get(), { target: "books/meta.txt", target_source: "config" });
    assert.deepEqual(await get({ ZPATCH_DEFAULT_TARGET: "env.txt" }), { target: "env.txt", target_source: "env" });
    assert.equal((await run(["config", "set", "default-target", "../evil.txt"], env)).code, 3);
    assert.equal((await get()).target, "books/meta.txt");
    assert.equal((await run(["config", "reset", "default-target"], env)).code, 0);
    assert.deepEqual(await get(), { target: "123.txt", target_source: "builtin_default" });
    assert.deepEqual(await readdir(home), ["config.json"]);
  } finally {
    await rm(home, { recursive: true, force: true });
  }
});

test("installed launcher forwards native file and target flags and the default environment", {
  skip: !process.env.ZPATCH_TARGET_TEST_CLI,
}, async () => {
  const home = await mkdtemp(join(tmpdir(), "zpatch-passthrough-test-"));
  try {
    const install = join(home, "local-fixture");
    const executable = join(install, process.platform === "win32" ? "zpatch.exe" : "zpatch");
    await mkdir(install, { mode: 0o700 });
    await copyFile(process.env.ZPATCH_TARGET_TEST_CLI, executable);
    await chmod(executable, 0o700);
    await writeFile(join(home, "credentials.json"), JSON.stringify({
      install, platform: process.platform + "-" + process.arch,
      sha256: createHash("sha256").update(await readFile(executable)).digest("hex"),
    }));
    const archive = join(install, "test.zip");
    await writeFile(archive, Buffer.from("504b0506000000000000000000000000000000000000", "hex"));
    const env = { ZPATCH_HOME: home, ZPATCH_DEFAULT_TARGET: "env.txt" };
    for (const [flags, name, source] of [
      [["--file", archive, "--target", "books/meta.txt"], "books/meta.txt", "argument"],
      [["--dir", install], "env.txt", "env"],
    ]) {
      const result = await run(["scan", ...flags, "--json"], env);
      assert.equal(result.code, 0, result.err);
      const row = JSON.parse(result.out);
      assert.equal(row.target, name);
      assert.equal(row.target_source, source);
    }
    if (process.env.ZPATCH_TARGET_TEST_COCKPIT) {
      const companion = join(install, process.platform === "win32" ? "zpatch-cockpit.exe" : "zpatch-cockpit");
      await copyFile(process.env.ZPATCH_TARGET_TEST_COCKPIT, companion);
      await chmod(companion, 0o700);
      const result = await run(["fleet", "--help"], env);
      assert.equal(result.code, 0, result.err);
      assert.match(result.out, /open the interactive fleet wizard/);
    }
  } finally {
    await rm(home, { recursive: true, force: true });
  }
});

test("gated launcher preflight, archive tamper, installed tamper, and archive boundary", async () => {
  const home = await mkdtemp(join(tmpdir(), "zpatch-launcher-test-"));
  const executable = process.platform === "win32" ? "zpatch.exe" : "zpatch";
  const payload = Buffer.from("verified fixture bytes");
  const artifact = gzipSync(Buffer.concat([tarEntry(executable, payload), Buffer.alloc(1024)]));
  let body = artifact, digest = createHash("sha256").update(artifact).digest("hex");
  let advertisedSize = artifact.length, downloads = 0;
  const server = createServer((req, res) => {
    if (req.url === "/auth/login") {
      res.end(JSON.stringify({ token: "fixture-session", expires: 2_000_000_000 }));
    } else if (req.url.startsWith("/releases/latest?")) {
      assert.equal(req.headers.authorization, "Bearer fixture-session");
      res.end(JSON.stringify({ url: "/download/fixture", version: "0.6.0", sha256: digest,
        format: "bundle.tar.gz", size_bytes: advertisedSize, unpacked_bytes: 4096 }));
    } else if (req.url === "/download/fixture") {
      assert.equal(req.headers.authorization, undefined);
      downloads++;
      res.end(body);
    } else {
      res.writeHead(404).end();
    }
  });
  try {
    await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
    const env = { ZPATCH_HOME: home, ZPATCH_GATEWAY: "http://127.0.0.1:" + server.address().port,
      ZPATCH_LICENSE: "fixture-license", ZPATCH_TOKEN: "", ZPATCH_VERSION: "" };
    const doctor = await run(["doctor"], env);
    assert.equal(doctor.code, 0, doctor.err);
    const report = JSON.parse(doctor.out);
    assert.equal(report.installation, "missing");
    assert.equal(report.os, process.platform);
    assert.equal(report.arch, process.arch);
    assert.ok(report.logical_cpus > 0 && report.memory_bytes > 0 && report.hardware_arch);
    const firstHelp = await run(["--help"], env);
    assert.equal(firstHelp.code, 0, firstHelp.err);
    assert.match(firstHelp.out, /Run `zpatch login`/);
    const missingVersion = await run(["--version"], env);
    assert.equal(missingVersion.code, 3);
    assert.match(missingVersion.err, /Run `zpatch login`/);
    assert.doesNotMatch(missingVersion.err, /ENOENT|credentials\.json/);
    assert.equal(downloads, 0);

    advertisedSize = Number.MAX_SAFE_INTEGER;
    const disk = await run([], env);
    assert.equal(disk.code, 3, disk.err);
    assert.match(disk.err, /Preparing zpatch/);
    assert.match(disk.err, /insufficient disk space/);
    assert.equal(downloads, 0);

    advertisedSize = artifact.length;
    body = Buffer.from(artifact);
    body[20] ^= 1;
    const tamper = await run(["login"], env);
    assert.equal(tamper.code, 3);
    assert.match(tamper.err, /SHA-256 mismatch/);
    assert.deepEqual(await readdir(join(home, "bin")), []);

    body = artifact;
    const ok = await run(["login"], env);
    assert.equal(ok.code, 0, ok.err);
    const before = await readFile(join(home, "credentials.json"));
    const config = JSON.parse(before);
    const installed = join(config.install, executable);
    assert.deepEqual(await readFile(installed), payload);

    const unsafe = gzipSync(Buffer.concat([tarEntry("../outside", payload), Buffer.alloc(1024)]));
    body = unsafe;
    advertisedSize = unsafe.length;
    digest = createHash("sha256").update(unsafe).digest("hex");
    const rejected = await run(["update"], env);
    assert.equal(rejected.code, 3);
    assert.match(rejected.err, /invalid or oversized release archive entry/);
    assert.deepEqual(await readFile(join(home, "credentials.json")), before);

    await writeFile(installed, Buffer.from("modified executable"));
    const exec = await run(["--version"], env);
    assert.equal(exec.code, 3);
    assert.match(exec.err, /installed binary checksum mismatch/);
  } finally {
    server.close();
    await rm(home, { recursive: true, force: true });
  }
});
