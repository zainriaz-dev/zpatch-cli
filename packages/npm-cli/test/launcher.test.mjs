import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, copyFile, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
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
      res.end(JSON.stringify({ resource: `${origin}/mcp`, authorization_servers: [origin] }));
    } else if (path === "/.well-known/oauth-authorization-server") {
      res.end(JSON.stringify({ issuer: origin, registration_endpoint: `${origin}/register`,
        authorization_endpoint: `${origin}/authorize`, token_endpoint: `${origin}/token` }));
    } else if (path === "/register") {
      const registration = JSON.parse(body);
      redirectURI = registration.redirect_uris[0];
      assert.match(redirectURI, /^http:\/\/127\.0\.0\.1:\d+\/callback$/);
      res.end(JSON.stringify({ client_id: "fixture-client" }));
    } else if (path === "/token") {
      const form = new URLSearchParams(body);
      assert.equal(form.get("redirect_uri"), redirectURI);
      assert.equal(form.get("resource"), `${origin}/mcp`);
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
    origin = `http://127.0.0.1:${server.address().port}`;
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
  const redirect = new URL(`${issuer}/cli/terminal`);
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
    assert.deepEqual(detectDevice("linux", arch, "2.36"), { platform: `linux-${arch}`, arch, libc: "glibc" });
    assert.equal(detectDevice("linux", arch, undefined, "/lib/ld-musl-aarch64.so.1").libc, "musl");
  }
  assert.equal(detectDevice("win32", "x64").platform, "win32-x64");
  for (const arch of ["arm64", "x64"]) assert.equal(detectDevice("darwin", arch).platform, "darwin-" + arch);
  assert.throws(() => detectDevice("linux", "x64"), /determine Linux libc/);
  for (const [os, arch] of [["freebsd", "x64"], ["linux", "ia32"], ["darwin", "ia32"], ["win32", "arm64"]]) {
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
  header.write(`${data.length.toString(8).padStart(11, "0")}\0`, 124);
  header.fill(32, 148, 156);
  header[156] = 48;
  header.write("ustar\0", 257);
  const checksum = header.reduce((sum, v) => sum + v, 0);
  header.write(`${checksum.toString(8).padStart(6, "0")}\0 `, 148);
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
      install, platform: `${process.platform}-${process.arch}`,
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
      assert.match(result.out, /open the interactive fleet (?:wizard|setup)/);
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
    const env = { ZPATCH_HOME: home, ZPATCH_GATEWAY: `http://127.0.0.1:${server.address().port}`,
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

test("lifecycle: zpatcher bin, hub config, update skip-if-current/--check/--force, status, and uninstall", async () => {
  const pkg = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(pkg.bin.zpatch, "build/zpatch.js");
  assert.equal(pkg.bin.zpatcher, "build/zpatch.js");

  const home = await mkdtemp(join(tmpdir(), "zpatch-lifecycle-test-"));
  const executable = process.platform === "win32" ? "zpatch.exe" : "zpatch";
  const payload1 = Buffer.from("verified release 0.7.2 bytes");
  const artifact1 = gzipSync(Buffer.concat([tarEntry(executable, payload1), Buffer.alloc(1024)]));
  const digest1 = createHash("sha256").update(artifact1).digest("hex");

  const payload2 = Buffer.from("verified release 0.7.3 bytes");
  const artifact2 = gzipSync(Buffer.concat([tarEntry(executable, payload2), Buffer.alloc(1024)]));
  const digest2 = createHash("sha256").update(artifact2).digest("hex");

  let activeVersion = "0.7.2";
  let activeBody = artifact1;
  let activeDigest = digest1;
  let downloads = 0;

  const server = createServer((req, res) => {
    if (req.url === "/auth/login") {
      res.end(JSON.stringify({ token: "lifecycle-session", expires: 2_000_000_000 }));
    } else if (req.url.startsWith("/releases/latest?")) {
      res.end(JSON.stringify({
        url: "/download/latest", version: activeVersion, sha256: activeDigest,
        format: "bundle.tar.gz", size_bytes: activeBody.length, unpacked_bytes: 4096,
      }));
    } else if (req.url === "/download/latest") {
      downloads++;
      res.end(activeBody);
    } else {
      res.writeHead(404).end();
    }
  });

  try {
    await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
    const env = {
      ZPATCH_HOME: home,
      ZPATCH_GATEWAY: `http://127.0.0.1:${server.address().port}`,
      ZPATCH_LICENSE: "fixture-license",
      ZPATCH_TOKEN: "",
      ZPATCH_VERSION: "",
      ZPATCH_HUB_URL: "",
    };

    // Hub config defaults to https://hub.zainriaz.dev and validates custom URLs.
    const defaultHub = await run(["config", "get", "hub", "--json"], env);
    assert.equal(defaultHub.code, 0, defaultHub.err);
    assert.deepEqual(JSON.parse(defaultHub.out), { hub: "https://hub.zainriaz.dev", hub_source: "builtin_default" });

    const badHub = await run(["config", "set", "hub", "http://evil.example.com"], env);
    assert.equal(badHub.code, 3);
    const customHub = await run(["config", "set", "hub", "https://hub.example.org"], env);
    assert.equal(customHub.code, 0, customHub.err);
    const savedHub = await run(["config", "get", "hub"], env);
    assert.equal(savedHub.out.trim(), "https://hub.example.org");

    // Initial login installs 0.7.2 (1 download).
    const loginRes = await run(["login"], env);
    assert.equal(loginRes.code, 0, loginRes.err);
    assert.equal(downloads, 1);

    // Status verification gate reports verified 0.7.2 and launcher version.
    const statusRes = await run(["status", "--json"], env);
    assert.equal(statusRes.code, 0, statusRes.err);
    const statusJson = JSON.parse(statusRes.out);
    assert.equal(statusJson.installation, "verified");
    assert.equal(statusJson.installed_version, "0.7.2");
    assert.equal(statusJson.launcher_version, pkg.version);
    assert.equal(statusJson.bundle_sha256, digest1);

    // `zpatch update --check` reports up_to_date without downloading.
    const checkCurrent = await run(["update", "--check", "--json"], env);
    assert.equal(checkCurrent.code, 0, checkCurrent.err);
    assert.equal(JSON.parse(checkCurrent.out).up_to_date, true);
    assert.equal(downloads, 1);

    // `zpatch update` skips re-downloading when exact version + bundle_sha256 already installed.
    const skipUpdate = await run(["update"], env);
    assert.equal(skipUpdate.code, 0, skipUpdate.err);
    assert.match(skipUpdate.out, /Already up to date: zpatch 0\.7\.2/);
    assert.equal(downloads, 1);

    // `zpatch update --force` explicitly re-downloads.
    const forceUpdate = await run(["update", "--force"], env);
    assert.equal(forceUpdate.code, 0, forceUpdate.err);
    assert.equal(downloads, 2);

    // When a newer release 0.7.3 appears, `--check` exits 10 without downloading, then `update` upgrades.
    activeVersion = "0.7.3";
    activeBody = artifact2;
    activeDigest = digest2;
    const checkNew = await run(["update", "--check", "--json"], env);
    assert.equal(checkNew.code, 10, checkNew.err);
    assert.equal(JSON.parse(checkNew.out).up_to_date, false);
    assert.equal(downloads, 2);

    const doUpgrade = await run(["update"], env);
    assert.equal(doUpgrade.code, 0, doUpgrade.err);
    assert.match(doUpgrade.out, /Installed zpatch 0\.7\.3/);
    assert.equal(downloads, 3);

    // Non-interactive uninstall refuses without --yes.
    const refusedUninstall = await run(["uninstall"], env);
    assert.equal(refusedUninstall.code, 3);
    assert.match(refusedUninstall.err, /Pass --yes/);

    // Uninstall --yes --keep-config removes binaries & credentials but keeps config.json.
    const keepUninstall = await run(["uninstall", "--yes", "--keep-config"], env);
    assert.equal(keepUninstall.code, 0, keepUninstall.err);
    assert.match(keepUninstall.out, /kept config\.json/);
    const afterKeep = await run(["config", "get", "hub"], env);
    assert.equal(afterKeep.out.trim(), "https://hub.example.org");
    const statusMissing = await run(["status", "--json"], env);
    assert.equal(JSON.parse(statusMissing.out).installation, "missing");

    // Full uninstall --yes removes remaining config cleanly.
    const fullUninstall = await run(["uninstall", "--yes"], env);
    assert.equal(fullUninstall.code, 0, fullUninstall.err);
  } finally {
    server.close();
    await rm(home, { recursive: true, force: true });
  }
});

test("v0.7.5 lifecycle: sealed vault, legacy backfill skip-if-current, profiles, whoami, logout, whats-new, and --uninstall", async () => {
  const home = await mkdtemp(join(tmpdir(), "zpatch-v075-test-"));
  const executable = process.platform === "win32" ? "zpatch.exe" : "zpatch";
  const payload = Buffer.from("verified release 0.7.5 binary");
  const payloadSha = createHash("sha256").update(payload).digest("hex");
  const artifact = gzipSync(Buffer.concat([tarEntry(executable, payload), Buffer.alloc(1024)]));
  const bundleSha = createHash("sha256").update(artifact).digest("hex");
  let downloads = 0;

  const server = createServer((req, res) => {
    if (req.url === "/auth/login") {
      res.end(JSON.stringify({ token: "secret-session-token-xyz", expires: 2_000_000_000 }));
    } else if (req.url.startsWith("/releases/latest?")) {
      res.end(JSON.stringify({
        url: "/download/latest", version: "0.7.5", sha256: bundleSha, binary_sha256: payloadSha,
        format: "bundle.tar.gz", size_bytes: artifact.length, unpacked_bytes: 4096,
      }));
    } else if (req.url === "/download/latest") {
      downloads++;
      res.end(artifact);
    } else {
      res.writeHead(404).end();
    }
  });

  try {
    await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
    const env = {
      ZPATCH_HOME: home,
      ZPATCH_GATEWAY: `http://127.0.0.1:${server.address().port}`,
      ZPATCH_LICENSE: "fixture-license",
      ZPATCH_TOKEN: "",
      ZPATCH_VERSION: "",
      ZPATCH_HUB_URL: "",
    };

    // whats-new / --whats-new / changelog work offline without login.
    const wn = await run(["whats-new", "--json"], env);
    assert.equal(wn.code, 0, wn.err);
    assert.equal(JSON.parse(wn.out).releases.length, 1);
    const cl = await run(["changelog", "--all", "--json"], env);
    assert.equal(cl.code, 0, cl.err);
    assert.ok(JSON.parse(cl.out).releases.length >= 4);

    // Install stores secret token in sealed envelope vault, not plaintext in credentials.json.
    const loginRes = await run(["login"], env);
    assert.equal(loginRes.code, 0, loginRes.err);
    assert.equal(downloads, 1);
    const credRaw = await readFile(join(home, "credentials.json"), "utf8");
    assert.ok(!credRaw.includes("secret-session-token-xyz"), "token must not be stored plaintext in credentials.json");

    // Simulate a legacy pre-0.7.3 credentials.json missing bundle_sha256 -> update must skip download and backfill.
    const cred = JSON.parse(credRaw);
    delete cred.bundle_sha256;
    await writeFile(join(home, "credentials.json"), JSON.stringify(cred));
    const skipLegacy = await run(["update", "--json"], env);
    assert.equal(skipLegacy.code, 0, skipLegacy.err);
    const skipBody = JSON.parse(skipLegacy.out);
    assert.equal(skipBody.status, "up_to_date");
    assert.equal(skipBody.backfilled, true);
    assert.equal(downloads, 1);
    const backfilled = JSON.parse(await readFile(join(home, "credentials.json"), "utf8"));
    assert.equal(backfilled.bundle_sha256, bundleSha);

    // Profiles and whoami.
    const who = await run(["whoami", "--json"], env);
    assert.equal(who.code, 0, who.err);
    assert.equal(JSON.parse(who.out).signed_in, true);
    assert.equal((await run(["profile", "create", "staging", "https://staging.example.org"], env)).code, 0);
    const plist = JSON.parse((await run(["profile", "list", "--json"], env)).out);
    assert.equal(plist.active, "staging");
    assert.equal((await run(["profile", "use", "default"], env)).code, 0);
    assert.equal((await run(["profile", "delete", "staging"], env)).code, 0);

    // Logout clears credentials and cache.
    const lo = await run(["logout", "--local-only", "--json"], env);
    assert.equal(lo.code, 0, lo.err);
    const whoAfter = await run(["whoami", "--json"], env);
    assert.equal(whoAfter.code, 1);
    assert.equal(JSON.parse(whoAfter.out).signed_in, false);

    // --uninstall supports --dry-run and --yes.
    const dry = await run(["--uninstall", "--dry-run"], env);
    assert.equal(dry.code, 0, dry.err);
    assert.match(dry.out, /Dry run/);
    const rmRes = await run(["--uninstall", "--yes"], env);
    assert.equal(rmRes.code, 0, rmRes.err);
  } finally {
    server.close();
    await rm(home, { recursive: true, force: true });
  }
});
