# zpatch launcher

Install and run zpatch, a command-line tool for updating entries across ZIP and ZIP64 archives. The public npm package installs the launcher. A verified zpatch account is required to download the private native release.

## Get started

Use Node.js 22 or later on Windows x64, Linux x64 or ARM64, or macOS on Apple silicon or Intel.

```sh
npm install --global @zainriazdev/zpatch
zpatch          # or zpatcher — signs in automatically on first run
zpatch status
```

> Install globally (`npm install -g @zainriazdev/zpatch`) so `zpatch` and `zpatcher` are available on your `PATH`.

The first interactive sign-in opens setup after the download is verified. Choose local archives, an SSH connection, or MCP node deployment. Later runs of bare `zpatch` (or `zpatcher`) open the cockpit overview. Type `/setup`, `/fleet`, or `/lifecycle` to manage your nodes, Hub, and updates.

To deploy a Linux MCP node, choose **Deploy an MCP node** and open the setup link. Sign in with your Appwrite account, choose a Team, and approve the node endpoint in your browser when the wizard asks. The Team and provider settings go back to the terminal automatically.

On your computer, the launcher opens your default browser and waits for approval. Over SSH or on a headless server, it prints a link you can open on another device. Approve access, choose **Copy authorization code**, and paste it into the waiting terminal. The code works once and expires in five minutes. The approval page can also send the code to your verified email when email delivery is available. [Verify your zpatch email](https://zpatch-auth.zainriaz.dev/account/email)

Use `zpatch login --copy-code` to select the copy-and-paste flow on your computer, or add `--no-browser` to open the sign-in link yourself. If an automatic callback fails, paste the full URL from that browser tab into the waiting terminal when prompted.

The launcher checks your system and install location, downloads the matching native bundle, and verifies its size and SHA-256 before installation.

## Everyday commands

| Command | What it does |
| --- | --- |
| `zpatch` / `zpatcher` | Signs in and installs automatically on first run, then opens the interactive cockpit. |
| `zpatch setup` | Opens the interactive Setup & Workflow Hub indexing all shipped features, onboarding checklist, and live Hub nodes. |
| `zpatch login [--hub [URL]]` | Signs in with OAuth 2.1 + PKCE, stores access & rotating refresh tokens envelope-encrypted in the OS keychain (Windows Credential Manager, macOS Keychain, Linux Secret Service, or `0600` headless fallback). |
| `zpatch logout [--all] [--local-only]` | Revokes the active OAuth token family (RFC 7009) and wipes OS keychain keys, sealed sessions, and local state cache. |
| `zpatch whoami [--json]` | Shows active profile, account identity, access mode, scopes, token TTL, auto-refresh status, and vault backend. |
| `zpatch profile list\|use\|create\|delete` | Manages named CLI profiles (`--profile NAME` works on any command). |
| `zpatch status` / `zpatch version` | Verification gate showing launcher version, verified native binary version & SHA-256, active profile, vault backend, gateway, and Fleet Hub (`https://hub.zainriaz.dev`). |
| `zpatch doctor` | Reports OS, Node.js, hardware architecture, CPU/RAM/disk headroom, and full installation integrity as JSON. |
| `zpatch update` | Checks the remote version first, skips downloading when the verified release is already installed (including legacy `bundle_sha256` backfill), and checks/upgrades `@zainriazdev/zpatch` launcher drift. Supports `--check`, `--force`, `--json`, `--no-self-update`, `--reauth`. |
| `zpatch uninstall` / `zpatch --uninstall` | Cleanly removes local binaries, sessions, cache, and OS keychain entries across Windows, macOS, and Linux (`--keep-config`, `--keep-keychain`, `--purge`, `--dry-run`, `--global`, `--yes`). |
| `zpatch whats-new` / `zpatch changelog` | Shows release notes (`--all`, `--json`, or `--whats-new`; `/whats-new` inside the cockpit). |
| `zpatch servers` | Shows every server and the Hub, installs what is missing there, and lets you work on one of them (`Ctrl+G` inside the cockpit). |
| `zpatch servers install` | Installs Go, Rust, Java, 7-Zip and more on several servers at once: choose the tools, then the servers. For scripts: `zpatch servers install go rust --on n01,n02`. |
| `zpatch servers hub` | Prints the SSH name of the machine your Hub runs on. After a move, `zpatch servers hub NAME` or `--find` says where it is now. |
| `zpatch clients` | Finds the AI clients on this computer. `zpatch clients add hub`, `add studio` or `add docs` sets up one of zpatch's MCPs in them. |
| `zpatch studio` | Your own sandboxed tools for AI agents (`/studio` inside the cockpit). |
| `zpatch --version` | Prints the installed native binary version. |
| `zpatch --help` | Shows the installed CLI's commands and options. |
| `zpatch config get default-target --json` | Shows the effective archive member and its source. Works offline before login. |
| `zpatch config set default-target NAME` | Saves the local default. `zpatch config reset default-target` clears it. |
| `zpatch config get\|set\|reset hub` | Gets or sets the default Fleet Hub origin (`https://hub.zainriaz.dev`). |

Use `zpatch run --file sample.zip --replace replacement.txt --dry-run --json` for a single archive. The target comes from `--target`, `ZPATCH_DEFAULT_TARGET`, local config, or `123.txt`, in that order.

The launcher stores the native release under `~/.zpatch/bin/` by default and checks the installed binary's SHA-256 before running it. The npm package has no install-time scripts, runtime dependencies, native binaries, or credentials. GitHub Actions publishes the launcher through npm Trusted Publishing with provenance. [Launcher source](https://github.com/zainriaz-dev/zpatch-cli)

Report security issues privately to the maintainers.
