# zpatch launcher

Install and run zpatch, a command-line tool for updating entries across ZIP and ZIP64 archives. The public npm package installs the launcher. A verified zpatch account is required to download the private native release.

## Get started

Use Node.js 22 or later on Windows x64, Linux x64 or ARM64, or macOS with Apple silicon.

```sh
npm install --global @zainriazdev/zpatch
zpatch doctor
zpatch login
zpatch --version
```

Open the sign-in link on the same computer, sign in to zpatch, and approve access. The launcher detects your platform, downloads the matching bundle, and verifies its size and SHA-256 before installing it. You can [verify your email in zpatch](https://zpatch-auth.zainriaz.dev/account/email).

Running `zpatch` before signing in shows the setup command. After installation, it opens the native CLI.

## Everyday commands

| Command | What it does |
| --- | --- |
| `zpatch doctor` | Shows your platform, free disk space, and whether the installed binary passes its checksum check. `missing` is expected before the first login. |
| `zpatch login` | Signs in through the browser and installs the current native release. |
| `zpatch update` | Downloads and verifies the current native release. It reuses a valid sign-in when available. |
| `zpatch --version` | Prints the installed native version, which can differ from the npm launcher version. |
| `zpatch --help` | Shows the installed CLI's commands and options. |

The launcher stores the native release under `~/.zpatch/bin/` by default and checks the installed binary's SHA-256 before running it. The npm package has no install-time scripts, runtime dependencies, native binaries, or credentials. GitHub Actions publishes the launcher through npm Trusted Publishing with provenance. [Launcher source](https://github.com/zainriaz-dev/zpatch-cli)

Report security issues privately to the maintainers.
