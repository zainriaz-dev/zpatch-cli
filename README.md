# zpatch launcher

The launcher signs in to zpatch and downloads the matching private native bundle. It checks SHA-256 before installation and again before launching the installed executable. The public npm package contains no native binaries or credentials and runs no install scripts.

Use Node.js 22 or later. Once the release has been published:

```sh
npm install --global @zainriazdev/zpatch
zpatch doctor
zpatch login
zpatch --version
```

Run `zpatch update` for a newer build. Use `zpatch doctor` to check the local platform, disk space, and verified installation. The native download requires an enabled zpatch account with a verified email and TOTP. Tell the maintainer privately about a security issue.

The source of the launcher lives in `packages/npm-cli`. From that directory, run `npm ci --ignore-scripts` and `npm test`.
