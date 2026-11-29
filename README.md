# zpatch launcher

The launcher signs in to zpatch and downloads the matching private native bundle. It checks SHA-256 before installation and again before launching the installed executable. The public npm package contains no native binaries or credentials and runs no install scripts.

Use Node.js 22 or later:

```sh
npm install --global @zainriazdev/zpatch
zpatch doctor
zpatch login
zpatch --version
```

Run `zpatch update` for a newer build. The native download requires an enabled zpatch account with a verified email. The package README covers supported platforms, browser sign-in, and everyday commands. [Package README](packages/npm-cli/README.md)

The source of the launcher lives in `packages/npm-cli`. From that directory, run `npm ci --ignore-scripts` and `npm test`.
