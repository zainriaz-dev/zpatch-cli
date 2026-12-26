"""Reject exported transcripts and credential material before push or publication,
and verify desktop release version, tag, and security invariants (`--desktop`)."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None

TRANSCRIPT_PATH = re.compile(r"(^|/)(?:dumpdocs|transcripts?|chat[-_]exports?)(?:/|$)|this-session-is-being-continued", re.I)
KEY_PATH = re.compile(r"(?:^|/)(?:gcs-signer\.json|id_(?:rsa|ed25519)|credentials\.json|\.env(?:\.[^/]*)?)(?:$)", re.I)
SECRET = re.compile(
    rb"(?m)^-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----$"
    rb"|(?:xkeysib-[0-9a-fA-F]{40,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|npm_[A-Za-z0-9]{32,}|AIza[0-9A-Za-z_-]{35}|thk_live_[A-Za-z0-9._-]{20,})"
    rb'|(?im:^\s*"?private_key"?\s*:\s*"-----BEGIN [A-Z ]*PRIVATE KEY-----)'
)
# This negative contract fixture contains exactly a PEM header in a deliberately
# forbidden field. It has no key payload. Accept only its audited path and bytes.
HEADER_FIXTURE = "contracts/fleet/v1/fixtures/invalid/fleet-nodes-secret-field.json"
HEADER_FIXTURE_SHA256 = "f6f56e2b7d161fecbe4157ff04b7d7506c391dce5302279d274743e0e10bbe31"
SEMVER_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?$")
DESKTOP_TAG_RE = re.compile(r"^desktop-v((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?)$")


def git(*args):
    return subprocess.check_output(["git", *args])


def blocked(name):
    if TRANSCRIPT_PATH.search(name):
        return "transcript path"
    if KEY_PATH.search(name) and not name.endswith((".example", ".sample", ".template", ".tmpl")):
        return "credential path"
    return None


def credential_signature(name, raw):
    if not SECRET.search(raw):
        return False
    return name != HEADER_FIXTURE or hashlib.sha256(raw).hexdigest() != HEADER_FIXTURE_SHA256


def scan(revisions):
    # Inspect names first so an exported chat is flagged without opening it.
    paths = {}
    for rev in git("rev-list", *revisions).splitlines():
        revision = rev.decode("ascii")
        changes = git("diff-tree", "--root", "-m", "-r", "--no-commit-id", "--name-only",
                      "--diff-filter=ACMRT", "-z", revision)
        for path in changes.split(b"\0"):
            if path:
                paths[(revision, path)] = None
    errors = set()
    for (_, path) in paths:
        name = path.decode("utf-8", errors="replace")
        reason = blocked(name)
        if reason:
            errors.add((name, reason))
    if errors:
        return errors, len(paths)
    checked = set()
    for revision, path in paths:
        name = path.decode("utf-8", errors="strict")
        ref = f"{revision}:{name}"
        blob = git("rev-parse", "--verify", ref).strip()
        # The known fixture is the sole path-dependent exception to deduplication.
        identity = (blob, name == HEADER_FIXTURE)
        if identity in checked:
            continue
        checked.add(identity)
        if credential_signature(name, git("cat-file", "blob", blob.decode("ascii"))):
            errors.add((name, "credential signature"))
    return errors, len(paths)


def check_desktop(repo_root: Path, expected_tag: str | None = None) -> tuple[list[str], str]:
    """Verify desktop release config: matching semver, desktop-v* tag, isolation on, updater pubkey present."""
    errors: list[str] = []
    tauri_conf = repo_root / "desktop" / "src-tauri" / "tauri.conf.json"
    desktop_cargo = repo_root / "desktop" / "Cargo.toml"
    desktop_pkg = repo_root / "desktop" / "package.json"

    if not tauri_conf.is_file():
        return [f"missing {tauri_conf}"], ""
    if not desktop_cargo.is_file():
        return [f"missing {desktop_cargo}"], ""

    conf = json.loads(tauri_conf.read_text(encoding="utf-8"))
    tauri_ver = str(conf.get("version", "")).strip()
    if not SEMVER_RE.fullmatch(tauri_ver):
        errors.append(f"invalid semver in tauri.conf.json: {tauri_ver!r}")

    cargo_ver = ""
    cargo_raw = desktop_cargo.read_text(encoding="utf-8")
    if tomllib is not None:
        cargo_data = tomllib.loads(cargo_raw)
        cargo_ver = str(cargo_data.get("workspace", {}).get("package", {}).get("version", "")).strip()
    else:
        m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', cargo_raw)
        cargo_ver = m.group(1) if m else ""
    if cargo_ver != tauri_ver:
        errors.append(f"version mismatch: desktop/Cargo.toml ({cargo_ver!r}) != tauri.conf.json ({tauri_ver!r})")

    if desktop_pkg.is_file():
        pkg_ver = str(json.loads(desktop_pkg.read_text(encoding="utf-8")).get("version", "")).strip()
        if pkg_ver != tauri_ver:
            errors.append(f"version mismatch: desktop/package.json ({pkg_ver!r}) != tauri.conf.json ({tauri_ver!r})")

    if expected_tag:
        m = DESKTOP_TAG_RE.fullmatch(expected_tag.strip())
        if not m:
            errors.append(f"desktop tag {expected_tag!r} must match desktop-v<semver>")
        elif m.group(1) != tauri_ver:
            errors.append(f"desktop tag {expected_tag!r} does not match desktop version {tauri_ver!r}")

    sec = conf.get("app", {}).get("security", {})
    if sec.get("pattern", {}).get("use") != "isolation":
        errors.append("tauri.conf.json must keep app.security.pattern.use == 'isolation'")
    if conf.get("app", {}).get("withGlobalTauri") is not False:
        errors.append("tauri.conf.json must keep app.withGlobalTauri == false")

    updater_cfg = conf.get("plugins", {}).get("updater", {})
    pubkey = str(updater_cfg.get("pubkey", "")).strip()
    if not pubkey:
        errors.append("tauri.conf.json must declare plugins.updater.pubkey")
    if "PRIVATE KEY" in pubkey or "untrusted comment: minisign secret" in pubkey.lower():
        errors.append("tauri.conf.json must never contain a private updater signing key")
    if "cGF0Y2hkNmRldj" in pubkey:
        errors.append("tauri.conf.json must not ship the dev placeholder updater pubkey")

    win_cfg = conf.get("bundle", {}).get("windows", {})
    if not str(win_cfg.get("minimumWebview2Version", "")).strip():
        errors.append("tauri.conf.json must set bundle.windows.minimumWebview2Version")

    return errors, tauri_ver


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    scope = parser.add_mutually_exclusive_group(required=False)
    scope.add_argument("--history", action="store_true", help="check every commit reachable from HEAD")
    scope.add_argument("--base", help="check HEAD commits outside this base (use 0 for the initial push)")
    parser.add_argument("--desktop", action="store_true", help="verify desktop release version, security, and updater metadata")
    parser.add_argument("--desktop-tag", help="require desktop version to match this desktop-v<semver> tag")
    parser.add_argument("--repo-root", default=".", help="repository root for --desktop checks")
    args = parser.parse_args()

    if not args.history and not args.base and not args.desktop:
        parser.error("one of --history, --base, or --desktop is required")

    failed = False
    if args.desktop:
        d_errors, ver = check_desktop(Path(args.repo_root), args.desktop_tag)
        for err in d_errors:
            print(f"BLOCKED desktop guard: {err}", file=sys.stderr)
        print(f"Release guard (desktop): version={ver or 'unknown'}, {len(d_errors)} issues.")
        if d_errors:
            failed = True

    if args.history or args.base:
        revs = ["HEAD"]
        if args.base and args.base.strip("0"):
            if not re.fullmatch(r"[0-9a-f]{40}", args.base):
                parser.error("--base requires the exact commit SHA")
            revs.append("^" + args.base)
        try:
            matches, count = scan(revs)
        except (OSError, UnicodeError, subprocess.CalledProcessError):
            parser.exit(1, "release guard could not verify the requested Git history\n")
        for name, reason in sorted(matches):
            print(f"BLOCKED {name!r}: {reason}", file=sys.stderr)
        print(f"Release guard: {count} changed paths considered, {len(matches)} blocked paths.")
        if matches:
            failed = True

    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
