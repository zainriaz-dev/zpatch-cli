"""Reject exported transcripts and credential material before push or publication."""

import argparse
import hashlib
import re
import subprocess
import sys

TRANSCRIPT_PATH = re.compile(r"(^|/)(?:dumpdocs|transcripts?|chat[-_]exports?)(?:/|$)|this-session-is-being-continued", re.I)
KEY_PATH = re.compile(r"(?:^|/)(?:gcs-signer\.json|id_(?:rsa|ed25519)|credentials\.json|\.env(?:\.[^/]*)?)(?:$)", re.I)
SECRET = re.compile(
    rb"(?m)^-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----$"
    rb"|(?:xkeysib-[0-9a-fA-F]{40,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|npm_[A-Za-z0-9]{32,}|AIza[0-9A-Za-z_-]{35})"
    rb'|(?im:^\s*"?private_key"?\s*:\s*"-----BEGIN [A-Z ]*PRIVATE KEY-----)'
)
# This negative contract fixture contains exactly a PEM header in a deliberately
# forbidden field. It has no key payload. Accept only its audited path and bytes.
HEADER_FIXTURE = "contracts/fleet/v1/fixtures/invalid/fleet-nodes-secret-field.json"
HEADER_FIXTURE_SHA256 = "f6f56e2b7d161fecbe4157ff04b7d7506c391dce5302279d274743e0e10bbe31"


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    scope = parser.add_mutually_exclusive_group(required=True)
    scope.add_argument("--history", action="store_true", help="check every commit reachable from HEAD")
    scope.add_argument("--base", help="check HEAD commits outside this base (use 0 for the initial push)")
    args = parser.parse_args()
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
    return bool(matches)


if __name__ == "__main__":
    sys.exit(main())
