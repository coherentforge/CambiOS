#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors
"""
Refuse a tree in which git tracks a bootstrap key.

The kernel trusts one public key, compiled in from bootstrap_pubkey.bin
(identity.md § The Bootstrap Principal). Until 2026-12-16 that file was
committed, and the secret it pairs with was a seed written in the
Makefile, so every default kernel trusted modules anyone could sign.
Now each checkout generates its own key (`make gen-bootstrap-key`) and
no commit carries one. This gate keeps it that way.

Rule: fail if any path git tracks
  - has the file name of something the generator writes (KEY_FILE_NAMES), or
  - begins with the magic of a key file format (MAGICS): CKEY, the
    public-key file the kernel compiles in, or DPIV, the dev-PIV secret
    bundle.
A raw seed has no magic; the name rule is what catches one.

It reads the working-tree copy of each tracked path, which is what a
commit made now would carry unless the index was staged and the file
edited after. A test that needs a key file builds one at run time.

Fix on trip: `git rm --cached <path>` (the file stays on disk, and
.gitignore keeps it out of the next `git add`).

Run as `make check-tracked-keys`, in CI and from the pre-commit hook.
Host tests: tools/test_check_tracked_keys.py (`make test-tools`).
"""
import os
import subprocess
import sys
from pathlib import Path

KEY_FILE_NAMES = {
    "bootstrap_pubkey.bin",
    "bootstrap_signing_seed.bin",
    "dev_piv_secret.bin",
    ".dev-seed.bin",
    # The generator's names before 2026-12-16.
    "dev_bootstrap_pubkey.bin",
    "dev_slot_9c_seed.bin",
}

MAGICS = {
    b"CKEY": "a CKEY public key file (a kernel trust root)",
    b"DPIV": "a DPIV secret bundle",
}


def read_head(path: Path) -> bytes:
    """The first four bytes of a regular file, or b"" for anything else."""
    try:
        if path.is_symlink() or not path.is_file():
            return b""
        with open(path, "rb") as f:
            return f.read(4)
    except OSError:
        return b""


def find_offenders(root: Path, paths: list[str]) -> list[tuple[str, str]]:
    """(path, reason) for every tracked path that is or holds a key."""
    out = []
    for p in paths:
        name = p.rsplit("/", 1)[-1]
        if name in KEY_FILE_NAMES:
            out.append((p, "named like a bootstrap key file"))
            continue
        head = read_head(root / p)
        if head in MAGICS:
            out.append((p, MAGICS[head]))
    return out


def tracked_paths(root: Path) -> list[str]:
    raw = subprocess.run(
        ["git", "ls-files", "-z"], cwd=root, check=True, capture_output=True
    ).stdout
    return [p for p in raw.decode("utf-8", "surrogateescape").split("\0") if p]


def main() -> int:
    root = Path(os.getcwd())
    offenders = find_offenders(root, tracked_paths(root))
    if not offenders:
        return 0
    print("ERROR: git tracks bootstrap key material:", file=sys.stderr)
    for p, why in offenders:
        print(f"  {p}: {why}", file=sys.stderr)
    print(file=sys.stderr)
    print(
        "No commit carries a bootstrap key: each checkout generates its own\n"
        "(make gen-bootstrap-key), and the kernel trusts the key its own build\n"
        "signed with. Untrack the file with `git rm --cached <path>`.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
