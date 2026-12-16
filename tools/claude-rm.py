#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors
"""
Delete tracked files in a Claude session and record the deletion.

The pre-push edit-window gate (`tools/check-edit-window.py`) refuses
a Claude-authored commit that changes a path the edit log never saw.
The log is written by the PostToolUse hook on Edit, Write and
NotebookEdit (`tools/log-claude-edit.py`), and none of those tools
can delete a file. A file no session ever edited could therefore not
be deleted by a session at all: the first one that was,
`src/syscalls/userspace.rs` on 2026-12-15, was refused at push.

This command is the deletion a session's log can see. It runs
`git rm` and then appends one record per deleted file to the
conversation's edit log:

  {"ts": "<iso>", "tool": "claude-rm", "deleted": "<repo-relative path>"}

Usage:

  make claude-rm FILE=<path>
  python3 tools/claude-rm.py <path> [<path> ...]

A path is a tracked file, or a directory holding tracked files (every
tracked file under it is deleted and recorded). Paths are literal:
`*` and `[` in a name are not patterns. All paths of one call must be
in one checkout; a path in a linked worktree is recorded relative to
that worktree, the path `git diff-tree` prints for its commit.

# Why the record is `deleted`, not `file`

The gate treats a `file` record as covering any change to the path.
A deletion record must cover a deletion only: otherwise deleting a
file here and writing it back with a script would pass as an edit.
The key is new, so a gate older than this command (a worktree whose
branch predates it runs its own copy) ignores the record and still
refuses, which is the strict answer.

# Refusals

Each refusal deletes nothing and records nothing:

  - no conversation id (tools/claude_session.py). The record is the
    only thing this adds to `git rm`; without an id there is no log
    to write to. Outside a session, use `git rm`.
  - a path that is outside a git checkout or holds no tracked file.
  - paths in more than one checkout.
  - `git rm` refusing: a file with staged or unstaged changes. This
    command never forces.

If the deletion succeeds and the log cannot be written, the exit
status is 1 and the message says so: the gate will refuse the push.
"""
import datetime
import json
import os
import subprocess
import sys
from pathlib import Path

from claude_session import session_id


def checkout_of(where: Path) -> tuple[Path, Path] | None:
    """The checkout root holding the directory `where`, and the git
    directory every worktree of its repository shares (where
    tools/log-claude-edit.py keeps the log). None outside a checkout."""
    try:
        out = subprocess.check_output(
            ["git", "-C", str(where), "rev-parse", "--path-format=absolute",
             "--show-toplevel", "--git-common-dir"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).splitlines()
    except (subprocess.CalledProcessError, OSError):
        return None
    if len(out) != 2:
        return None
    return Path(out[0]).resolve(), Path(out[1]).resolve()


def absolute(arg: str) -> Path:
    """`arg` as an absolute path with its directory resolved, so it
    compares with the checkout root git prints. The last component is
    kept as given: a tracked symlink names itself, not its target."""
    path = Path(os.path.abspath(arg))
    return path.parent.resolve() / path.name


def tracked_under(root: Path, rel: str) -> list[str]:
    """The tracked files at or under `rel`, relative to `root`."""
    out = subprocess.check_output(
        ["git", "--literal-pathspecs", "-C", str(root), "ls-files", "-z", "--", rel],
        text=True,
    )
    return [p for p in out.split("\0") if p]


def main(argv: list[str]) -> int:
    if not argv:
        print("usage: claude-rm.py <path> [<path> ...]", file=sys.stderr)
        return 2

    session = session_id(os.environ)
    if not session:
        print(
            "claude-rm: no conversation id (CLAUDE_CODE_SESSION_ID), so there is\n"
            "  no edit log to record the deletion in. Nothing deleted.\n"
            "  Outside a Claude session, use `git rm`.",
            file=sys.stderr,
        )
        return 2

    root: Path | None = None
    common_dir: Path | None = None
    rels: list[str] = []
    files: list[str] = []
    for arg in argv:
        path = absolute(arg)
        holder = checkout_of(path.parent)
        if holder is None:
            print(f"claude-rm: {arg}: not in a git checkout. Nothing deleted.",
                  file=sys.stderr)
            return 1
        if root is None:
            root, common_dir = holder
        elif holder[0] != root:
            print(
                f"claude-rm: {arg} is in {holder[0]}, not {root}.\n"
                "  One call deletes in one checkout. Nothing deleted.",
                file=sys.stderr,
            )
            return 1
        rel = path.relative_to(root).as_posix()
        try:
            under = tracked_under(root, rel)
        except subprocess.CalledProcessError:
            under = []
        if not under:
            print(f"claude-rm: {arg}: no tracked file there. Nothing deleted.",
                  file=sys.stderr)
            return 1
        rels.append(rel)
        files.extend(f for f in under if f not in files)

    assert root is not None and common_dir is not None  # argv is non-empty

    removed = subprocess.run(
        ["git", "--literal-pathspecs", "-C", str(root), "rm", "-r", "-q", "--", *rels],
        capture_output=True, text=True,
    )
    if removed.returncode != 0:
        sys.stderr.write(removed.stderr)
        print("claude-rm: `git rm` refused. Nothing recorded.", file=sys.stderr)
        return 1

    log_path = common_dir / "claude-edit-log" / f"{session}.jsonl"
    stamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as log:
            for f in files:
                log.write(json.dumps({"ts": stamp, "tool": "claude-rm", "deleted": f}) + "\n")
    except OSError as e:
        print(
            f"claude-rm: deleted, but could not record it in {log_path}: {e}\n"
            "  The pre-push gate will refuse a commit that deletes:\n"
            + "".join(f"    {f}\n" for f in files),
            file=sys.stderr, end="",
        )
        return 1

    for f in files:
        print(f"deleted and recorded: {f}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
