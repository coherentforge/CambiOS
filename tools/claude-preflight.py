#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca
"""
Pre-edit audit for a single file: prints its HEAD commit, working-tree
status, and full uncommitted diff. Run before the first Edit on any
file per session (especially under parallel-thread development).

Context: file-scoped `git add <file>` does not protect against
*within-file* multi-authorship. Two sessions can both touch the same
file; when one stages `git add Makefile`, every hunk currently in the
working tree — theirs and the parallel session's — gets swept into the
commit. The failure is not noticed at staging time; it's noticed at
`git diff --cached` review time, if then.

Fourth recurrence of the working-tree-sweep family, after:
  - `git commit -a` rule (2026-04-16)
  - commit-body-from-memory rule (2026-04-20)
  - `check-banned-paths` lint (2026-04-21)
  - `check-index-isolation` lint (2026-04-21)

Per CLAUDE.md's Prompt-Shaping Changelog convention — ship tooling on
recurrence rather than tightening prose — this script is the mechanism.

# Sticky behavior (2026-04-25, post-6th recurrence)

If the session has an id (tools/claude_session.py: Claude Code's
`CLAUDE_CODE_SESSION_ID`, else `CLAUDE_PREFLIGHT_SESSION`), this
script ALSO records each invocation in a per-session state file under
`claude-preflight/<session_id>.json` in the git directory of the
checkout that holds the file (`.git/` in the main clone,
`.git/worktrees/<name>/` for a linked worktree), where the commit-msg
gate for that checkout reads it. The first call in a session for a
checkout snapshots that checkout's `git status --porcelain` (tracked
files only) into `initial_dirty_files`; subsequent calls add to
`preflighted`. The status and diffs printed are that checkout's too:
asked from the main clone about a worktree file, git reported a
dirty file as clean.

The companion `tools/check-preflight-discipline.py` runs in the
commit-msg phase and rejects Claude-authored commits whose staged set
contains any file from `initial_dirty_files` that was never
preflighted by the current session — the exact shape of the 6th
recurrence (`4d4a4ab` swept session A's uncommitted F2/F3 hunks into
session B's STOMP fix because A skipped preflight on a dirty file).

Without a session id, the script's behavior is unchanged:
informational NOTICE only, exit 0. Gradual rollout: hooks warn-but-pass
when no session id is set, so Jason's manual commits are not blocked.

Usage:
  python3 tools/claude-preflight.py <path>
  make claude-preflight FILE=<path>
  CLAUDE_PREFLIGHT_SESSION=<id> make claude-preflight FILE=<path>   # outside a conversation

Exit codes:
  0 — always (informational; NOTICE footer signals dirty state)
  1 — usage error

Output format on dirty file:
  === preflight: <path> ===
  --- HEAD ---
  <hash> <subject> (<age>)
  --- status ---
  <git status --short output>
  [--- staged ---]
  [<git diff --cached output>]
  [--- unstaged ---]
  [<git diff output>]
  NOTICE: uncommitted changes present …

The NOTICE footer is the editorial prompt: mine → proceed; parallel-
session → stop.
"""
import datetime
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

from claude_session import session_id


def run(cmd: list[str]) -> tuple[int, str]:
    """Run cmd, return (exitcode, stdout). stderr is discarded — git's
    "fatal: ambiguous argument" noise on untracked paths is expected
    and handled by the caller."""
    proc = subprocess.run(cmd, capture_output=True, text=True)
    return proc.returncode, proc.stdout


class Checkout(NamedTuple):
    root: Path        # the working tree's top directory
    git_dir: Path     # this checkout's own git directory
    common_dir: Path  # the git directory every worktree shares


def checkout_at(where: Path) -> Checkout | None:
    """The checkout holding `where`, or None outside a git checkout."""
    rc, out = run(["git", "-C", str(where), "rev-parse", "--path-format=absolute",
                   "--show-toplevel", "--git-dir", "--git-common-dir"])
    lines = out.splitlines()
    if rc != 0 or len(lines) != 3:
        return None
    return Checkout(*(Path(line).resolve() for line in lines))


def nearest_dir(path: Path) -> Path:
    """`path`'s closest existing ancestor: a file about to be created
    may sit in a directory that does not exist yet."""
    for d in path.parents:
        if d.is_dir():
            return d
    return Path.cwd()


class Target(NamedTuple):
    holder: Checkout | None  # the checkout holding the file
    git_path: str            # the file as git commands in `holder` name it
    state: Checkout | None   # the checkout whose session state records it
    key: str                 # the name recorded in `preflighted`


def resolve_target(arg: str) -> Target:
    """A file in a checkout of the session's repository (the main clone
    or a linked worktree) is described by, and recorded in, that
    checkout: its commit-msg gate runs there. A path given relative to
    the current directory is recorded by its path in that checkout,
    the name `git diff --cached` prints there. An absolute path is
    recorded as given, so it never matches a staged name: the
    PreToolUse hook passes absolute paths with its output discarded,
    and its calls have never counted toward the commit gate. Anything
    else is described where it is and recorded in the session's own
    checkout, as before."""
    abs_path = Path(arg).resolve()
    session = checkout_at(Path(os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()))
    holder = checkout_at(nearest_dir(abs_path))
    git_path = arg
    if holder is not None:
        try:
            git_path = str(abs_path.relative_to(holder.root))
        except ValueError:
            holder, git_path = None, arg
    same_repo = (holder is not None and session is not None
                 and holder.common_dir == session.common_dir)
    state = holder if same_repo else session
    key = git_path if same_repo and not Path(arg).is_absolute() else arg
    return Target(holder, git_path, state, key)


def session_state_path(session_id: str, checkout: Checkout) -> Path:
    return checkout.git_dir / "claude-preflight" / f"{session_id}.json"


def init_session_state(session_id: str, checkout: Checkout) -> dict:
    """First preflight in a session for this checkout: snapshot HEAD +
    tracked-file dirty set so the commit-msg gate can later reject
    sweeps. Untracked (`??`) files are excluded — they have no HEAD
    baseline and are not the sweep shape we're guarding against."""
    git = ["git", "-C", str(checkout.root)]
    rc_head, head = run(git + ["rev-parse", "HEAD"])
    head = head.strip() if rc_head == 0 else ""

    _, status_out = run(git + ["status", "--porcelain"])
    initial_dirty: list[str] = []
    for line in status_out.splitlines():
        if len(line) < 4:
            continue
        code = line[:2]
        if code == "??":
            continue
        # `git status --porcelain` format: XY <space> path. Path may
        # contain a rename arrow ("orig -> new"); take the post-arrow
        # form when present so the file we'll diff later matches.
        path = line[3:]
        if " -> " in path:
            path = path.split(" -> ", 1)[1]
        initial_dirty.append(path)

    return {
        "session_id": session_id,
        "session_start_iso": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "head_at_start": head,
        "initial_dirty_files": sorted(set(initial_dirty)),
        "preflighted": {},
    }


def record_preflight(session_id: str, checkout: Checkout, key: str) -> None:
    """Append `key` to the session's `preflighted` set for `checkout`.
    Initializes the state file on first call. Best-effort: any IO error
    is logged to stderr and swallowed — a broken state file MUST NOT
    prevent Claude from running preflight, since that would block all
    editing."""
    try:
        state_path = session_state_path(session_id, checkout)
        state_path.parent.mkdir(parents=True, exist_ok=True)
        if state_path.exists():
            state = json.loads(state_path.read_text())
        else:
            state = init_session_state(session_id, checkout)
        state.setdefault("preflighted", {})[key] = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        state_path.write_text(json.dumps(state, indent=2) + "\n")
    except Exception as e:
        print(
            f"NOTICE: could not record preflight for session {session_id}: {e}",
            file=sys.stderr,
        )


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: claude-preflight.py <path>", file=sys.stderr)
        return 1

    path = sys.argv[1]
    target = resolve_target(path)

    # Record this preflight for the current session, if one is declared.
    # Backward-compatible: with no session id, this is a no-op and the
    # script behaves exactly as before.
    session = session_id(os.environ)
    if session and target.state is not None:
        record_preflight(session, target.state, target.key)

    print(f"=== preflight: {path} ===")

    # Every git command asks the checkout that holds the file.
    git = ["git", "-C", str(target.holder.root)] if target.holder else ["git"]
    rel = target.git_path

    # HEAD commit that last touched the file, if any.
    print("--- HEAD ---")
    rc, head_log = run(git + ["log", "-1", "--format=%h %s (%cr)", "--", rel])
    if rc == 0 and head_log.strip():
        print(head_log.rstrip())
    else:
        print("(untracked or never committed)")

    # Working-tree status for the file.
    print()
    print("--- status ---")
    _, status_out = run(git + ["status", "--short", "--", rel])
    if not status_out.strip():
        print("(clean)")
        return 0
    print(status_out.rstrip())

    # Staged + unstaged diffs.
    _, staged = run(git + ["diff", "--cached", "--", rel])
    _, unstaged = run(git + ["diff", "--", rel])

    if staged.strip():
        print()
        print("--- staged ---")
        print(staged.rstrip())
    if unstaged.strip():
        print()
        print("--- unstaged ---")
        print(unstaged.rstrip())

    print()
    print(f"NOTICE: {path} has uncommitted changes.")
    print("  - Mine (this session): proceed.")
    print("  - Parallel session / unknown origin: STOP. Ask the user to")
    print("    commit those first, or pick a different file/approach.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
