#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca
"""
PostToolUse hook payload sink for Claude Code.

Records every Edit/Write/NotebookEdit that Claude performs in a
session, so the pre-push gate (`tools/check-edit-window.py`) can
later verify that every file in a Claude-authored commit was
actually touched by some Claude session — catching sweeps that
slipped past the commit-msg gate (sticky preflight).

This is plan item (b) from ~/.claude/plans/threat-model-implementation.md.
Companion to (a) sticky preflight (commit `e8957e2`); together they
form the two-tier defense against the working-tree-sweep family
that produced the 6th recurrence (`4d4a4ab`).

# How Claude Code calls this

When configured as a PostToolUse hook with matcher `Edit|Write|
NotebookEdit`, Claude Code invokes this script after each matching
tool use, passing the tool-use payload as JSON on stdin. The
payload's `tool_input.file_path` (or `tool_input.notebook_path`
for NotebookEdit) is the file Claude touched.

Configure via the `update-config` skill or directly in
`.claude/settings.local.json`:

  {
    "hooks": {
      "PostToolUse": [
        {
          "matcher": "Edit|Write|NotebookEdit",
          "hooks": [
            {
              "type": "command",
              "command": "python3 tools/log-claude-edit.py"
            }
          ]
        }
      ]
    }
  }

# What gets recorded

`claude-edit-log/<session_id>.jsonl` in the git directory every
worktree of the session's repository shares (`git rev-parse
--git-common-dir`: `.git/` in the main clone), one JSONL line per
tool use:

  {"ts": "<iso>", "tool": "Edit", "file": "<repo-relative path>"}

The session's repository is the one holding `CLAUDE_PROJECT_DIR`
(the current directory when that is unset). The path is relative to
the checkout that holds the file: a session started in the main
clone that edits a linked worktree records the same path `git
diff-tree` prints for the commit. A file outside every worktree of
the repository keeps its absolute path, which the gate never matches.

`<session_id>` is the conversation's id by the rule in
tools/claude_session.py, the same id tools/claude-preflight.py uses.
Without one, this is a silent no-op (gradual rollout matches (a)).

# Failure mode

Any error — missing payload, malformed JSON, write failure — is
logged to stderr and swallowed. A broken edit log MUST NOT block
Claude's tool use; the worst case is the pre-push gate has less
information to work with, which the gate handles via warn-but-pass.

# Bypass

To stop logging, remove the hook from settings. To bypass the eventual pre-push check, run
`git push --no-verify` (discouraged).
"""
import datetime
import json
import os
import subprocess
import sys
from pathlib import Path

from claude_session import session_id


def git_paths(where: Path) -> tuple[Path, Path] | None:
    """The checkout root holding `where`, and the git directory every
    worktree of its repository shares. None outside a git checkout."""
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


def repo_relative(abs_path: Path, session_root: Path, common_dir: Path) -> str:
    """The path the pre-push gate compares against `git diff-tree`:
    relative to the checkout holding the file when that checkout is a
    worktree of the session's repository, else relative to the
    session's checkout, else absolute."""
    holder = git_paths(abs_path.parent)
    root = holder[0] if holder is not None and holder[1] == common_dir else session_root
    try:
        return str(abs_path.relative_to(root))
    except ValueError:
        return str(abs_path)


def main() -> int:
    session = session_id(os.environ)
    if not session:
        return 0  # gradual rollout — no env, no logging

    anchor = Path(os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
    paths = git_paths(anchor)
    if paths is None:
        return 0  # not inside a git tree — nothing useful to log against
    session_root, common_dir = paths

    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError) as e:
        print(f"NOTICE: log-claude-edit could not parse stdin: {e}", file=sys.stderr)
        return 0

    tool = payload.get("tool_name") or payload.get("tool", "")
    tool_input = payload.get("tool_input") or {}

    # Edit / Write use file_path; NotebookEdit uses notebook_path.
    file_path = tool_input.get("file_path") or tool_input.get("notebook_path")
    if not file_path:
        return 0  # nothing to log

    # Normalize to repo-relative path. Claude Code passes absolute
    # paths; pre-push checks compare against `git diff-tree` output
    # which is always repo-relative. A file outside the repository
    # (/tmp scratch, memory notes) keeps its absolute path so there is
    # a record, which the pre-push check never matches (intentional:
    # only in-repo files matter).
    rel_path = repo_relative(Path(file_path).resolve(), session_root, common_dir)

    log_dir = common_dir / "claude-edit-log"
    log_path = log_dir / f"{session}.jsonl"
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        line = json.dumps({
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "tool": tool,
            "file": rel_path,
        })
        with log_path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError as e:
        print(f"NOTICE: log-claude-edit could not write {log_path}: {e}", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())
