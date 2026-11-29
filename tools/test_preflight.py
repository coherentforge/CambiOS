# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors
"""Host tests for the sticky preflight pair: tools/claude-preflight.py
(the pre-edit audit, which records preflights per session) and
tools/check-preflight-discipline.py (the commit-msg gate that reads
them), across a main clone and a linked worktree.

Run with `make test-tools` (or `python3 -m unittest discover -s tools
-p 'test_*.py'`). Stdlib only.
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
PREFLIGHT = _HERE / "claude-preflight.py"
DISCIPLINE = _HERE / "check-preflight-discipline.py"
SESSION = "s1"
SESSION_VARS = ("CLAUDE_CODE_SESSION_ID", "CLAUDE_PREFLIGHT_SESSION", "CLAUDE_PROJECT_DIR")

_spec = importlib.util.spec_from_file_location("claude_session", _HERE / "claude_session.py")
claude_session = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(claude_session)


class SessionId(unittest.TestCase):
    """tools/claude_session.py: which id keys the hook state."""

    def test_conversation_id_wins_over_the_inherited_variable(self):
        env = {"CLAUDE_CODE_SESSION_ID": "conv", "CLAUDE_PREFLIGHT_SESSION": "stale"}
        self.assertEqual(claude_session.session_id(env), "conv")

    def test_variable_names_the_session_outside_a_conversation(self):
        self.assertEqual(claude_session.session_id({"CLAUDE_PREFLIGHT_SESSION": "conv"}), "conv")

    def test_no_id_is_none(self):
        self.assertIsNone(claude_session.session_id({}))
        self.assertIsNone(claude_session.session_id(
            {"CLAUDE_CODE_SESSION_ID": "", "CLAUDE_PREFLIGHT_SESSION": ""}))


class LinkedWorktree(unittest.TestCase):
    """A session started in the main clone works on a linked worktree,
    whose `.git` is a file, and the commit is made in the worktree.
    Before both tools used the holding checkout's own git directory,
    the audit asked the main clone about the worktree file and printed
    "(clean)" for a dirty one, its state went to the main clone, and
    the commit gate found no state in the worktree and passed."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.main = self.base / "main"
        self.wt = self.base / "wt"
        # Isolated from the developer's git config: no signing, no hooks.
        self.env = dict(
            os.environ,
            GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
            GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@example.invalid",
            GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@example.invalid",
        )
        for var in SESSION_VARS:
            self.env.pop(var, None)
        self.git(self.base, "init", "-q", "-b", "main", str(self.main))
        for name in ("base.txt", "f.txt", "g.txt"):
            (self.main / name).write_text(name + "\n")
        self.git(self.main, "add", ".")
        self.git(self.main, "commit", "-q", "-m", "base")
        self.git(self.main, "worktree", "add", "-q", "-b", "topic", str(self.wt))
        # Another session's uncommitted edit, in the worktree.
        (self.wt / "f.txt").write_text("parallel session\n")

    def git(self, cwd, *args):
        return subprocess.check_output(["git", *args], cwd=cwd, env=self.env, text=True)

    def preflight(self, arg, session=True, ids=None):
        """The audit, run from the main clone as the session runs it.
        `ids` overrides the session variables."""
        env = dict(self.env, CLAUDE_PREFLIGHT_SESSION=SESSION) if session else self.env
        if ids is not None:
            env = dict(self.env, **ids)
        return subprocess.run([sys.executable, str(PREFLIGHT), arg], cwd=self.main,
                              env=env, text=True, capture_output=True, check=True).stdout

    def commit_gate(self, session=SESSION):
        """The commit-msg gate, run at the worktree's root for a
        Claude-authored commit of whatever is staged there, the way a
        commit run in a terminal names the conversation."""
        msg = self.base / "msg.txt"
        msg.write_text("topic\n\nCo-Authored-By: Claude Test <noreply@example.invalid>\n")
        env = dict(self.env, CLAUDE_PREFLIGHT_SESSION=session)
        return subprocess.run([sys.executable, str(DISCIPLINE), str(msg)], cwd=self.wt,
                              env=env, text=True, capture_output=True)

    def worktree_state_path(self, session=SESSION):
        git_dir = Path(self.git(self.wt, "rev-parse", "--absolute-git-dir").strip())
        return git_dir / "claude-preflight" / f"{session}.json"

    def worktree_state(self):
        return json.loads(self.worktree_state_path().read_text())

    def test_audit_describes_the_worktree_file_from_its_own_checkout(self):
        out = self.preflight(str(self.wt / "f.txt"), session=False)
        self.assertNotIn("(clean)", out)
        self.assertIn("M f.txt", out)
        self.assertIn("parallel session", out)

    def test_state_lands_in_the_worktrees_git_dir(self):
        self.preflight("../wt/g.txt")
        state = self.worktree_state()
        self.assertEqual(state["initial_dirty_files"], ["f.txt"])
        self.assertIn("g.txt", state["preflighted"])

    def test_dirty_file_staged_without_a_preflight_is_refused(self):
        self.preflight("../wt/g.txt")
        self.git(self.wt, "add", "f.txt")
        result = self.commit_gate()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("f.txt", result.stderr)

    def test_preflighted_dirty_file_passes(self):
        self.preflight("../wt/f.txt")
        self.git(self.wt, "add", "f.txt")
        result = self.commit_gate()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_absolute_path_still_does_not_count_as_a_preflight(self):
        # The PreToolUse hook's form: an absolute path, output discarded.
        self.preflight(str(self.wt / "f.txt"))
        self.git(self.wt, "add", "f.txt")
        result = self.commit_gate()
        self.assertEqual(result.returncode, 1, result.stderr)

    def test_conversation_id_keys_the_state_and_the_terminal_commit_finds_it(self):
        # Inside the conversation both variables are set; the inherited
        # one is stale. The commit then runs in a terminal, naming the
        # conversation.
        self.preflight("../wt/g.txt",
                       ids={"CLAUDE_CODE_SESSION_ID": "conv", "CLAUDE_PREFLIGHT_SESSION": "stale"})
        self.assertTrue(self.worktree_state_path("conv").exists())
        self.assertFalse(self.worktree_state_path("stale").exists())
        self.git(self.wt, "add", "f.txt")
        result = self.commit_gate(session="conv")
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("f.txt", result.stderr)

    def test_main_clone_state_stays_in_dot_git(self):
        self.preflight("base.txt")
        state = json.loads(
            (self.main / ".git" / "claude-preflight" / f"{SESSION}.json").read_text())
        self.assertIn("base.txt", state["preflighted"])


if __name__ == "__main__":
    unittest.main()
