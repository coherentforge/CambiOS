# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors
"""Host tests for tools/claude-rm.py: the deletion a Claude session's
edit log can see. What the pre-push gate does with the record is in
tools/test_check_edit_window.py.

Run with `make test-tools` (or `python3 -m unittest discover -s tools
-p 'test_*.py'`). Stdlib only.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RM = Path(__file__).resolve().parent / "claude-rm.py"


class ClaudeRm(unittest.TestCase):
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
        for var in ("CLAUDE_CODE_SESSION_ID", "CLAUDE_PREFLIGHT_SESSION", "CLAUDE_PROJECT_DIR"):
            self.env.pop(var, None)
        self.git(self.base, "init", "-q", "-b", "main", str(self.main))
        (self.main / "dir").mkdir()
        for name in ("old.txt", "x[1].txt", "x1.txt", "dir/a.txt", "dir/b.txt"):
            (self.main / name).write_text(name + "\n")
        self.git(self.main, "add", ".")
        self.git(self.main, "commit", "-q", "-m", "base")
        self.git(self.main, "worktree", "add", "-q", "-b", "topic", str(self.wt))

    def git(self, cwd, *args):
        return subprocess.check_output(["git", *args], cwd=cwd, env=self.env, text=True)

    def rm(self, *paths, cwd=None, session="conv"):
        env = dict(self.env)
        if session is not None:
            env["CLAUDE_CODE_SESSION_ID"] = session
        return subprocess.run([sys.executable, str(RM), *map(str, paths)],
                              cwd=cwd or self.main, env=env, text=True, capture_output=True)

    def records(self, session="conv"):
        log = self.main / ".git" / "claude-edit-log" / f"{session}.jsonl"
        if not log.exists():
            return []
        return [json.loads(line) for line in log.read_text().splitlines()]

    def deleted(self, session="conv"):
        return [rec["deleted"] for rec in self.records(session)]

    def tracked(self, checkout=None):
        return self.git(checkout or self.main, "ls-files").splitlines()

    def test_deletes_the_file_and_records_it(self):
        result = self.rm("old.txt")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.main / "old.txt").exists())
        self.assertNotIn("old.txt", self.tracked())
        self.assertEqual(self.deleted(), ["old.txt"])

    def test_the_record_is_not_an_edit_record(self):
        # A `file` key would let the deletion pass as any change to the path.
        self.rm("old.txt")
        (record,) = self.records()
        self.assertNotIn("file", record)
        self.assertEqual(record["tool"], "claude-rm")

    def test_without_a_conversation_id_nothing_is_deleted(self):
        result = self.rm("old.txt", session=None)
        self.assertEqual(result.returncode, 2)
        self.assertTrue((self.main / "old.txt").exists())
        self.assertIn("old.txt", self.tracked())
        self.assertFalse((self.main / ".git" / "claude-edit-log").exists())

    def test_an_untracked_file_is_refused(self):
        (self.main / "new.txt").write_text("new\n")
        result = self.rm("new.txt")
        self.assertEqual(result.returncode, 1)
        self.assertTrue((self.main / "new.txt").exists())
        self.assertEqual(self.records(), [])

    def test_a_file_with_changes_is_refused_and_not_recorded(self):
        # `git rm` refuses; the command never forces.
        (self.main / "old.txt").write_text("changed\n")
        result = self.rm("old.txt")
        self.assertEqual(result.returncode, 1)
        self.assertEqual((self.main / "old.txt").read_text(), "changed\n")
        self.assertEqual(self.records(), [])

    def test_one_refused_path_deletes_none(self):
        (self.main / "new.txt").write_text("new\n")
        result = self.rm("old.txt", "new.txt")
        self.assertEqual(result.returncode, 1)
        self.assertTrue((self.main / "old.txt").exists())
        self.assertEqual(self.records(), [])

    def test_a_name_is_literal_not_a_pattern(self):
        result = self.rm("x[1].txt")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.deleted(), ["x[1].txt"])
        self.assertIn("x1.txt", self.tracked())

    def test_a_directory_records_each_file(self):
        result = self.rm("dir")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(self.deleted()), ["dir/a.txt", "dir/b.txt"])
        self.assertFalse((self.main / "dir").exists())

    def test_a_path_is_recorded_relative_to_the_checkout(self):
        result = self.rm("a.txt", cwd=self.main / "dir")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.deleted(), ["dir/a.txt"])

    def test_a_worktree_file_goes_to_the_shared_log_by_its_repository_path(self):
        # The session runs in the main clone and deletes in the worktree.
        result = self.rm(self.wt / "old.txt")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.deleted(), ["old.txt"])
        self.assertNotIn("old.txt", self.tracked(self.wt))
        self.assertIn("old.txt", self.tracked(self.main))

    def test_paths_in_two_checkouts_are_refused(self):
        result = self.rm(self.main / "old.txt", self.wt / "old.txt")
        self.assertEqual(result.returncode, 1)
        self.assertTrue((self.main / "old.txt").exists())
        self.assertTrue((self.wt / "old.txt").exists())
        self.assertEqual(self.records(), [])

    def test_a_path_outside_any_checkout_is_refused(self):
        (self.base / "loose.txt").write_text("loose\n")
        result = self.rm(self.base / "loose.txt")
        self.assertEqual(result.returncode, 1)
        self.assertTrue((self.base / "loose.txt").exists())


if __name__ == "__main__":
    unittest.main()
