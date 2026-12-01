# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors
"""Host tests for tools/_agent.py: which commits the Staged-files check
treats as agent-authored. Run with `make test-tools`."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _agent import is_agent_authored  # noqa: E402

BODY = "tools: a change\n\nWhat it does.\n\nSigned-off-by: A Person <a@example.org>\n"


class IsAgentAuthored(unittest.TestCase):
    def test_no_trailer_is_a_persons_commit(self):
        self.assertFalse(is_agent_authored(BODY))

    def test_claude_trailer(self):
        self.assertTrue(is_agent_authored(BODY + "Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>\n"))

    def test_a_name_no_list_ever_held_is_still_checked(self):
        # The reason the rule keys on the trailer: an agent name nobody
        # anticipated must not skip the check that catches file sweeps.
        self.assertTrue(is_agent_authored(BODY + "Co-Authored-By: Some Future Agent <bot@example.org>\n"))

    def test_github_lowercase_form(self):
        self.assertTrue(is_agent_authored(BODY + "Co-authored-by: Codex <codex@example.org>\n"))

    def test_a_human_co_author_is_checked_too(self):
        self.assertTrue(is_agent_authored(BODY + "Co-Authored-By: Another Person <b@example.org>\n"))

    def test_empty_trailer_does_not_count(self):
        self.assertFalse(is_agent_authored(BODY + "Co-Authored-By:\n"))

    def test_mid_line_mention_does_not_count(self):
        self.assertFalse(is_agent_authored(BODY + "This adds a Co-Authored-By: rule to the hook.\n"))


if __name__ == "__main__":
    unittest.main()
