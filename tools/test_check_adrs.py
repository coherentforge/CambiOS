# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors
"""Host tests for tools/check-adrs.py's reading-map check: every ADR that
is not Superseded or Stale is named in CLAUDE.md's "Required Reading by
Subsystem" section, and a missing section is an error, not a pass. Run
with `make test-tools`. Stdlib only."""
import importlib.util
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("check_adrs", _HERE / "check-adrs.py")
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)


def adr(num, status="Accepted"):
    return {"num": num, "path": Path(f"{num}-x.md"), "status": status}


def claude_md(section_body):
    return (
        "# Title\n\n## Before\n\nADR-099 named outside the section.\n\n"
        + gate.READING_MAP_HEADING + "\n\n" + section_body
        + "\n\n## After\n\nADR-098 also outside.\n"
    )


class ReadingMap(unittest.TestCase):
    def test_complete_map_passes(self):
        text = claude_md("| a | [ADR-001](x) |\n- [ADR-002](y): topic")
        self.assertEqual(gate.check_reading_map([adr("001"), adr("002")], text), [])

    def test_unnamed_adr_is_flagged(self):
        errors = gate.check_reading_map([adr("001"), adr("039", "Proposed")], claude_md("| a | ADR-001 |"))
        self.assertEqual(len(errors), 1)
        self.assertIn("ADR-039", errors[0])

    def test_a_mention_outside_the_section_does_not_count(self):
        errors = gate.check_reading_map([adr("099"), adr("098")], claude_md("| a | nothing |"))
        self.assertEqual(len(errors), 2)

    def test_superseded_and_stale_are_exempt(self):
        adrs = [adr("003", "Superseded by ADR-025"), adr("015", "Stale — superseded by ADR-028")]
        self.assertEqual(gate.check_reading_map(adrs, claude_md("| a | nothing |")), [])

    def test_missing_section_fails_closed(self):
        errors = gate.check_reading_map([adr("001")], "# CLAUDE.md\n\n## Something else\n\nADR-001\n")
        self.assertEqual(len(errors), 1)
        self.assertIn("cannot run", errors[0])

    def test_the_real_tree(self):
        text = gate.CLAUDE_MD.read_text(encoding="utf-8")
        self.assertEqual(gate.check_reading_map(gate.scan(), text), [])


if __name__ == "__main__":
    unittest.main()
