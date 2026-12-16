# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors
"""Host tests for two of tools/check-adrs.py's checks. The reading map:
every ADR that is not Superseded or Stale is named in CLAUDE.md's
"Required Reading by Subsystem" section, and a missing section is an
error, not a pass. Line anchors: a link ending in `#Lnnn` is refused
unless the baseline lists it, and the baseline only shrinks. Run with
`make test-tools`. Stdlib only."""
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


def adr_text(name, text):
    return {"num": name[:3], "path": Path(name), "text": text}


class LineAnchors(unittest.TestCase):
    """A link that ends in a line anchor is refused unless the baseline
    lists it, and a baseline entry whose link is gone is refused too."""

    BASE = "007-x.md ../../src/ipc/capability.rs#L720\n"

    def baseline(self, text=None):
        return gate.parse_line_anchor_baseline(self.BASE if text is None else text)

    def test_a_plain_file_link_passes(self):
        a = adr_text("001-x.md", "See `Message` in [src/ipc/mod.rs](../../src/ipc/mod.rs).")
        self.assertEqual(gate.check_line_anchors([a], self.baseline("")), [])

    def test_a_new_line_anchor_is_flagged(self):
        a = adr_text("001-x.md", "See [mod.rs:172](../../src/ipc/mod.rs#L172).")
        errors = gate.check_line_anchors([a], self.baseline(""))
        self.assertEqual(len(errors), 1)
        self.assertIn("../../src/ipc/mod.rs#L172", errors[0])

    def test_a_line_range_is_flagged(self):
        a = adr_text("001-x.md", "See [x](../../src/lib.rs#L67-L79) and [y](../../src/lib.rs#L5-9).")
        self.assertEqual(len(gate.check_line_anchors([a], self.baseline(""))), 2)

    def test_a_baselined_anchor_passes(self):
        a = adr_text("007-x.md", "At [capability.rs:720](../../src/ipc/capability.rs#L720).")
        self.assertEqual(gate.check_line_anchors([a], self.baseline()), [])

    def test_the_baseline_is_per_adr(self):
        a = adr_text("008-x.md", "At [capability.rs:720](../../src/ipc/capability.rs#L720).")
        b = adr_text("007-x.md", "At [capability.rs:720](../../src/ipc/capability.rs#L720).")
        errors = gate.check_line_anchors([a, b], self.baseline())
        self.assertEqual(len(errors), 1)
        self.assertIn("008-x.md", errors[0])

    def test_a_second_copy_of_a_baselined_anchor_is_flagged(self):
        link = "[c](../../src/ipc/capability.rs#L720)"
        a = adr_text("007-x.md", f"{link} and again {link}")
        self.assertEqual(len(gate.check_line_anchors([a], self.baseline())), 1)
        self.assertEqual(gate.check_line_anchors([a], self.baseline(self.BASE * 2)), [])

    def test_a_baseline_entry_whose_anchor_is_gone_is_flagged(self):
        a = adr_text("007-x.md", "Now names `revoke` in [capability.rs](../../src/ipc/capability.rs).")
        errors = gate.check_line_anchors([a], self.baseline())
        self.assertEqual(len(errors), 1)
        self.assertIn("delete the line", errors[0])

    def test_a_heading_anchor_is_not_a_line_anchor(self):
        a = adr_text("001-x.md", "See [§ Divergence](002-x.md#divergence) and [L](x.md#Later).")
        self.assertEqual(gate.check_line_anchors([a], self.baseline("")), [])

    def test_baseline_comments_and_blanks_are_skipped(self):
        parsed = gate.parse_line_anchor_baseline("# note\n\n" + self.BASE)
        self.assertEqual(sum(parsed.values()), 1)

    def test_the_real_tree(self):
        baseline = gate.parse_line_anchor_baseline(
            gate.LINE_ANCHOR_BASELINE.read_text(encoding="utf-8"))
        self.assertEqual(gate.check_line_anchors(gate.scan(), baseline), [])


if __name__ == "__main__":
    unittest.main()
