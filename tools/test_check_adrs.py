# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors
"""Host tests for three of tools/check-adrs.py's checks. The reading map:
every ADR that is not Superseded or Stale is named in CLAUDE.md's
"Required Reading by Subsystem" section, and a missing section is an
error, not a pass. Line anchors: a link ending in `#Lnnn` is refused
unless the baseline lists it, and the baseline only shrinks. Reserved
numbers: a syscall number, audit kind or system capability an ADR body
states above the code's highest has one name, one number and a row in
.claude/rules/syscalls.md, and every row there has an ADR. Run with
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


class ReservedNumbers(unittest.TestCase):
    """A number above the code's highest that an ADR body states is a
    reservation: one name per number, one number per name, a table row
    for each, and no table row without one."""

    HIGHEST = {gate.SYSCALL: 75, gate.AUDIT_KIND: 22, gate.SYSTEM_CAP: 10}
    # The two records as they stood from 2026-11-28 to 2026-12-19.
    GUESTS = adr_text("038-x.md", (
        "`system_caps::CREATE_GUEST = 11` gates it.\n```text\nSpawnGuest = 76    arg1 = ptr\n```\n"
        "```text\nKillTask = 77    arg1 = id\n```\n"
        'GuestSpawned = 23 => "proc.guest_spawned", Security,\n'
        "1. `SyscallNumber::{SpawnGuest = 76, KillTask = 77}`, both gated.\n"))
    NET = adr_text("039-x.md", (
        "`chan.peer_violation` is audit kind 23 and bumps the version.\n"
        "- **`GetEntropy` = 76, the one new syscall.**\n- **`EndpointOwner` = 77** (later)\n"))

    def claims(self, *adrs):
        return gate.reservation_claims(list(adrs), self.HIGHEST)

    def check(self, adrs, table_rows):
        table = gate.RESERVED_HEADING + "\n\n| Space | Number | Name | By |\n|---|---|---|---|\n"
        rows = gate.parse_reserved_table("# Rules\n\n" + table + table_rows)
        return gate.check_reservations(self.claims(*adrs), rows, self.HIGHEST)

    def test_each_shape_is_read_into_its_space(self):
        self.assertEqual(self.claims(self.GUESTS), {
            (gate.SYSCALL, 76, "SpawnGuest", "038-x.md"),
            (gate.SYSCALL, 77, "KillTask", "038-x.md"),
            (gate.AUDIT_KIND, 23, "proc.guest_spawned", "038-x.md"),
            (gate.SYSTEM_CAP, 11, "CREATE_GUEST", "038-x.md"),
        })
        self.assertEqual(self.claims(self.NET), {
            (gate.SYSCALL, 76, "GetEntropy", "039-x.md"),
            (gate.SYSCALL, 77, "EndpointOwner", "039-x.md"),
            (gate.AUDIT_KIND, 23, "chan.peer_violation", "039-x.md"),
        })

    def test_the_collision_of_2026_11_28_is_flagged(self):
        errors = gate.check_reservations(self.claims(self.GUESTS, self.NET), [], self.HIGHEST)
        twice = [e for e in errors if "is reserved for 2 names" in e]
        self.assertEqual(len(twice), 3)
        self.assertTrue(any(e.startswith("syscall 76 ") and "`GetEntropy` in 039-x.md" in e
                            and "`SpawnGuest` in 038-x.md" in e for e in twice))
        self.assertTrue(any(e.startswith("syscall 77 ") for e in twice))
        self.assertTrue(any(e.startswith("audit kind 23 ") for e in twice))

    def test_one_name_with_two_numbers_is_flagged(self):
        a = adr_text("039-x.md", "Header: `GetEntropy` = 76.\n\n§ 12: `GetEntropy` = 79.\n")
        errors = gate.check_reservations(self.claims(a), [], self.HIGHEST)
        self.assertTrue(any("`GetEntropy` is given 2 numbers: 76 in 039-x.md; 79 in 039-x.md" in e
                            for e in errors))

    def test_a_listed_reservation_passes(self):
        rows = ("| Syscall (`SyscallNumber`) | 76 | `GetEntropy` | ADR-039 |\n"
                "| Syscall | 77 | `EndpointOwner` | ADR-039 |\n"
                "| Audit kind | 23 | `chan.peer_violation` (`ChanPeerViolation`) | ADR-039 |\n")
        self.assertEqual(self.check([self.NET], rows), [])

    def test_a_reservation_with_no_row_is_flagged(self):
        rows = "| Syscall | 76 | `GetEntropy` | ADR-039 |\n| Audit kind | 23 | `chan.peer_violation` | x |\n"
        errors = self.check([self.NET], rows)
        self.assertEqual(len(errors), 1)
        self.assertIn("039-x.md reserves syscall 77 for `EndpointOwner`", errors[0])
        self.assertIn("add it", errors[0])

    def test_a_row_no_adr_states_is_flagged(self):
        a = adr_text("039-x.md", "`GetEntropy` = 76.\n")
        errors = self.check([a], "| Syscall | 76 | `GetEntropy` | x |\n| Syscall | 77 | `Gone` | x |\n")
        self.assertEqual(len(errors), 1)
        self.assertIn("syscall 77 `Gone`, which no ADR body states", errors[0])

    def test_a_row_the_code_has_reached_is_flagged(self):
        a = adr_text("039-x.md", "`GetEntropy` = 76.\n")
        highest = dict(self.HIGHEST, **{gate.SYSCALL: 76})
        rows = [(gate.SYSCALL, 76, "GetEntropy")]
        errors = gate.check_reservations(gate.reservation_claims([a], highest), rows, highest)
        self.assertEqual(len(errors), 1)
        self.assertIn("the code's highest syscall is 76", errors[0])

    def test_a_number_the_code_assigns_is_not_a_reservation(self):
        a = adr_text("005-x.md", "`TryRecvMsg` = 37, `Lifecycle = 2`, `ProcessFaulted = 22 => \"proc.faulted\"`, "
                                 "`system_caps::UNLOCK_VOLUME = 10`.")
        self.assertEqual(self.claims(a), set())

    def test_an_upper_case_constant_is_not_a_syscall(self):
        a = adr_text("008-x.md", "`MAX_PROCESSES = 65536`, `MAX_SOURCES`=128, RUST_MIN_STACK=8388608, argc = 100.")
        self.assertEqual(self.claims(a), set())

    def test_the_divergence_section_is_not_read(self):
        a = adr_text("038-x.md", "SpawnGuest = 79\n\n## Divergence\n\n**Prior wording.** \"SpawnGuest = 76\".\n")
        self.assertEqual(self.claims(a), {(gate.SYSCALL, 79, "SpawnGuest", "038-x.md")})
        self.assertEqual(self.claims(a, self.NET) & {(gate.SYSCALL, 76, "SpawnGuest", "038-x.md")}, set())

    def test_two_rows_for_one_number_are_flagged(self):
        a = adr_text("039-x.md", "`GetEntropy` = 76.\n")
        rows = "| Syscall | 76 | `GetEntropy` | x |\n| Syscall | 76 | `GetEntropy` | y |\n"
        self.assertTrue(any("is listed 2 times" in e for e in self.check([a], rows)))
        rows = "| Syscall | 76 | `GetEntropy` | x |\n| Syscall | 76 | `Other` | y |\n"
        self.assertTrue(any("syscall 76 has 2 rows" in e for e in self.check([a], rows)))

    def test_a_row_in_no_known_space_is_flagged(self):
        errors = self.check([], "| Endpoint | 40 | `net` | x |\n")
        self.assertEqual(len(errors), 1)
        self.assertIn("names no known space", errors[0])

    def test_the_same_number_in_two_spaces_is_not_a_collision(self):
        a = adr_text("050-x.md", 'Thing = 80\n\nThingDone = 80 => "thing.done", Lifecycle,\n')
        rows = "| Syscall | 80 | `Thing` | x |\n| Audit kind | 80 | `thing.done` | x |\n"
        self.assertEqual(self.check([a], rows), [])

    def test_a_missing_table_section_is_none(self):
        self.assertIsNone(gate.parse_reserved_table("# Syscall Numbers\n\n| Syscall | 76 | `X` | y |\n"))

    def test_the_table_ends_at_the_next_heading(self):
        text = gate.RESERVED_HEADING + "\n\n| Syscall | 76 | `A` | x |\n\n## Next\n\n| Syscall | 77 | `B` | x |\n"
        self.assertEqual(gate.parse_reserved_table("# T\n\n" + text), [(gate.SYSCALL, 76, "A")])

    def test_highest_assigned_reads_each_list(self):
        abi = ("pub enum Other {\n    Big = 900,\n}\npub enum SyscallNumber {\n    /// doc\n    Exit = 0,\n"
               "    InstallMasterKey = 75,\n}\npub enum Later {\n    Huge = 999,\n}\n")
        self.assertEqual(gate.highest_assigned(gate.SYSCALL, abi), 75)
        audit = '    BootStarted = 0 => "boot.started", Lifecycle, "";\n    ProcessFaulted = 22 => "proc.faulted", Lifecycle, "";\n'
        self.assertEqual(gate.highest_assigned(gate.AUDIT_KIND, audit), 22)
        caps = ("pub const OTHER: u32 = 500;\npub mod system_caps {\n    pub const CREATE_PROCESS: u32 = 0;\n"
                "    pub const UNLOCK_VOLUME: u32 = 10;\n    pub const MAX: u32 = UNLOCK_VOLUME;\n}\n")
        self.assertEqual(gate.highest_assigned(gate.SYSTEM_CAP, caps), 10)

    def test_a_list_that_is_not_found_is_none(self):
        self.assertIsNone(gate.highest_assigned(gate.SYSCALL, "pub enum Renamed {\n    Exit = 0,\n}\n"))
        self.assertIsNone(gate.highest_assigned(gate.AUDIT_KIND, "// nothing here\n"))
        self.assertIsNone(gate.highest_assigned(gate.SYSTEM_CAP, "pub mod system_caps {\n}\n"))

    def test_the_real_tree(self):
        self.assertEqual(gate.reserved_number_errors(gate.scan()), [])


if __name__ == "__main__":
    unittest.main()
