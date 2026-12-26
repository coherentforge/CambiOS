# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors
"""Host tests for tools/check-sched-entries.py: which mentions of the
scheduler entry points' names count as sites, and under which function
(ADR-001 § Task Migration).

The gate is a lexer and a brace walker, not a Rust parser, so the cases
that could hide a site from it (a name after a string holding a brace, a
host-only attribute that swallows the next item, a signature with a `;`
in it) or invent one (comments, literals, test modules, definitions) are
asserted here, and so is the real tree against the real list. Run with
`make test-tools`. Stdlib only.
"""
import importlib.util
import tempfile
import unittest
from collections import Counter
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("check_sched_entries", _HERE / "check-sched-entries.py")
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)


def sites(src):
    return [(s.fn, s.name) for s in gate.sites_in(src, "f.rs")]


class Lexer(unittest.TestCase):
    def test_comments_and_literals_hide_names(self):
        src = (
            "// on_timer_isr()\n"
            "/* outer /* on_timer_isr() */ still a comment */\n"
            "/// [`crate::scheduler::on_voluntary_yield`]\n"
            'fn f() { let s = "on_resched_ipi"; let r = r#"on_voluntary_yield "quoted""#; }\n'
        )
        self.assertEqual(sites(src), [])

    def test_braces_in_literals_do_not_move_the_walker(self):
        src = (
            "fn a() {\n"
            '    println!("{} {{", 1);\n'
            "    let c = '{';\n"
            "    let e = '\\'';\n"
            '    let r = r#"}}}"#;\n'
            "}\n"
            "fn b() { on_timer_isr(0); }\n"
        )
        self.assertEqual(sites(src), [("b", "on_timer_isr")])

    def test_lifetimes_are_not_char_literals(self):
        src = "fn a<'a>(x: &'a u8) -> &'a u8 { on_resched_ipi(0); x }\n"
        self.assertEqual(sites(src), [("a", "on_resched_ipi")])


class Attribution(unittest.TestCase):
    def test_multi_line_signature_with_a_semicolon(self):
        src = (
            "extern \"C\" fn timer_isr_inner(\n"
            "    rsp: u64,\n"
            "    buf: [u8; 4],\n"
            ") -> (u64, Option<u8>) {\n"
            "    crate::scheduler::on_timer_isr(rsp)\n"
            "}\n"
        )
        self.assertEqual(sites(src), [("timer_isr_inner", "on_timer_isr")])

    def test_declaration_without_body_is_not_a_scope(self):
        src = (
            'extern "C" { pub fn yield_save_and_switch(); }\n'
            "extern \"C\" fn yield_inner(sp: u64) -> u64 {\n"
            "    crate::scheduler::on_voluntary_yield(sp).0\n"
            "}\n"
        )
        self.assertEqual(sites(src), [("yield_inner", "on_voluntary_yield")])

    def test_closure_belongs_to_its_function(self):
        src = "fn f() { let g = || { on_resched_ipi(0); }; g(); }\n"
        self.assertEqual(sites(src), [("f", "on_resched_ipi")])

    def test_definition_is_not_a_site(self):
        src = "pub fn on_timer_isr(sp: u64) -> (u64, Option<u8>) { (sp, None) }\n"
        self.assertEqual(sites(src), [])

    def test_note_entry_is_not_pinned(self):
        # One call per entry is kept by the scheduler itself, not by this
        # list: a check after a switch is refused, and so is every write.
        src = "fn f() { let a = s.note_entry(0); let b = s.note_entry(0); }\n"
        self.assertEqual(sites(src), [])

    def test_alias_and_function_pointer_are_sites(self):
        src = (
            "use crate::scheduler::on_timer_isr as tick;\n"
            "fn f() { let p = on_resched_ipi; }\n"
        )
        self.assertEqual(sites(src), [(gate.MODULE, "on_timer_isr"), ("f", "on_resched_ipi")])


class HostOnly(unittest.TestCase):
    def test_test_module_and_host_stubs_are_skipped(self):
        src = (
            "#[cfg(test)]\n"
            "mod tests { fn t() { on_voluntary_yield(0); on_timer_isr(0); } }\n"
            "#[cfg(any(test, fuzzing))]\n"
            "fn stub() { on_resched_ipi(0); }\n"
            "#[cfg(fuzzing)]\n"
            "fn fuzz() { on_voluntary_yield(0); }\n"
        )
        self.assertEqual(sites(src), [])

    def test_kernel_cfgs_are_scanned(self):
        src = (
            "#[cfg(not(test))]\n"
            "fn a() { on_timer_isr(0); }\n"
            '#[cfg(any(target_arch = "riscv64", test))]\n'
            "fn b() { on_timer_isr(0); }\n"
            '#[cfg(all(not(any(test, fuzzing)), target_arch = "x86_64"))]\n'
            "fn c() { on_timer_isr(0); }\n"
        )
        self.assertEqual(sites(src), [("a", "on_timer_isr"), ("b", "on_timer_isr"), ("c", "on_timer_isr")])

    def test_host_only_statement_does_not_swallow_what_follows(self):
        src = (
            "#[cfg(test)]\n"
            "use crate::scheduler::on_timer_isr;\n"
            "fn f() {\n"
            "    #[cfg(test)]\n"
            "    let x = on_resched_ipi;\n"
            "    on_voluntary_yield(0);\n"
            "}\n"
        )
        self.assertEqual(sites(src), [("f", "on_voluntary_yield")])

    def test_inner_attribute_skips_the_file(self):
        self.assertEqual(sites("#![cfg(test)]\nfn f() { on_timer_isr(0); }\n"), [])


class ListAndCompare(unittest.TestCase):
    def test_compare_reports_both_directions(self):
        found = [gate.Site("a.rs", "f", "on_timer_isr", 3), gate.Site("a.rs", "g", "on_voluntary_yield", 9),
                 gate.Site("a.rs", "g", "on_voluntary_yield", 12)]
        listed = Counter({"a.rs:g:on_voluntary_yield": 1, "a.rs:h:on_resched_ipi": 1})
        new, gone = gate.compare(found, listed)
        self.assertEqual(new, Counter({"a.rs:f:on_timer_isr": 1, "a.rs:g:on_voluntary_yield": 1}))
        self.assertEqual(gone, Counter({"a.rs:h:on_resched_ipi": 1}))

    def test_malformed_list_is_refused(self):
        # The last is a line of the retired `note_entry` pin: a list that
        # still carries one is refused, not read as a site that went.
        for bad in ["src/a.rs:f", "src/a.rs:f:not_a_pinned_name", "src/a.rs::on_timer_isr",
                    "src/scheduler/mod.rs:on_timer_isr:note_entry"]:
            with tempfile.TemporaryDirectory() as d:
                p = Path(d) / "sites.txt"
                p.write_text("# header\n" + bad + "\n", encoding="utf-8")
                with self.assertRaises(ValueError, msg=bad):
                    gate.load_list(p)

    def test_real_tree_matches_the_list(self):
        new, gone = gate.compare(gate.scan(gate.ROOT), gate.load_list(gate.SITES_PATH))
        self.assertEqual((new, gone), (Counter(), Counter()))


if __name__ == "__main__":
    unittest.main()
