#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors
"""
check-sched-entries: pin the callers of the scheduler's entry points
(ADR-001 § Task Migration).

One list (tools/sched-entry-sites.txt) of where `on_timer_isr`,
`on_resched_ipi` and `on_voluntary_yield` are named: the trap and
trampoline functions that call them with interrupts masked until the
stack switch onto the frame they return, and never from a trap that
ignores the mask (NMI, machine check, double fault, a kernel-mode
synchronous exception). The scheduler's own entry check does not make
either half unnecessary, for two reasons:

  exit-path reentrancy  The check protects scheduler state. It does not
                        protect the architecture code that runs after an
                        entry point returns (the switch hint's
                        application, the restore, the `iretq` / `eret` /
                        `sret`), and nothing yet shows that code safe to
                        interrupt with another entry.
  lock self-deadlock    The check runs under the scheduler lock, and
                        `on_voluntary_yield` takes that lock with
                        `lock()`. An unmaskable trap that arrived while
                        its CPU held the lock and then yielded would spin
                        before it could be refused.

A site is (file, enclosing function, name), keyed by function and not by
line, so an edit elsewhere in a file never trips it. Every mention of a
name in code counts, not only calls: a `use` alias or a function pointer
is a site too (enclosing function `<module>` when outside any function).
A definition (`fn on_timer_isr`) is not a site. Comments, the contents of
string and char literals, and items compiled only for the host
(`#[cfg(test)]`, `#[cfg(fuzzing)]`, `#[cfg(any(test, fuzzing))]`) are not
scanned; any other cfg is scanned, so a doubtful item is checked.

The gate fails on any difference between the sites found and the list,
in either direction. There is no update command, on purpose: a site is
added to the list by hand after re-reading ADR-001 § Task Migration and
checking the new caller against both reasons.

What it cannot see: whether a listed caller really masks interrupts, or
whether a trap that ignores the mask reaches a listed caller by a call
chain. It pins where the constraint is relied on; review checks how.

`Scheduler::note_entry` is not pinned. One call per entry was a
constraint a lint over call sites kept; the scheduler now keeps it
itself (a check after a switch is refused, and so is every write).

Scope: every .rs file under src/ (the kernel library and binary).

Exit status:
  0 — the sites match the list
  1 — they differ
  2 — the list is unreadable or malformed
"""

import re
import sys
from collections import Counter, namedtuple
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITES_PATH = ROOT / "tools" / "sched-entry-sites.txt"
SCAN_DIR = "src"
NAMES = ("on_timer_isr", "on_resched_ipi", "on_voluntary_yield")
MODULE = "<module>"

Site = namedtuple("Site", "path fn name line")

RAW_STRING_START = re.compile(r'r(#+)"')
TOKEN = re.compile(
    r"(?P<cfg>#!?\[cfg\([^\]]*\)\])"
    r"|\bfn\s+(?P<fn>[A-Za-z_]\w*)"
    r"|(?P<name>\b(?:" + "|".join(NAMES) + r")\b)"
    r"|(?P<punct>[{}()\[\];])"
)
CFG_PREDICATE = re.compile(r"#!?\[cfg\((?P<pred>[^\]]*)\)\]")
HOST_ONLY_FLAGS = {"test", "fuzzing"}


def blank_non_code(text):
    """`text` with comments and string / char literals replaced by spaces,
    newlines kept, so every code token stays at its line and column."""
    out = list(text)
    n = len(text)

    def blank(start, end):
        for k in range(start, end):
            if out[k] != "\n":
                out[k] = " "

    i = 0
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            end = text.find("\n", i)
            end = n if end < 0 else end
            blank(i, end)
            i = end
        elif c == "/" and nxt == "*":
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif c == "r" and RAW_STRING_START.match(text, i):
            m = RAW_STRING_START.match(text, i)
            close = '"' + m.group(1)
            end = text.find(close, m.end())
            end = n if end < 0 else end + len(close)
            blank(i, end)
            i = end
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            end = min(j + 1, n)
            blank(i, end)
            i = end
        elif c == "'":
            if nxt == "\\":
                # An escaped char literal: '\n', '\'', '\u{1F600}'.
                end = text.find("'", i + 3)
                end = n if end < 0 else end + 1
                blank(i, end)
                i = end
            elif i + 2 < n and text[i + 2] == "'":
                blank(i, i + 3)
                i += 3
            else:
                i += 1  # a lifetime or a loop label
        else:
            i += 1
    return "".join(out)


def host_only(attribute):
    """Whether a `#[cfg(...)]` attribute compiles its item only for the
    host: `test`, `fuzzing`, or an `any(...)` of those alone."""
    pred = CFG_PREDICATE.match(attribute).group("pred").strip()
    if pred in HOST_ONLY_FLAGS:
        return True
    m = re.fullmatch(r"any\((.*)\)", pred)
    if not m:
        return False
    parts = [p.strip() for p in m.group(1).split(",") if p.strip()]
    return bool(parts) and all(p in HOST_ONLY_FLAGS for p in parts)


def sites_in(text, path):
    """Every site in one file's source."""
    code = blank_non_code(text)
    sites = []
    depth = 0          # brace depth
    group_depth = 0    # parenthesis + bracket depth
    fn_stack = []      # (name, brace depth of its body)
    pending_fn = None  # (name, group depth) between `fn name` and its body
    test_stack = []    # brace depths of host-only items' bodies
    pending_test = None  # group depth of a host-only attribute not yet applied
    for m in TOKEN.finditer(code):
        kind = m.lastgroup
        if kind == "cfg":
            if host_only(m.group("cfg")):
                if m.group("cfg").startswith("#!"):
                    return []  # the whole file is host-only
                if pending_test is None:
                    pending_test = group_depth
        elif kind == "fn":
            pending_fn = (m.group("fn"), group_depth)
        elif kind == "name":
            if test_stack or pending_test is not None:
                continue
            enclosing = fn_stack[-1][0] if fn_stack else MODULE
            line = code.count("\n", 0, m.start()) + 1
            sites.append(Site(path, enclosing, m.group("name"), line))
        else:
            p = m.group("punct")
            if p in "([":
                group_depth += 1
            elif p in ")]":
                group_depth -= 1
            elif p == ";":
                if pending_fn and pending_fn[1] == group_depth:
                    pending_fn = None  # a declaration without a body
                if pending_test == group_depth:
                    pending_test = None  # a host-only statement or `use`
            elif p == "{":
                depth += 1
                if pending_test == group_depth:
                    test_stack.append(depth)
                    pending_test = None
                if pending_fn and pending_fn[1] == group_depth:
                    fn_stack.append((pending_fn[0], depth))
                    pending_fn = None
            elif p == "}":
                if test_stack and test_stack[-1] == depth:
                    test_stack.pop()
                if fn_stack and fn_stack[-1][1] == depth:
                    fn_stack.pop()
                depth -= 1
    return sites


def scan(root):
    sites = []
    for path in sorted((root / SCAN_DIR).rglob("*.rs")):
        rel = path.relative_to(root).as_posix()
        sites.extend(sites_in(path.read_text(encoding="utf-8"), rel))
    return sites


def key(site):
    return f"{site.path}:{site.fn}:{site.name}"


def load_list(path):
    """The listed sites as a Counter of `file:function:name` keys."""
    listed = Counter()
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) != 3 or not all(fields) or fields[2] not in NAMES:
            raise ValueError(f"line {number}: expected <file>:<function>:<name>, got {line!r}")
        listed[line] += 1
    return listed


def compare(found, listed):
    """(new, gone): keys found more often than listed, and the reverse."""
    found_keys = Counter(key(s) for s in found)
    return found_keys - listed, listed - found_keys


def main():
    list_rel = SITES_PATH.relative_to(ROOT).as_posix()
    try:
        listed = load_list(SITES_PATH)
    except (OSError, ValueError) as e:
        print(f"check-sched-entries: cannot read {list_rel}: {e}", file=sys.stderr)
        return 2
    found = scan(ROOT)
    new, gone = compare(found, listed)
    if not new and not gone:
        print(f"check-sched-entries: {sum(listed.values())} sites match {list_rel}")
        return 0
    print("check-sched-entries: the scheduler entry sites differ from " + list_rel)
    for k in sorted(new):
        lines = ", ".join(str(s.line) for s in found if key(s) == k)
        print(f"  new:  {k}  (line {lines})")
    for k in sorted(gone):
        print(f"  gone: {k}")
    print(
        "\nEach listed site is a caller ADR-001 § Task Migration relies on.\n"
        "on_timer_isr / on_resched_ipi / on_voluntary_yield are named only by\n"
        "a path that keeps interrupts masked from the call to the stack\n"
        "switch onto the frame it returns, and never by a trap that ignores\n"
        "the mask (NMI, machine check, double fault, a kernel-mode\n"
        "synchronous exception). The reasons are exit-path reentrancy and\n"
        "lock self-deadlock:\n"
        "  exit-path reentrancy: the scheduler's entry check protects\n"
        "    scheduler state, not the architecture's exit path that runs\n"
        "    after the entry point returns.\n"
        "  lock self-deadlock: on_voluntary_yield takes the scheduler lock\n"
        "    with lock(), so an unmaskable trap that yields while its CPU\n"
        "    holds that lock spins before the check can refuse it.\n"
        "Re-read that section, check each new site against both (or confirm\n"
        "that a gone site really went), then edit " + list_rel + " by\n"
        "hand. There is no update command, on purpose."
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
