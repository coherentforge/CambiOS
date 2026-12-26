#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca
"""
check-adrs: verify ADR cross-references and regenerate docs/adr/INDEX.md.

Walks docs/adr/*.md, extracts every "ADR-NNN" reference from ADR
content, verifies the referenced file exists, and flags references to
ADRs marked as Superseded. Also detects duplicate ADR numbers.

Also checks CLAUDE.md's "Required Reading by Subsystem" section names
every ADR whose status is not Superseded or Stale. The Stop-and-Ask
Gate's "unread subsystem" bullet is checked against that map, so an
ADR the map never names is a subsystem with nothing to check: ten ADRs
and the whole network stack were missing from it before this check
(2026-12-01). A missing section is an error, not a pass.

Also refuses a link that ends in a line anchor (`file.rs#L123`). The
line moves when the file is edited and the link then points at
something else: four such links in three ADRs had drifted by 2026-12-16,
one to a field that had been renamed. Name the symbol and link the
file. The anchors that predate the check are listed in
tools/check-adrs-line-anchors-baseline.txt, most of them in Divergence
entries that are kept as written; the list may only shrink, so an
entry whose anchor is gone is an error too.

Also checks the numbers ADRs reserve ahead of the code, in the three
append-only spaces: syscall numbers (`SyscallNumber`, cambios-abi),
audit kinds (`AuditEventKind`, cambios-abi) and system capabilities
(`system_caps`, cambios-manifest). A number is taken from the moment an
ADR reserves it, and the code cannot show that: ADR-038 and ADR-039
both reserved syscalls 76 and 77 and audit kind 23 from 2026-11-28 to
2026-12-19, found by reading. A reservation is a number the code has
neither assigned nor retired that an ADR body states in one of four
shapes: `Name = N` with a CamelCase name (a syscall), `Name = N => "a.b"`
or `a.b` followed by "is audit kind N" or "(kind N" (an audit kind), and
`system_caps::NAME = N`. The check refuses two names for one number, two
numbers for one name, a reservation that .claude/rules/syscalls.md
§ Numbers an ADR has reserved does not list, and a row of that table
that no ADR body states or whose number the code has taken. Reserved
numbers need not reach the code in order: a reservation below the
code's highest stands until the code assigns its number. It reads
an ADR only up to its `## Divergence` heading: the appendix keeps
superseded wording, old numbers included, so a reservation stated
only there is not seen.

Regenerates docs/adr/INDEX.md from scanned metadata on every run.

Exit status:
  0 — all references resolve cleanly, the reading map is complete and
      no reserved number is claimed twice or missing from the table
  1 — one or more stale or invalid references found, an ADR the
      reading map does not name, a new line anchor, a baseline
      entry whose anchor is gone, or a reserved-number error
  2 — ADR directory missing or unreadable

Scope: ADR-to-ADR references, the reading map's coverage of the ADR
set, and the numbers ADR bodies reserve. Other references from
CLAUDE.md, STATUS.md or other project docs are out of scope; if they
develop drift problems, extend this tool rather than adding a second.
"""

import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ADR_DIR = ROOT / "docs" / "adr"
INDEX_PATH = ADR_DIR / "INDEX.md"
CLAUDE_MD = ROOT / "CLAUDE.md"
READING_MAP_HEADING = "## Required Reading by Subsystem"
LINE_ANCHOR_BASELINE = ROOT / "tools" / "check-adrs-line-anchors-baseline.txt"
# A markdown link target that ends in a line anchor: `(path#L12)`,
# `(path#L12-L40)`.
LINE_ANCHOR_RE = re.compile(r"\]\(([^)\s]*#L\d+(?:-L?\d+)?)\)")

RESERVED_TABLE = ROOT / ".claude" / "rules" / "syscalls.md"
RESERVED_HEADING = "## Numbers an ADR has reserved"
SYSCALL, AUDIT_KIND, SYSTEM_CAP = "syscall", "audit kind", "system capability"
# Each space: the file whose list is the code's, how to read the numbers
# the code assigns out of it (`assigned_numbers`), and, where the space
# has retired numbers, how to read those (`retired_numbers`). Only
# syscalls have any: the list is the `RETIRED` constant the ABI crate's
# own test of the number space reads.
SPACES = {
    SYSCALL: (
        ROOT / "cambios-abi" / "src" / "lib.rs",
        re.compile(r"^pub enum SyscallNumber \{$(.*?)^\}$", re.MULTILINE | re.DOTALL),
        re.compile(r"^\s+[A-Z]\w*\s*=\s*(\d+),", re.MULTILINE),
        re.compile(r"^\s*const RETIRED: &\[u64\] = &\[([0-9,\s]*)\];", re.MULTILINE),
    ),
    AUDIT_KIND: (
        ROOT / "cambios-abi" / "src" / "audit.rs",
        None,
        re.compile(r"^\s+[A-Z]\w*\s*=\s*(\d+)\s*=>\s*\"", re.MULTILINE),
        None,
    ),
    SYSTEM_CAP: (
        ROOT / "cambios-manifest" / "src" / "lib.rs",
        re.compile(r"^pub mod system_caps \{$(.*?)^\}$", re.MULTILINE | re.DOTALL),
        re.compile(r"^\s+pub const [A-Z][A-Z0-9_]*: u32\s*=\s*(\d+);", re.MULTILINE),
        None,
    ),
}
# The shapes in which an ADR states a number. A syscall is a CamelCase
# name, so an upper-case constant (`MAX_PROCESSES = 65536`) is not one;
# an audit-kind row (`Name = 24 => "a.b"`) is not one either.
SYSCALL_CLAIM_RE = re.compile(
    r"\b([A-Z][a-z0-9]+(?:[A-Z][a-z0-9]*)*)`?\s*=\s*(\d+)\b(?!\s*=>)")
AUDIT_ROW_CLAIM_RE = re.compile(r"\b[A-Z]\w*\s*=\s*(\d+)\s*=>\s*\"([a-z0-9_.]+)\"")
AUDIT_PROSE_CLAIM_RE = re.compile(
    r"`([a-z0-9_]+(?:\.[a-z0-9_]+)+)`\s*(?:is audit kind|\((?:audit )?kind)\s+(\d+)\b")
SYSTEM_CAP_CLAIM_RE = re.compile(r"\bsystem_caps::([A-Z][A-Z0-9_]*)`?\s*=\s*(\d+)\b")
RESERVED_ROW_RE = re.compile(r"^\|\s*([^|]*?)\s*\|\s*(\d+)\s*\|\s*`([^`]+)`[^|]*\|", re.MULTILINE)

ADR_FILE_RE = re.compile(r"^(\d{3})-.*\.md$")
REF_RE = re.compile(r"ADR-(\d{3})")
TITLE_RE = re.compile(r"^#\s+ADR-\d{3}[:\s]+(.+)$", re.MULTILINE)
STATUS_RE = re.compile(r"^-\s*\*\*Status:\*\*\s*(.+)$", re.MULTILINE)
DATE_RE = re.compile(r"^-\s*\*\*Date:\*\*\s*(.+)$", re.MULTILINE)


def scan():
    """Scan ADR files; return list of record dicts ordered by filename."""
    adrs = []
    for path in sorted(ADR_DIR.glob("*.md")):
        if path.name == "INDEX.md":
            continue
        m = ADR_FILE_RE.match(path.name)
        if not m:
            continue
        num = m.group(1)
        text = path.read_text(encoding="utf-8")
        title_m = TITLE_RE.search(text)
        status_m = STATUS_RE.search(text)
        date_m = DATE_RE.search(text)
        adrs.append({
            "num": num,
            "path": path,
            "text": text,
            "title": title_m.group(1).strip() if title_m else "(no title)",
            "status": status_m.group(1).strip() if status_m else "(unknown)",
            "date": date_m.group(1).strip() if date_m else "",
        })
    return adrs


def check_refs(adrs):
    """Flag stale references. Returns list of error strings."""
    errors = []
    by_num = {}
    for a in adrs:
        by_num.setdefault(a["num"], []).append(a)

    for a in adrs:
        seen = set()
        for ref_num in REF_RE.findall(a["text"]):
            if ref_num == a["num"] or ref_num in seen:
                continue
            seen.add(ref_num)
            if ref_num not in by_num:
                errors.append(
                    f"{a['path'].name}: references ADR-{ref_num} — "
                    f"no such ADR exists"
                )
                continue
            for target in by_num[ref_num]:
                if target["status"].lower().startswith("superseded"):
                    errors.append(
                        f"{a['path'].name}: references ADR-{ref_num} — "
                        f"target is {target['status']}"
                    )

    for num, entries in by_num.items():
        if len(entries) > 1:
            names = ", ".join(e["path"].name for e in entries)
            errors.append(f"duplicate ADR-{num}: {names}")

    return errors


def reading_map_section(claude_md_text):
    """Return the text of the reading-map section (its heading up to the
    next `## ` heading), or None when the heading is absent."""
    start = claude_md_text.find("\n" + READING_MAP_HEADING + "\n")
    if start < 0:
        return None
    body_start = start + len(READING_MAP_HEADING) + 2
    end = claude_md_text.find("\n## ", body_start)
    return claude_md_text[body_start:] if end < 0 else claude_md_text[body_start:end]


def check_reading_map(adrs, claude_md_text):
    """Flag every ADR, other than a Superseded or Stale one, that the
    reading map does not name. Pure: returns a list of error strings."""
    section = reading_map_section(claude_md_text)
    if section is None:
        return [f"CLAUDE.md: no '{READING_MAP_HEADING}' section; "
                f"the reading-map check cannot run"]
    named = set(REF_RE.findall(section))
    errors = []
    for a in adrs:
        status = a["status"].lower()
        if status.startswith("superseded") or status.startswith("stale"):
            continue
        if a["num"] not in named:
            errors.append(
                f"CLAUDE.md {READING_MAP_HEADING[3:]}: ADR-{a['num']} "
                f"({a['path'].name}) is not named; add it to the row for "
                f"its subsystem, or to the list below the table"
            )
    return errors


def parse_line_anchor_baseline(text):
    """Baseline lines are `<adr file name> <link target>`; `#` comments
    and blank lines are skipped. A link an ADR carries twice is listed
    twice."""
    entries = Counter()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        name, _, target = line.partition(" ")
        entries[(name, target.strip())] += 1
    return entries


def check_line_anchors(adrs, baseline):
    """Flag a line-anchored link the baseline does not list, and a
    baseline entry no ADR carries any more. Returns error strings."""
    found = Counter()
    for a in adrs:
        for target in LINE_ANCHOR_RE.findall(a["text"]):
            found[(a["path"].name, target)] += 1
    errors = []
    for (name, target), n in sorted(found.items()):
        if n > baseline.get((name, target), 0):
            errors.append(
                f"{name} links to a line number ({target}): the line moves when "
                f"the file is edited. Name the symbol and link the file"
            )
    for (name, target), n in sorted(baseline.items()):
        if n > found.get((name, target), 0):
            errors.append(
                f"{LINE_ANCHOR_BASELINE.name} lists `{name} {target}`, which "
                f"{name} no longer carries: delete the line"
            )
    return errors


def assigned_numbers(space, source_text):
    """The numbers the code assigns in `space`, read from the text of
    that space's source file, or None when the list is not found."""
    _, block_re, number_re, _ = SPACES[space]
    if block_re is not None:
        block = block_re.search(source_text)
        if block is None:
            return None
        source_text = block.group(1)
    numbers = frozenset(int(n) for n in number_re.findall(source_text))
    return numbers or None


def retired_numbers(space, source_text):
    """The numbers the code has retired in `space`: an empty set for a
    space that keeps no such list, None when the list is not found."""
    retired_re = SPACES[space][3]
    if retired_re is None:
        return frozenset()
    found = retired_re.search(source_text)
    if found is None:
        return None
    return frozenset(int(n) for n in re.findall(r"\d+", found.group(1)))


def adr_body(text):
    """An ADR up to its `## Divergence` heading. The appendix keeps the
    wording the body replaced, which includes numbers given up."""
    cut = text.find("\n## Divergence")
    return text if cut < 0 else text[:cut]


def reservation_claims(adrs, taken):
    """Every number an ADR body states that the code has not taken
    (`taken[space]`: the numbers assigned or retired), as a set of
    (space, number, name, ADR file name). A number below the code's
    highest that the code skipped is read the same as one above it, so
    reservations may reach the code out of order."""
    claims = set()
    for a in adrs:
        body = adr_body(a["text"])
        stated = [(SYSCALL, int(n), name) for name, n in SYSCALL_CLAIM_RE.findall(body)]
        stated += [(AUDIT_KIND, int(n), name) for n, name in AUDIT_ROW_CLAIM_RE.findall(body)]
        stated += [(AUDIT_KIND, int(n), name) for name, n in AUDIT_PROSE_CLAIM_RE.findall(body)]
        stated += [(SYSTEM_CAP, int(n), name) for name, n in SYSTEM_CAP_CLAIM_RE.findall(body)]
        for space, number, name in stated:
            if number not in taken[space]:
                claims.add((space, number, name, a["path"].name))
    return claims


def parse_reserved_table(rules_text):
    """Rows of the reserved-number table as (space, number, name), or None
    when its heading is absent. A row whose first cell names no known
    space has space None."""
    start = rules_text.find("\n" + RESERVED_HEADING + "\n")
    if start < 0:
        return None
    body_start = start + len(RESERVED_HEADING) + 2
    end = rules_text.find("\n## ", body_start)
    section = rules_text[body_start:] if end < 0 else rules_text[body_start:end]
    rows = []
    for cell, number, name in RESERVED_ROW_RE.findall(section):
        space = next((s for s in SPACES if cell.lower().startswith(s)), None)
        rows.append((space, int(number), name))
    return rows


def check_reservations(claims, rows, taken):
    """Flag a number two ADR bodies give to different names, a name with
    two numbers, a claim the table does not list, and a table row that is
    unknown, repeated, unclaimed or for a number the code has taken
    (`taken[space]`: assigned or retired). Pure: returns a list of error
    strings."""
    table = f"{RESERVED_TABLE.relative_to(ROOT)} § {RESERVED_HEADING[3:]}"
    errors = []

    def files(space, number, name):
        return ", ".join(sorted(f for s, n, m, f in claims if (s, n, m) == (space, number, name)))

    by_number, by_name = {}, {}
    for space, number, name, _ in claims:
        by_number.setdefault((space, number), set()).add(name)
        by_name.setdefault((space, name), set()).add(number)
    for (space, number), names in sorted(by_number.items()):
        if len(names) > 1:
            who = "; ".join(f"`{m}` in {files(space, number, m)}" for m in sorted(names))
            errors.append(
                f"{space} {number} is reserved for {len(names)} names: {who}. "
                f"One of them takes the next number free in both the code and {table}"
            )
    for (space, name), numbers in sorted(by_name.items()):
        if len(numbers) > 1:
            who = "; ".join(f"{n} in {files(space, n, name)}" for n in sorted(numbers))
            errors.append(f"{space} `{name}` is given {len(numbers)} numbers: {who}")

    listed = Counter(rows)
    for (space, number, name), n in sorted(listed.items(), key=str):
        if space is None:
            errors.append(
                f"{table}: the row for {number} `{name}` names no known space "
                f"(its first cell starts with one of: {', '.join(SPACES)})"
            )
            continue
        if n > 1:
            errors.append(f"{table}: {space} {number} `{name}` is listed {n} times")
        if number in taken[space]:
            errors.append(
                f"{table} lists {space} {number} `{name}`, and the code has "
                f"taken {space} {number}: remove the row if the code now "
                f"assigns it, renumber the reservation if the code gave {number} "
                f"to something else or retired it"
            )
        elif not files(space, number, name):
            errors.append(
                f"{table} lists {space} {number} `{name}`, which no ADR body "
                f"states: correct the row or remove it"
            )
    taken = Counter((space, number) for space, number, _ in listed if space is not None)
    for (space, number), n in sorted(taken.items()):
        if n > 1:
            errors.append(f"{table}: {space} {number} has {n} rows with different names")
    for space, number, name in sorted({c[:3] for c in claims}):
        if (space, number, name) not in listed:
            errors.append(
                f"{files(space, number, name)} reserves {space} {number} for "
                f"`{name}`, and {table} has no such row: add it in the same change"
            )
    return errors


def regenerate_index(adrs):
    """Rewrite docs/adr/INDEX.md from scanned metadata."""
    lines = [
        "<!--",
        "auto-generated by tools/check-adrs.py — do not edit by hand.",
        "run `make check-adrs` to regenerate.",
        "-->",
        "",
        "# ADR Index",
        "",
        "Canonical list of architecture decision records. Auto-generated "
        "from each ADR's header; run `make check-adrs` to refresh. "
        "Individual ADR files remain the source of truth for their "
        "decisions — this file is a directory, not a substitute.",
        "",
        "| # | Title | Status | Date |",
        "|---|---|---|---|",
    ]
    for a in adrs:
        title_link = f"[{a['title']}]({a['path'].name})"
        lines.append(
            f"| {a['num']} | {title_link} | {a['status']} | {a['date']} |"
        )
    lines.append("")
    INDEX_PATH.write_text("\n".join(lines), encoding="utf-8")


def reserved_number_errors(adrs):
    """Read the three code lists and the table, then run
    `check_reservations`. Anything unreadable or not found is an error,
    not a pass: the check has nothing to compare against."""
    cannot = "the reserved-number check cannot run"
    taken = {}
    for space, (path, _, _, _) in SPACES.items():
        try:
            source = path.read_text(encoding="utf-8")
        except OSError as e:
            return [f"{path.relative_to(ROOT)} unreadable ({e}); {cannot}"]
        assigned = assigned_numbers(space, source)
        if assigned is None:
            return [f"{path.relative_to(ROOT)}: no {space} list found; {cannot}"]
        retired = retired_numbers(space, source)
        if retired is None:
            return [f"{path.relative_to(ROOT)}: no list of retired {space} "
                    f"numbers found; {cannot}"]
        taken[space] = assigned | retired
    try:
        rows = parse_reserved_table(RESERVED_TABLE.read_text(encoding="utf-8"))
    except OSError as e:
        return [f"{RESERVED_TABLE.relative_to(ROOT)} unreadable ({e}); {cannot}"]
    if rows is None:
        return [f"{RESERVED_TABLE.relative_to(ROOT)}: no '{RESERVED_HEADING}' "
                f"section; {cannot}"]
    return check_reservations(reservation_claims(adrs, taken), rows, taken)


def main():
    if not ADR_DIR.is_dir():
        print(f"ADR directory not found: {ADR_DIR}", file=sys.stderr)
        return 2
    adrs = scan()
    errors = check_refs(adrs)
    try:
        claude_md_text = CLAUDE_MD.read_text(encoding="utf-8")
    except OSError as e:
        errors.append(f"CLAUDE.md unreadable ({e}); the reading-map check cannot run")
    else:
        errors.extend(check_reading_map(adrs, claude_md_text))
    try:
        baseline_text = LINE_ANCHOR_BASELINE.read_text(encoding="utf-8")
    except OSError as e:
        errors.append(
            f"{LINE_ANCHOR_BASELINE.name} unreadable ({e}); the line-anchor check cannot run"
        )
    else:
        errors.extend(check_line_anchors(adrs, parse_line_anchor_baseline(baseline_text)))
    errors.extend(reserved_number_errors(adrs))
    regenerate_index(adrs)
    if errors:
        print(f"ADR check found {len(errors)} issue(s):", file=sys.stderr)
        for err in errors:
            print(f"  {err}", file=sys.stderr)
        print(f"(index regenerated anyway: {INDEX_PATH.relative_to(ROOT)})",
              file=sys.stderr)
        return 1
    print(f"ADR check OK: {len(adrs)} ADRs scanned")
    print(f"index regenerated: {INDEX_PATH.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
