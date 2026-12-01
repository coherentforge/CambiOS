# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors
"""
Which commits the Staged-files check treats as agent-authored, as far
as a commit message can say.

A commit is treated as agent-authored when it carries a
`Co-Authored-By:` trailer, whatever the trailer names. CONTRIBUTING.md
requires that trailer of every commit an agent wrote or co-wrote, so
keying on the trailer covers every agent that follows the contract. A
person's co-authored commit pays one short file list.

The rule matched a list of agent names until 2026-12-01. A name the
list did not know skipped the check that catches file sweeps, and no
registry of agent names exists to derive the list from, so the list
could only fail open. A cross-model review found the gap from the
outside: its own name was not on the list.

The pattern can only see a trailer that is there; nothing can require
the trailer of a commit that omits it.

Two other gates are Claude-only on purpose and do not import this:
the commit-msg preflight gate (check-preflight-discipline.py) and the
pre-push edit-window gate (check-edit-window.py). Both read state that
Claude Code's own hooks write: the preflight state keyed by the
conversation's id, and the edit log the PostToolUse hook appends.
Another agent writes neither, so on a clone where a Claude session has
run, the edit-window gate would refuse every file another agent
committed rather than check it.
"""

import re

CO_AUTHOR_TRAILER_RE = re.compile(
    r"^Co-Authored-By:\s*\S",
    re.IGNORECASE | re.MULTILINE,
)


def is_agent_authored(message):
    return bool(CO_AUTHOR_TRAILER_RE.search(message))
