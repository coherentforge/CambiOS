# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors
"""The id that keys a Claude conversation's hook state.

tools/claude-preflight.py, tools/log-claude-edit.py and
tools/check-preflight-discipline.py name their per-session files by
this id, so all three must agree on one rule; this module is that rule.

Claude Code sets CLAUDE_CODE_SESSION_ID in every process a
conversation starts, its Bash commands and its hooks alike, and a new
conversation (or /clear) gets a new id. It comes first. A commit run
outside the conversation, in the maintainer's terminal, has no such
variable, so the command names the conversation itself:

    CLAUDE_PREFLIGHT_SESSION=<id> git commit -s -F <message-file>

CLAUDE_PREFLIGHT_SESSION used to be the only source. Assigned once per
shell and inherited by every conversation an editor then started, one
id outlived many conversations, and the dirty-file snapshot taken at
its first preflight went stale: a single id ran from 2026-11-23 to
2026-11-29 with an empty snapshot, so the commit gate could not fire.
That is why the variable counts only where CLAUDE_CODE_SESSION_ID is
absent.
"""
from typing import Mapping


def session_id(env: Mapping[str, str]) -> str | None:
    """The conversation id named by `env`, or None when there is none."""
    return env.get("CLAUDE_CODE_SESSION_ID") or env.get("CLAUDE_PREFLIGHT_SESSION") or None
