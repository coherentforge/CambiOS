#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca
"""
Pre-push gate: reject pushes containing Claude-authored commits whose
modified files were never observed in a Claude session's edit log.

Plan item (b) from ~/.claude/plans/threat-model-implementation.md.
Defense-in-depth on top of (a) sticky preflight (commit `e8957e2`):
(a) catches sweeps at commit time, (b) catches anything that slipped
through (a) — including bypass-via-`--no-verify` — at push time,
before the bad attribution leaves the local clone.

# How it works

Git invokes a pre-push hook with the line(s) of "<local_ref>
<local_oid> <remote_ref> <remote_oid>" on stdin. For each push
range, this script:

  1. Lists the commits being pushed (`git rev-list <remote>..<local>
     --not --remotes=origin --remotes=<destination>`: commits neither
     origin nor the destination has yet; see `trusted_remotes`).
  2. For each commit with a `Co-Authored-By: Claude` trailer:
     a. Pulls the modified file list (`git diff-tree --no-commit-id
        --name-only -r <commit>`).
     b. Loads the union of every recorded edit log under
        `claude-edit-log/*.jsonl` in the git directory every worktree
        of the repository shares (`git rev-parse --git-common-dir`:
        `.git/` in the main clone). A linked worktree's own `.git` is
        a file, so a log path built from the checkout root found no
        log there and the gate passed every push from a worktree.
     c. Rejects if any committed file is not in the union and is
        not accepted below (a recorded deletion, a derived lockfile,
        a published change).
        That file was never observed being edited by Claude in any
        session, so the commit is most likely sweeping a parallel
        session's hunks.

# Deletions

A file the commit deletes is a changed path like any other, and
Edit, Write and NotebookEdit cannot delete, so a file no session
ever edited had no way into the log: the removal of
`src/syscalls/userspace.rs` was refused for it (2026-12-15).
`tools/claude-rm.py` (`make claude-rm FILE=<path>`) is the deletion
the log sees. It runs `git rm` and writes a `deleted` record for
each file, beside the hook's `file` records.

A `deleted` record covers a deletion only (`logged_deletion`): the
path passes when the commit deletes it (`git diff-tree
--diff-filter=D`, no rename detection) and some session recorded
deleting it. A commit that changes the path, or deletes it and
writes it back, still needs a `file` record. A `file` record covers
any change, a deletion included, as it did before.

A deletion made with `git rm` has no record and is refused. That
includes one a session swept in from the maintainer's own working
tree, which is the case the rule is strict for.

# Derived lockfiles

Cargo regenerates a `Cargo.lock` when an edit to its `Cargo.toml`
changes the dependency graph; no Edit/Write touches the lockfile,
so the edit log never sees it (f2a9991, 2026-11-22). A `Cargo.lock`
missing from the log is accepted as derived only when all of:

  1. its sibling `Cargo.toml` changed in the same commit, and that
     manifest is in the edit log;
  2. every changed line is a path-package line: `[[package]]`,
     `name = "…"`, `version = "…"`, `dependencies = [`, a `"…"`
     entry, `]`, or blank. A `source =` / `checksum =` line is a
     new or changed registry or git dependency: a supply-chain
     change, which a human reviews (the gate refuses it);
  3. cargo's header (the two `#` lines and `version = N`) appears
     only in a lockfile the commit creates.

Each acceptance prints a NOTICE naming the lockfile and its
manifest. The rule is `derived_lockfile`, a pure function; host
tests are `tools/test_check_edit_window.py` (`make test-tools`).

# Published changes

A rebase or a cherry-pick writes new commits whose changes are
already published; the edit log may never have seen those files
by their repository path (a scratch copy, a patch, an edit logged
before the log recorded worktree files by repository path). A
file missing from the log is accepted when a commit origin or the
destination remote already has, outside the history being pushed,
changed it the same way: the `git patch-id --verbatim` of that
commit's diff of the file equals this commit's (2026-11-29, the
PR #10 rebase). The comparison is per file, so a neighbouring
change upstream in another file does not matter; the patch-id
ignores line numbers, so an upstream change elsewhere in the same
file does not either. Any extra or altered hunk, whitespace
included, and any conflict resolution give a different id. A
binary change has no text diff and is never accepted this way.

Only origin and the remote being pushed to count
(`trusted_remotes`), never another remote: a change that exists
only on the sandbox exchange is the sandboxed agent's work, and
bringing it to origin stays a decision the gate refuses to make.
Each acceptance prints a NOTICE naming the published commit and its
ref. This extends the rule in `commits_in_range` (a commit origin or
the destination already has is not checked again) to a rewritten
copy of such a commit; it does not help a file's first publication,
which still needs the log.

The "union of all sessions" check is intentionally loose: it
accepts a commit whose files were touched by *some* Claude
session, not necessarily *this* session. The single-session check
already happens at commit time via (a) sticky preflight, so by
the time we reach here the commit-to-session correspondence has
been verified once. The pre-push gate is the catch-anything
backstop.

# A remote tip this clone does not have

When someone else has pushed since the last fetch, the remote oid git
hands the hook names a commit this clone lacks, and `<remote>..<local>`
cannot be walked: `git rev-list` exits 128. Until 2026-12-15 that
reached the person pushing as a Python traceback. The gate now says
what happened and inspects what it would for a new branch: every
commit being pushed that no trusted remote has. That is the range and
possibly more, so nothing goes unchecked. Git then refuses the push
itself unless it is forced, and after a fetch the ordinary range
applies.

# Gradual rollout

If no edit logs exist (no session id ever reached the writer, see
tools/claude_session.py, or the PostToolUse hook isn't installed
yet), this gate emits a
single NOTICE and exits 0. That keeps Jason's manual pushes and
pre-adoption Claude sessions unblocked. Once adoption is
universal, tighten the no-log branch to a hard error.

# Bypass

`git push --no-verify` (discouraged; the gate is meant to be
tripped, not silenced).

# Why a separate script + hook (not folded into commit-msg)

A pre-push gate fires *after* commits exist locally — so it
catches commits that bypassed the commit-msg phase via
`--no-verify`. A commit-msg gate cannot catch its own bypass;
a pre-push gate can. Together (a) and (b) form a defense in
depth where bypassing one still leaves the other in place.
"""
import json
import os
import posixpath
import re
import subprocess
import sys
from pathlib import Path


# A changed line a derived lockfile may contain: package bookkeeping for
# path dependencies only (no `source =` / `checksum =`). Matched against
# the line with its leading +/- removed.
LOCK_PACKAGE_LINE = re.compile(
    r'^(\[\[package\]\]|name = "[^"]+"|version = "[^"]+"'
    r'|dependencies = \[| "[^"]+",?|\]|)$'
)
# Cargo's lockfile header, accepted only in a newly created lockfile.
LOCK_HEADER_COMMENTS = (
    "# This file is automatically @generated by Cargo.",
    "# It is not intended for manual editing.",
)
LOCK_FORMAT_LINE = re.compile(r"^version = [0-9]+$")


def derived_lockfile(
    path: str,
    commit_changed: set[str],
    edit_union: set[str],
    diff_lines: list[str],
    created: bool,
) -> bool:
    """Whether `path` is a lockfile Cargo regenerated from an edit the
    log recorded (see "Derived lockfiles" above). Pure: the caller
    supplies the commit's changed files, the edit log union, the
    lockfile's changed lines (each starting with `+` or `-`, no
    `+++`/`---` headers) and whether the commit creates the file.
    Fails closed: anything not positively matched is not derived."""
    if posixpath.basename(path) != "Cargo.lock":
        return False
    manifest = posixpath.join(posixpath.dirname(path), "Cargo.toml")
    if manifest not in commit_changed or manifest not in edit_union:
        return False
    if not diff_lines:
        return False  # listed but no content change (mode only): review it
    for line in diff_lines:
        sign, body = line[:1], line[1:]
        if sign not in ("+", "-"):
            return False
        if LOCK_PACKAGE_LINE.match(body):
            continue
        if created and sign == "+" and (
            body in LOCK_HEADER_COMMENTS or LOCK_FORMAT_LINE.match(body)
        ):
            continue
        return False
    return True


def lockfile_diff(commit: str, path: str) -> tuple[list[str], bool]:
    """The changed lines of `path` in `commit` (zero context) and
    whether the commit creates it."""
    out = subprocess.check_output(
        ["git", "show", "--format=", "--unified=0", "--no-color", commit, "--", path],
        text=True,
    )
    lines = [
        l for l in out.splitlines()
        if l[:1] in ("+", "-") and not l.startswith(("+++", "---"))
    ]
    created = bool(
        subprocess.check_output(
            ["git", "diff-tree", "--no-commit-id", "--name-only", "-r",
             "--diff-filter=A", commit, "--", path],
            text=True,
        ).strip()
    )
    return lines, created


# Sentinel oids git uses for "branch creation" (no remote yet) and
# "branch deletion" (no local). On creation we have no remote_oid
# baseline; fall back to inspecting the full new branch range.
ZERO_OID = "0" * 40

# The shared repository every clone pushes to. Its history counts as
# published whatever the push's destination. A clone that names it
# otherwise gets the stricter rule, the destination alone.
CANONICAL_REMOTE = "origin"


def trusted_remotes(remote: str | None) -> list[str]:
    """The remotes whose tracking refs count as published for a push to
    `remote`: the canonical remote and the destination (a path or URL
    matches no tracking ref, so it adds nothing). Another remote's
    history does not count: commits that
    exist only on the sandbox exchange (refs/remotes/sandbox/*, fetched
    from the agent) are checked when they are pushed to origin. A push
    by path or URL, as tools/sandbox pushes main to the exchange, names
    no remote, so origin alone counts and main is not checked again."""
    names = [CANONICAL_REMOTE]
    if remote and remote != CANONICAL_REMOTE:
        names.append(remote)
    return names


def remote_args(remotes: list[str]) -> list[str]:
    """`--remotes=<name>` for each name: that remote's tracking refs."""
    return [f"--remotes={name}" for name in remotes]


def file_change_id(commit: str, path: str) -> str | None:
    """The patch-id of `commit`'s change to `path`, whitespace kept, so
    a whitespace-only difference is a different change. None when
    there is no text diff to compare: a binary change, a merge, or
    `path` untouched."""
    numstat = subprocess.check_output(
        ["git", "diff-tree", "--no-commit-id", "--root", "-r", "--numstat",
         commit, "--", path],
        text=True,
    )
    if not numstat.strip() or numstat.startswith("-\t-\t"):
        return None
    diff = subprocess.check_output(
        ["git", "diff-tree", "--no-commit-id", "--root", "-p", commit, "--", path]
    )
    out = subprocess.run(
        ["git", "patch-id", "--verbatim"], input=diff, capture_output=True, check=True
    ).stdout.decode()
    return out.split()[0] if out.strip() else None


def published_change(commit: str, local_oid: str, path: str,
                     remotes: list[str]) -> str | None:
    """A commit one of `remotes` already has, outside the history being
    pushed, whose change to `path` is `commit`'s: `commit` is that
    change rebased or cherry-picked. See "Published changes" above."""
    change = file_change_id(commit, path)
    if change is None:
        return None
    candidates = subprocess.check_output(
        ["git", "rev-list", "--no-merges", *remote_args(remotes), "--not",
         local_oid, "--", path],
        text=True,
    ).split()
    for candidate in candidates:
        if file_change_id(candidate, path) == change:
            return candidate
    return None


def ref_holding(commit: str, remotes: list[str]) -> str:
    """The first branch of one of `remotes` that contains `commit`;
    `<remote>/HEAD` is skipped, since its short name is the bare remote."""
    refs = subprocess.check_output(
        ["git", "for-each-ref", "--contains", commit, "--format=%(refname)",
         *(f"refs/remotes/{name}/" for name in remotes)],
        text=True,
    ).split()
    for ref in refs:
        if not ref.endswith("/HEAD"):
            return ref.removeprefix("refs/remotes/")
    return ", ".join(remotes)


def edit_log_dir() -> Path:
    """`claude-edit-log/` in the git directory every worktree of this
    repository shares. tools/log-claude-edit.py writes to the same
    place, so a push from any worktree reads every session's log."""
    common = subprocess.check_output(
        ["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
        text=True,
    ).strip()
    return Path(common) / "claude-edit-log"


def load_edit_log(log_dir: Path) -> tuple[set[str], set[str]]:
    """The repo-relative paths recorded across ALL `<log_dir>/*.jsonl`
    files, as two sets: paths a session edited (`file` records, from
    tools/log-claude-edit.py) and paths a session deleted (`deleted`
    records, from tools/claude-rm.py). A record is one or the other;
    the sets are kept apart because a deletion record does not cover
    an edit (see "Deletions" above). Robust against malformed lines
    (skip and continue)."""
    if not log_dir.is_dir():
        return set(), set()

    union: set[str] = set()
    deleted: set[str] = set()
    for path in log_dir.glob("*.jsonl"):
        try:
            with path.open("r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(rec, dict):
                        continue
                    file_path = rec.get("file")
                    if isinstance(file_path, str):
                        union.add(file_path)
                    deleted_path = rec.get("deleted")
                    if isinstance(deleted_path, str):
                        deleted.add(deleted_path)
        except OSError:
            continue
    return union, deleted


def logged_deletion(path: str, commit_deleted: set[str], deleted_union: set[str]) -> bool:
    """Whether `path` is a deletion the log recorded: the commit
    deletes it, and a session deleted it with tools/claude-rm.py.
    Pure. A deletion record for a path the commit changes or re-creates
    does not count (see "Deletions" above)."""
    return path in commit_deleted and path in deleted_union


def commit_deleted_files(commit: str) -> set[str]:
    """The paths `commit` deletes. Rename detection is off, as it is
    for `commit_files`: a renamed file's old path is a deletion."""
    out = subprocess.check_output(
        ["git", "diff-tree", "--no-commit-id", "--name-only", "-r",
         "--no-renames", "--diff-filter=D", commit],
        text=True,
    ).strip()
    return set(out.splitlines()) if out else set()


def commit_is_claude(commit: str) -> bool:
    msg = subprocess.check_output(
        ["git", "log", "-1", "--format=%B", commit], text=True
    )
    return "Co-Authored-By: Claude" in msg


def commit_files(commit: str) -> list[str]:
    out = subprocess.check_output(
        ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", commit],
        text=True,
    ).strip()
    return out.splitlines() if out else []


def commit_is_local(oid: str) -> bool:
    """Whether this clone has the commit `oid`."""
    return subprocess.run(
        ["git", "cat-file", "-e", f"{oid}^{{commit}}"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ).returncode == 0


def commits_in_range(local_oid: str, remote_oid: str, remotes: list[str]) -> list[str]:
    """Walk commits being pushed. On branch creation (remote == zero
    oid), inspect the entire new branch; on an update, the commits
    after the remote's tip. Either way, only commits not yet reachable
    from a tracking ref of `remotes` (`trusted_remotes`): a commit
    origin or the destination already has was published once, and
    checking it again only re-fires on history (a push to the sandbox
    exchange re-checked the batch already on origin/main, 2026-11-19).
    Until 2026-11-29 every remote counted, so a commit only the sandbox
    exchange had went unchecked when pushed to origin."""
    if remote_oid == ZERO_OID:
        rev_args = ["git", "rev-list", local_oid, "--not", *remote_args(remotes)]
    elif local_oid == ZERO_OID:
        # Branch deletion — nothing being pushed forward to inspect.
        return []
    elif not commit_is_local(remote_oid):
        # The remote's tip is a commit this clone lacks, so the range
        # cannot be walked. Inspect as for a new branch: a superset of
        # the range (module docstring, "A remote tip this clone does not
        # have").
        print(
            f"NOTICE: the remote's tip {remote_oid[:12]} is not in this clone: "
            "someone has pushed since the last fetch. Checking every commit "
            "being pushed that no trusted remote has. Git will refuse this "
            "push unless it is forced; `git fetch`, then rebase or merge.",
            file=sys.stderr,
        )
        rev_args = ["git", "rev-list", local_oid, "--not", *remote_args(remotes)]
    else:
        rev_args = ["git", "rev-list", f"{remote_oid}..{local_oid}", "--not",
                    *remote_args(remotes)]
    out = subprocess.check_output(rev_args, text=True).strip()
    return out.splitlines() if out else []


def main() -> int:
    log_dir = edit_log_dir()
    edit_union, deleted_union = load_edit_log(log_dir)
    # Git passes the pre-push hook the destination remote's name (or its
    # URL when the push names no remote, which matches no tracking ref).
    remote = sys.argv[1] if len(sys.argv) > 1 else None
    remotes = trusted_remotes(remote)

    # Read the pre-push protocol stdin: lines of
    #   <local_ref> <local_oid> <remote_ref> <remote_oid>
    push_lines = sys.stdin.read().splitlines()

    violations: list[tuple[str, str, list[str]]] = []
    derived: list[tuple[str, str]] = []
    published: list[tuple[str, str, str]] = []
    # Refused (commit, path) pairs where the commit deletes the path,
    # for the message's remedy.
    unrecorded_deletions: set[tuple[str, str]] = set()
    saw_any_claude_commit = False

    for line in push_lines:
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        local_ref, local_oid, _remote_ref, remote_oid = parts[:4]
        if local_oid == ZERO_OID:
            continue  # branch deletion — nothing to inspect

        for commit in commits_in_range(local_oid, remote_oid, remotes):
            try:
                if not commit_is_claude(commit):
                    continue
            except subprocess.CalledProcessError:
                continue
            saw_any_claude_commit = True

            try:
                files = commit_files(commit)
            except subprocess.CalledProcessError:
                continue

            changed = set(files)
            try:
                deleted_here = commit_deleted_files(commit)
            except subprocess.CalledProcessError:
                deleted_here = set()  # no answer: no path passes as a deletion
            missing = []
            for f in files:
                if f in edit_union:
                    continue
                if logged_deletion(f, deleted_here, deleted_union):
                    continue
                if posixpath.basename(f) == "Cargo.lock":
                    try:
                        diff_lines, created = lockfile_diff(commit, f)
                    except subprocess.CalledProcessError:
                        diff_lines, created = [], False
                    if derived_lockfile(f, changed, edit_union, diff_lines, created):
                        derived.append((commit, f))
                        continue
                try:
                    source = published_change(commit, local_oid, f, remotes)
                except subprocess.CalledProcessError:
                    source = None  # no answer: the file stays missing
                if source is not None:
                    published.append((commit, f, source))
                    continue
                missing.append(f)
                if f in deleted_here:
                    unrecorded_deletions.add((commit, f))
            if missing:
                violations.append((commit, local_ref, missing))

    if not saw_any_claude_commit:
        return 0  # nothing Claude-authored in this push

    if not edit_union and not deleted_union:
        # Claude commits being pushed but no edit log recorded — the
        # PostToolUse hook isn't installed yet, or no session id ever
        # reached it. Warn and pass.
        print(
            "NOTICE: pre-push edit-window check found Claude-authored",
            file=sys.stderr,
        )
        print(
            f"  commits but no {log_dir}/*.jsonl entries.",
            file=sys.stderr,
        )
        print(
            "  Configure the PostToolUse hook in .claude/settings.local.json",
            file=sys.stderr,
        )
        print(
            "  (tools/log-claude-edit.py) to enable this gate.",
            file=sys.stderr,
        )
        return 0

    for commit, f in derived:
        short = subprocess.check_output(
            ["git", "log", "-1", "--format=%h", commit], text=True
        ).strip()
        manifest = posixpath.join(posixpath.dirname(f), "Cargo.toml")
        print(
            f"NOTICE: {short}: accepted {f} as derived from {manifest} "
            "(path-package lines only; see check-edit-window.py "
            "\"Derived lockfiles\").",
            file=sys.stderr,
        )

    for commit, f, source in published:
        short, source_short = (
            subprocess.check_output(["git", "log", "-1", "--format=%h", c], text=True).strip()
            for c in (commit, source)
        )
        print(
            f"NOTICE: {short}: accepted {f}: the same change as {source_short}, "
            f"already on {ref_holding(source, remotes)} (see check-edit-window.py "
            "\"Published changes\").",
            file=sys.stderr,
        )

    if not violations:
        return 0

    print("ERROR: pre-push edit-window violation.", file=sys.stderr)
    print("", file=sys.stderr)
    print(
        "  These Claude-authored commits modify files that no Claude",
        file=sys.stderr,
    )
    print(
        "  session ever touched via Edit / Write / NotebookEdit, and",
        file=sys.stderr,
    )
    print(
        "  that no commit already on origin or the destination changes",
        file=sys.stderr,
    )
    print(
        "  the same way:",
        file=sys.stderr,
    )
    print("", file=sys.stderr)
    for commit, local_ref, missing in violations:
        subj = subprocess.check_output(
            ["git", "log", "-1", "--format=%h %s", commit], text=True
        ).strip()
        print(f"  {subj} (on {local_ref})", file=sys.stderr)
        for f in missing:
            note = " (deleted)" if (commit, f) in unrecorded_deletions else ""
            print(f"      {f}{note}", file=sys.stderr)
        print("", file=sys.stderr)
    if unrecorded_deletions:
        print(
            "  A file the commit deletes passes when a session deleted it",
            file=sys.stderr,
        )
        print(
            "  with `make claude-rm FILE=<path>` (tools/claude-rm.py), which",
            file=sys.stderr,
        )
        print(
            "  runs `git rm` and records the deletion. `git rm` alone records",
            file=sys.stderr,
        )
        print(
            "  nothing.",
            file=sys.stderr,
        )
        print("", file=sys.stderr)
    if any(posixpath.basename(f) == "Cargo.lock" for _, _, m in violations for f in m):
        print(
            "  A Cargo.lock passes only as derived: its sibling Cargo.toml",
            file=sys.stderr,
        )
        print(
            "  changed in the same commit and is in the edit log, and only",
            file=sys.stderr,
        )
        print(
            "  path-package lines changed. A `source =` / `checksum =` line",
            file=sys.stderr,
        )
        print(
            "  is a registry or git dependency change: review it by hand.",
            file=sys.stderr,
        )
        print("", file=sys.stderr)
    print(
        "  Likely cause: a parallel Claude session's uncommitted",
        file=sys.stderr,
    )
    print(
        "  hunks were swept into one of these commits. The local commit",
        file=sys.stderr,
    )
    print(
        "  is wrong; rewriting before push is far cheaper than rewriting",
        file=sys.stderr,
    )
    print("  after.", file=sys.stderr)
    print("", file=sys.stderr)
    print(
        "  To recover: `git rebase -i <base>`, drop or amend the offending",
        file=sys.stderr,
    )
    print(
        "  commit so its file list matches what your session actually",
        file=sys.stderr,
    )
    print(
        "  edited. Coordinate with the parallel session if needed.",
        file=sys.stderr,
    )
    print("", file=sys.stderr)
    print(
        "  The other cause: the file reached the commit by a path the log",
        file=sys.stderr,
    )
    print(
        "  never sees (a script, a copy, a patch). That is a human's call,",
        file=sys.stderr,
    )
    print(
        "  not a reason to re-touch the file to create a log entry.",
        file=sys.stderr,
    )
    print("", file=sys.stderr)
    print(
        "  Bypass: `git push --no-verify` (discouraged).",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
