# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2024-2026 Jason Ricca and CambiOS contributors
"""Host tests for tools/check-tracked-keys.py: no commit carries a
bootstrap key (identity.md § The Bootstrap Principal).

The cases: a generator output caught by name wherever it sits, a key file
caught by its magic under any name, ordinary files and short files left
alone, and the real tree, which must hold none. Run with
`make test-tools`. Stdlib only.
"""
import importlib.util
import subprocess
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("check_tracked_keys", _HERE / "check-tracked-keys.py")
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)


class Offenders(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def put(self, rel, data):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return rel

    def test_generator_outputs_are_caught_by_name(self):
        paths = [
            self.put("bootstrap_pubkey.bin", b"CKEY" + bytes(36)),
            self.put("bootstrap_signing_seed.bin", bytes(32)),
            self.put("user/key-store-service/dev_piv_secret.bin", b"DPIV" + bytes(164)),
            self.put("tools/gen-bootstrap-key/.dev-seed.bin", bytes(32)),
            self.put("dev_slot_9c_seed.bin", bytes(32)),
        ]
        found = [p for p, _ in gate.find_offenders(self.root, paths)]
        self.assertEqual(found, paths)

    def test_key_files_are_caught_by_magic_under_any_name(self):
        paths = [
            self.put("keys/root.key", b"CKEY\x01\x00\xf6\x81" + bytes(32)),
            self.put("fixtures/bundle", b"DPIV\x01" + bytes(163)),
        ]
        reasons = [why for _, why in gate.find_offenders(self.root, paths)]
        self.assertEqual(reasons, [gate.MAGICS[b"CKEY"], gate.MAGICS[b"DPIV"]])

    def test_ordinary_short_and_missing_files_pass(self):
        paths = [
            self.put("src/main.rs", b"// CKEY appears later in this file\n"),
            self.put("empty", b""),
            self.put("three", b"CKE"),
            "deleted-from-the-working-tree.bin",
        ]
        self.assertEqual(gate.find_offenders(self.root, paths), [])


class RealTree(unittest.TestCase):
    def test_the_tree_tracks_no_key(self):
        root = Path(
            subprocess.run(
                ["git", "rev-parse", "--show-toplevel"],
                cwd=_HERE, check=True, capture_output=True, text=True,
            ).stdout.strip()
        )
        self.assertEqual(gate.find_offenders(root, gate.tracked_paths(root)), [])


if __name__ == "__main__":
    unittest.main()
