"""验证验收门禁不会因缺失、陈旧或重复记录而误报通过。"""

import json
from pathlib import Path
import tempfile
import unittest

from scripts.check_acceptance import REQUIREMENTS, evaluate, load_requirements, main, read_json


REVISION = "a" * 40


class AcceptanceTest(unittest.TestCase):

    def setUp(self):
        self.required = {"TCP": "isolated-integration", "P2P": "two-independent-networks"}
        self.empty = {"schema": 1, "revision": REVISION, "results": []}

    def result(self, gate, **changes):
        """生成独立的合成验收记录，不代表实际产品验证。"""
        return {"id": gate, "status": "pass", "revision": REVISION,
                "environment": self.required[gate], "notes": "synthetic unit test",
                "tested_at": "2026-12-03T12:00:00Z",
                "evidence": "https://example.org/synthetic/1", **changes}

    def test_repository_matrix(self):
        required = load_requirements(REQUIREMENTS)
        self.assertEqual(set(required), {
            "BUILD", "DEVICE", "ADMIN", "TCP", "UDP", "P2P", "RELAY", "WEB",
            "CERT", "ACCESS", "CLIENT", "OBSERVE", "RESTORE", "SOAK",
            "MESH_ENROLL", "MESH_BOOT", "MESH_DIRECT", "MESH_RELAY",
            "MESH_REVOKE", "MESH_SOAK",
        })
        self.assertEqual(required["CERT"], "authorized-domain")
        self.assertEqual(required["RELAY"], "two-independent-networks")

    def test_mesh_evidence_needs_exact_candidate_artifacts(self):
        gate = "MESH_RELAY"
        self.required[gate] = "two-independent-networks"
        manifest = {"server": "1" * 64, "windows_installer": "2" * 64, "linux_package": "3" * 64}
        valid = dict(self.empty, artifacts=manifest,
                     results=[self.result(gate, artifacts=manifest)])
        self.assertNotIn(gate, evaluate(valid, self.required, REVISION))
        for candidate, tested in (
            (None, manifest),
            ({"server": "1" * 64}, manifest),
            (dict(manifest, linux_package="3" * 63), manifest),
            (manifest, None),
            (manifest, dict(manifest, windows_installer="4" * 64)),
        ):
            with self.subTest(candidate=candidate, tested=tested), self.assertRaises(ValueError):
                evaluate(dict(valid, artifacts=candidate,
                              results=[self.result(gate, artifacts=tested)]), self.required, REVISION)

    def test_mesh_loopback_cannot_satisfy_cross_network_gate(self):
        gate = "MESH_DIRECT"
        self.required[gate] = "two-independent-networks"
        manifest = {"server": "1" * 64, "windows_installer": "2" * 64, "linux_package": "3" * 64}
        doc = dict(self.empty, artifacts=manifest,
                   results=[self.result(gate, environment="isolated-integration", artifacts=manifest)])
        with self.assertRaises(ValueError):
            evaluate(doc, self.required, REVISION)

    def test_omission_and_failure_are_not_pass(self):
        doc = dict(self.empty, results=[{"id": "TCP", "status": "fail"}])
        self.assertEqual(evaluate(doc, self.required, REVISION), {"TCP": "fail", "P2P": "pending"})

    def test_all_pass(self):
        doc = dict(self.empty, results=[self.result(gate) for gate in self.required])
        self.assertEqual(evaluate(doc, self.required, REVISION), {})

    def test_stale_or_wrong_environment(self):
        for change in ({"revision": "b" * 40}, {"environment": "isolated-integration"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                evaluate(dict(self.empty, results=[self.result("P2P", **change)]), self.required, REVISION)

    def test_invalid_reference(self):
        for change in ({"evidence": ""}, {"evidence": "http://example.org/log"},
                       {"evidence": "https://user:secret@example.org/log"},
                       {"evidence": "https://example.org/log?token=secret"},
                       {"tested_at": "yesterdayZ"}, {"notes": ""}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                evaluate(dict(self.empty, results=[self.result("P2P", **change)]), self.required, REVISION)

    def test_duplicate_unknown_and_bogus_status(self):
        good = self.result("P2P")
        for rows in ([good, good], [dict(good, id="ALIEN")], [dict(good, status="skip")]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                evaluate(dict(self.empty, results=rows), self.required, REVISION)

    def test_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "results.json"
            path.write_text('{"status": "fail", "status": "pass"}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "重复"):
                read_json(path)

    def test_cli_empty_manifest_blocks_release(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "results.json"
            path.write_text(json.dumps(self.empty), encoding="utf-8")
            self.assertEqual(main(["--evidence", str(path), "--revision", REVISION]), 1)
