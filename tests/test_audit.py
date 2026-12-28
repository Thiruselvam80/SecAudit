import asyncio
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from secaudit.api import create_app, schedule
from secaudit.engine import DEFAULT_POLICY, collect, policy_checks, ssh_policy
from secaudit.gate import check
from secaudit.store import Audit, AuditError, BASE, SAMPLE, SSH


class AuditTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name).resolve()
        self.root = self.work / "observed"
        shutil.copytree(SAMPLE, self.root)
        self.config = self.work / "settings.json"
        self.config.write_text(json.dumps({"paths": ["observed"], "interval_seconds": 0}))
        self.audit = Audit(self.work / "data", self.config)
        self.ssh = self.root / SSH

    def approve(self):
        return self.audit.approve(self.audit.preview()["digest"], "Test")

    def test_clean_and_hash(self):
        self.assertEqual(self.approve(), 1)
        scan = self.audit.scan()
        self.assertEqual((scan["status"], scan["total"]), ("Clean", 8))
        self.assertEqual(scan["files"][self.ssh.as_posix()]["sha256"],
                         json.loads((BASE / "approved.json").read_text())["ssh/sshd_config"])

    def test_three_changes_and_history(self):
        self.approve()
        self.ssh.write_text("PermitRootLogin yes")
        (self.root / "network/hosts").unlink()
        (self.root / "new").write_text("test")
        scan = self.audit.scan()
        self.assertEqual(scan["affected"], 3)
        self.assertCountEqual([f["kind"] for f in scan["findings"]], ["Added", "Deleted", "Modified", "Policy"])
        self.assertRaises(AuditError, self.approve)
        self.audit.review(scan["findings"][0]["id"])
        self.assertTrue(self.audit.report(scan["id"])["findings"][0]["reviewed"])
        self.assertEqual(self.audit.scan()["count"], 4)

    def test_preview_is_bound_to_content(self):
        self.approve()
        preview = self.audit.preview()
        self.ssh.write_text("# approved by test")
        self.assertRaises(AuditError, self.audit.approve, preview["digest"], "Test")
        self.assertEqual(self.approve(), 2)
        self.assertEqual(self.audit.scan()["version"], 2)

    def test_database_tampering(self):
        self.approve()
        with self.audit.connect() as c:
            c.execute("UPDATE baselines SET document='{}'")
        self.assertRaisesRegex(AuditError, "authentication", self.audit.scan)

    def test_scope_change(self):
        self.approve()
        self.audit.policy["key_only"] = False
        self.assertRaisesRegex(AuditError, "baseline", self.audit.scan)

    def test_missing_root(self):
        self.approve()
        self.root.rename(self.work / "moved")
        scan = self.audit.scan()
        self.assertEqual(scan["status"], "Incomplete")
        self.assertEqual(sum(f["kind"] == "Deleted" for f in scan["findings"]), 8)

    def test_read_errors_are_not_clean_or_deleted(self):
        self.approve()
        with patch("secaudit.engine.fingerprint", side_effect=PermissionError):
            scan = self.audit.scan()
            self.assertEqual(scan["status"], "Incomplete")
            self.assertEqual({f["kind"] for f in scan["findings"]}, {"Unavailable"})
            self.assertRaises(AuditError, self.approve)

    def test_ssh_directives(self):
        self.assertFalse(ssh_policy("#PermitRootLogin yes\nPermitRootLogin no\nProtocol 2", True))
        self.assertEqual(len(ssh_policy('PermitRootLogin="yes"\nPasswordAuthentication yes\nProtocol 1,2', True)), 3)
        self.assertFalse(ssh_policy("PasswordAuthentication yes", False))

    def test_firewall_policy(self):
        for raw in (b"{", b'{"inbound":[{"protocol":"tcp","port":8080}]}', b'{"inbound":[null]}'):
            self.assertTrue(policy_checks(Path("firewall.json"), raw, DEFAULT_POLICY))

    def test_permissions_and_large_file(self):
        p = self.root / "buffer"
        p.write_bytes(b"a" * (2**20 + 100))
        self.approve()
        self.assertEqual(self.audit.scan()["count"], 0)
        if os.name == "posix":
            p.chmod(0o666)
            self.assertCountEqual([r["kind"] for r in self.audit.scan()["findings"]], ["Permissions", "Policy"])
        else:
            p.chmod(0o444)
            try:
                self.assertEqual(self.audit.scan()["findings"][0]["kind"], "Permissions")
            finally:
                p.chmod(0o666)

    def test_reject_state_overlap_and_unapproved_scans(self):
        self.assertRaises(AuditError, Audit, self.root / "unsafe", self.config)
        self.assertRaises(AuditError, self.audit.scan)
        self.assertRaises(AuditError, self.audit.simulate, True)

    def test_link_handling(self):
        path = self.root / "link"
        try:
            path.symlink_to(self.ssh)
        except OSError:
            # No Windows symlink privilege required for this simulated reparse point.
            with patch("secaudit.engine.Path.lstat") as mock:
                mock.return_value.st_mode = 0o100644
                mock.return_value.st_file_attributes = 0x400
                self.assertTrue(collect([path], DEFAULT_POLICY)[1])
        else:
            self.assertRaises(AuditError, self.approve)

    def test_trusted_ci_gate(self):
        manifest = BASE / "approved.json"
        self.assertFalse(check(self.root, manifest))
        self.ssh.write_text("PermitRootLogin yes")
        self.assertEqual(len(check(self.root, manifest)), 2)
        self.assertEqual(subprocess.run([sys.executable, "-m", "secaudit.gate", str(self.root)],
                                        cwd=BASE, capture_output=True).returncode, 1)

    def test_api_auth_and_approval(self):
        with TestClient(create_app(self.audit, "test")) as client:
            for url in ["/", "/style.css", "/mark.svg", "/app.js"]:
                self.assertEqual(client.get(url).status_code, 200)
            self.assertEqual(client.get("/api/overview").status_code, 401)
            self.assertEqual(client.post("/api/scans").status_code, 401)
            self.assertEqual(client.get("/.state/baseline.key").status_code, 404)
            client.headers["Authorization"] = "Bearer test"
            self.assertEqual(client.post("/api/scans").status_code, 409)
            preview = client.get("/api/baselines/preview").json()
            self.assertEqual(client.post("/api/baselines", json={"digest": preview["digest"]}).json(), {"version": 1})
            self.assertEqual(client.post("/api/demo/change").status_code, 409)
            self.assertEqual(client.post("/api/scans").json()["count"], 0)
            self.assertEqual(client.get("/api/scans/1").json()["total"], 8)
            self.assertEqual(client.get("/api/overview", headers={"Host": "untrusted.test"}).status_code, 400)

    def test_relative_state_directory(self):
        demo = Audit(self.root / ".." / "alternate")
        self.assertEqual(demo.simulate(False)["status"], "Clean")

    def test_demo_and_review(self):
        demo = Audit(self.work / "demo")
        with TestClient(create_app(demo, "test"), headers={"Authorization": "Bearer test"}) as client:
            scan = client.get("/api/overview").json()["latest"]
            self.assertEqual((scan["count"], scan["affected"]), (2, 1))
            self.assertEqual(client.post("/api/findings/1/review").status_code, 200)
            self.assertTrue(client.get("/api/scans/2").json()["findings"][0]["reviewed"])
            self.assertEqual(client.post("/api/demo/restore").json()["status"], "Clean")
            self.assertEqual(client.post("/api/demo/change").json()["count"], 2)
            (demo.roots[0] / SSH).write_text("personal edits")
            self.assertEqual(client.post("/api/demo/restore").status_code, 409)

    def test_scheduled_scan(self):
        self.approve()
        async def run():
            task = asyncio.create_task(schedule(self.audit, 0.02))
            try:
                for _ in range(100):
                    await asyncio.sleep(0.02)
                    if self.audit.summary()["latest"]:
                        return
            finally:
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
        asyncio.run(run())
        self.assertEqual(self.audit.summary()["latest"]["source"], "Scheduled")
