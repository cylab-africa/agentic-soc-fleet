"""Adding a node from the AI Fleet tab: the node packages the orchestrator
carries, and the enrollment secret administrators can see and replace.

    cd assistant/backend && python3 -m unittest discover -s tests -v
"""
import hashlib
import os
import stat
import sys
import tempfile
import unittest
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import soc_assistant as sa  # noqa: E402


class AddNodeTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.mkdtemp()
        self.dl = os.path.join(d, "downloads")
        os.makedirs(self.dl)
        sums = []
        for name in ("ubuntu-node.tgz", "windows-node.zip"):
            data = name.encode() * 100
            with open(os.path.join(self.dl, name), "wb") as fh:
                fh.write(data)
            sums.append(f"{hashlib.sha256(data).hexdigest()}  {name}")
        with open(os.path.join(self.dl, "SHA256SUMS"), "w") as fh:
            fh.write("\n".join(sums) + "\n")
        with open(os.path.join(self.dl, "VERSION"), "w") as fh:
            fh.write("v0.3-abc1234\nbuilt 2026-12-14 15:00 UTC\n")
        self.secret = os.path.join(d, "enrollment.secret")
        with open(self.secret, "w") as fh:
            fh.write("a" * 64 + "\n")
        os.chmod(self.secret, 0o600)
        sa.CFG = SimpleNamespace(downloads_dir=self.dl, enrollment_secret_file=self.secret)
        sa.user_is_admin = lambda s: s.username == "admin"
        self.admin = SimpleNamespace(username="admin")
        self.analyst = SimpleNamespace(username="kim")

    def test_downloads_list_what_is_there_with_hashes(self):
        v = sa.node_downloads()
        self.assertEqual([p["name"] for p in v["packages"]], ["ubuntu-node.tgz", "windows-node.zip"])
        self.assertEqual(v["packages"][0]["os"], "Linux")
        self.assertEqual(v["packages"][0]["sha256"], hashlib.sha256(b"ubuntu-node.tgz" * 100).hexdigest())
        self.assertEqual(v["version"], "v0.3-abc1234 (built 2026-12-14 15:00 UTC)")
        self.assertNotIn("SHA256SUMS", sa.NODE_PACKAGES, "only the three packages can be downloaded")
        sa.CFG.downloads_dir = os.path.join(self.dl, "missing")
        self.assertEqual(sa.node_downloads()["packages"], [])

    def test_enrollment_secret_admins_only_checked_and_kept_private(self):
        self.assertEqual(sa.enrollment_view()["secret"], "a" * 64)
        self.assertEqual(sa.enrollment_change(self.analyst, {"generate": True}, "127.0.0.1")[1][0], 403)
        for bad in ("short", "x" * 31, "a" * 40 + " b", "a" * 20 + "\n" + "a" * 20, "é" * 40, "a" * 257):
            self.assertEqual(sa.enrollment_change(self.admin, {"secret": bad}, "127.0.0.1")[1][0], 400, repr(bad))
        v, err = sa.enrollment_change(self.admin, {"generate": True}, "127.0.0.1")
        self.assertIsNone(err)
        self.assertRegex(v["secret"], r"^[0-9a-f]{64}$")
        self.assertNotEqual(v["secret"], "a" * 64)
        self.assertEqual(stat.S_IMODE(os.stat(self.secret).st_mode), 0o600, "mode kept")
        v, err = sa.enrollment_change(self.admin, {"secret": "B" * 40}, "127.0.0.1")
        self.assertEqual(open(self.secret).read(), "B" * 40 + "\n")
        os.remove(self.secret)
        self.assertFalse(sa.enrollment_view()["available"])


if __name__ == "__main__":
    unittest.main()
