"""Node package downloads: only the three packages, as attachments, whole.

    cd assistant/backend && python3 -m unittest discover -s tests -v
"""
import io
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import soc_assistant as sa  # noqa: E402


class FakeHandler(sa.Handler):
    def __init__(self):     # no socket: record what would be sent
        self.wfile = io.BytesIO()
        self.client_address = ("127.0.0.1", 0)
        self.sent = []
        self.headers_out = {}

    def send_response(self, code, message=None):
        self.sent.append(code)

    def send_header(self, k, v):
        self.headers_out[k] = v

    def end_headers(self):
        pass


class DownloadTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.data = os.urandom(200_000)
        with open(os.path.join(self.d, "macos-node.tgz"), "wb") as fh:
            fh.write(self.data)
        with open(os.path.join(self.d, "secret.txt"), "w") as fh:
            fh.write("not for download")
        sa.CFG = SimpleNamespace(downloads_dir=self.d)
        self.s = SimpleNamespace(username="kim")

    def test_package_is_sent_whole_as_an_attachment(self):
        h = FakeHandler()
        h.send_download(self.s, "macos-node.tgz")
        self.assertEqual(h.sent, [200])
        self.assertEqual(h.headers_out["Content-Disposition"], 'attachment; filename="macos-node.tgz"')
        self.assertEqual(h.headers_out["Content-Length"], str(len(self.data)))
        self.assertIn("Content-Security-Policy", h.headers_out)
        self.assertEqual(h.wfile.getvalue(), self.data)

    def test_only_known_packages(self):
        for name in ("secret.txt", "../etc/passwd", "SHA256SUMS", "ubuntu-node.tgz"):
            h = FakeHandler()
            h.send_download(self.s, name)
            self.assertEqual(h.sent, [404], name)


if __name__ == "__main__":
    unittest.main()
