"""QR codes for two-factor setup (qr.py). Decoding was checked with a QR reader
for versions 1 to 15 and all eight masks; these tests pin the structure.

    cd assistant/backend && python3 -m unittest discover -s tests -v
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import qr  # noqa: E402
import totp  # noqa: E402


class QrTests(unittest.TestCase):
    def finder_at(self, m, r, c):
        ring = all(m[r][c + i] and m[r + 6][c + i] and m[r + i][c] and m[r + i][c + 6] for i in range(7))
        core = all(m[r + i][c + j] for i in range(2, 5) for j in range(2, 5))
        gap = not any(m[r + 1][c + i] for i in range(1, 6))
        return ring and core and gap

    def test_sizes_and_finders(self):
        for text, size in (("HELLO", 21), ("x" * 200, 57), ("y" * 380, 77)):
            m = qr.matrix(text)
            self.assertEqual(len(m), size, text[:10])
            n = len(m)
            for r, c in ((0, 0), (0, n - 7), (n - 7, 0)):
                self.assertTrue(self.finder_at(m, r, c), (size, r, c))
            self.assertEqual(m[n - 8][8], 1, "dark module")

    def test_setup_link_fits_and_too_long_is_none(self):
        uri = totp.provisioning_uri(totp.new_secret(), "first.last@example.org")
        svg = qr.svg(uri)
        self.assertTrue(svg.startswith("<svg") and "<path" in svg)
        self.assertIsNone(qr.svg("z" * 500))


if __name__ == "__main__":
    unittest.main()
