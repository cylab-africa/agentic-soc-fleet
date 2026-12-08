"""List fields a model sends as text instead of a list."""
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
os.environ.setdefault("ELASTIC_URL", "https://localhost:9200")
os.environ.setdefault("ELASTIC_API_KEY", "test")

import investigate as inv


class ListFields(unittest.TestCase):
    def test_list(self):
        self.assertEqual(inv.texts(["a", " b ", "", None]), ["a", "b"])
        self.assertEqual(inv.texts(None), [])

    def test_prose_is_one_entry(self):
        self.assertEqual(inv.texts("Confirm with the user. Then close."), ["Confirm with the user. Then close."])

    def test_lines_and_numbers(self):
        self.assertEqual(inv.texts("- Block it\n- Reset 10.0.0.5"), ["Block it", "Reset 10.0.0.5"])
        self.assertEqual(inv.texts("1. Block it. 2. Reset it."), ["Block it.", "Reset it."])

    def test_json_string(self):
        self.assertEqual(inv.texts('["a", "b"]'), ["a", "b"])
        self.assertEqual(inv.items('[{"x": 1}]'), [{"x": 1}])
        self.assertEqual(inv.items("not json"), [])
        self.assertEqual(inv.items([{"x": 1}, "y"]), [{"x": 1}])

    def test_recommended_actions(self):
        ctx = types.SimpleNamespace(host="ws-1", case={"summary": "s", "indicators": []}, seen="")
        out = inv.finalize(ctx, {"verdict": "inconclusive", "summary": "x", "title": "t",
                                 "recommended_actions": "Confirm with the user."}, "complete")
        self.assertEqual(out["recommended_actions"], ["Confirm with the user."])


if __name__ == "__main__":
    unittest.main()
