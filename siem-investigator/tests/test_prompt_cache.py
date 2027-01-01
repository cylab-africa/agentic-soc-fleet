"""v0.4: prompt caching. Prompts are sent stable part first with cache
marks for Claude models, and the cache tokens each call read or wrote are
counted for the reports.

Run from siem-investigator/:  python3 -m unittest discover -s tests -v
"""
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]
import test_closure_hold  # noqa: E402,F401  (its stand-ins let the scripts import)
import siem_common as sc  # noqa: E402
import correlate  # noqa: E402


class CacheSwitchTests(unittest.TestCase):
    def check(self, setting, api, model, expected):
        with mock.patch.object(sc, "LLM_PROMPT_CACHE", setting), mock.patch.object(sc, "LLM_API", api), \
                mock.patch.object(sc, "MODEL", model):
            self.assertEqual(sc.prompt_cache_on(), expected, (setting, api, model))

    def test_auto(self):
        self.check("auto", "litellm", "us.anthropic.claude-haiku-5-5", True)
        self.check("auto", "anthropic", "claude-sonnet-5", True)
        self.check("auto", "litellm", "gemini/gemini-3.5-flash-lite", False)
        self.check("auto", "openai", "gpt-6-luna", False)
        self.check("auto", "openai-compat", "claude-on-some-proxy", False)
        self.check("auto", "ollama", "gemma4:31b", False)

    def test_on_and_off(self):
        self.check("on", "openai-compat", "claude-x", True)
        self.check("off", "anthropic", "claude-sonnet-5", False)


class ContentTests(unittest.TestCase):
    def test_parts_get_marks_but_the_last(self):
        c = sc._content(["memory", "seed", "step"], cache=True)
        self.assertEqual([b["text"] for b in c], ["memory", "seed", "step"])
        self.assertEqual([("cache_control" in b) for b in c], [True, True, False])

    def test_empty_parts_dropped(self):
        c = sc._content(["", "seed", "step"], cache=True)
        self.assertEqual(len(c), 2)
        self.assertIn("cache_control", c[0])

    def test_plain_text_without_cache(self):
        self.assertEqual(sc._content(["a", "b"], cache=False), "ab")
        self.assertEqual(sc._content("ab", cache=True), "ab")


class UsageTests(unittest.TestCase):
    def setUp(self):
        sc.reset_llm_usage()

    def test_litellm_usage(self):
        sc._count_usage({"usage": {"prompt_tokens": 2013, "completion_tokens": 4,
                                   "prompt_tokens_details": {"cached_tokens": 0, "cache_write_tokens": 2003},
                                   "cache_creation_input_tokens": 2003, "cache_read_input_tokens": 0}}, {})
        sc._count_usage({"usage": {"prompt_tokens": 2013, "completion_tokens": 4,
                                   "prompt_tokens_details": {"cached_tokens": 2003},
                                   "cache_read_input_tokens": 2003}}, {})
        self.assertEqual(sc.LLM_USAGE["tokens"], 4034, "prompt_tokens already include cached tokens")
        self.assertEqual((sc.LLM_USAGE["cache_read"], sc.LLM_USAGE["cache_write"]), (2003, 2003))

    def test_anthropic_counts_cache_apart(self):
        sc._count_usage({"usage": {"input_tokens": 10, "output_tokens": 5,
                                   "cache_read_input_tokens": 3000, "cache_creation_input_tokens": 0}}, {})
        self.assertEqual(sc.LLM_USAGE["tokens"], 3015)
        self.assertEqual(sc.LLM_USAGE["cache_read"], 3000)


class TriageSplitTests(unittest.TestCase):
    def test_head_holds_only_instructions_and_memory(self):
        self.assertIn("{memory}", correlate.PROMPT_HEAD)
        self.assertNotIn("{host}", correlate.PROMPT_HEAD)
        self.assertNotIn("{analyst_notes}", correlate.PROMPT_HEAD)
        self.assertEqual(correlate.PROMPT_HEAD + correlate.PROMPT_TAIL, correlate.PROMPT)


class InvestigationPromptTests(unittest.TestCase):
    def test_stable_parts_first(self):
        import investigate as inv
        from datetime import datetime, timezone

        class Ctx:
            host, steps, tool_calls, tokens = "web01", 2, 3, 1000
            start = end = datetime(2026, 12, 17, tzinfo=timezone.utc)
            seed = {"host": "web01"}
            case, evidence = {}, []

            def case_empty(self):
                return True
        parts = inv.build_prompt(Ctx(), "MEM", 2, "normal", "")
        self.assertEqual(len(parts), 3)
        self.assertIn("MEM", parts[0])
        self.assertIn("<seed>", parts[1])
        self.assertNotIn("Step 2", parts[0] + parts[1], "step state is in the last part only")
        self.assertIn("Step 2", parts[2])
        self.assertIn("Current time", parts[2])


if __name__ == "__main__":
    unittest.main()
