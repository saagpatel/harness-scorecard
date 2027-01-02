"""Hook matchers, read as each product documents them.

Claude Code: https://code.claude.com/docs/en/hooks.md, "Matcher patterns".
Codex: https://developers.openai.com/codex/hooks.md, "Matcher patterns" and "Tool coverage".
"""

import unittest

from harness_scorecard.parsing import (
    codex_matcher_matches_tool,
    matcher_covers,
    matcher_matches_tool,
)

MCP = "mcp__memory__create_entities"


class TestClaudeMatchers(unittest.TestCase):
    def check(self, cases):
        for matcher, tool, expected in cases:
            with self.subTest(matcher=matcher, tool=tool):
                self.assertEqual(matcher_covers(matcher, tool), expected)
                self.assertEqual(matcher_matches_tool(matcher, tool), expected)

    def test_match_all(self):
        self.check((("*", "Bash", True), ("", "Edit", True), ("*", MCP, True)))

    def test_plain_characters_are_a_list_of_exact_names(self):
        self.check(
            (
                ("Edit|Write", "Edit", True),
                ("Edit|Write", "Write", True),
                ("Edit, Write", "Edit", True),
                ("Edit, Write", "Write", True),
                ("Edit | Write", "Edit", True),
                ("Edit | Write", "Write", True),
                ("Read,Edit|Write", "Edit", True),
                (" Bash ", "Bash", True),
                (MCP, MCP, True),
                ("mcp__brave-search__find", "mcp__brave-search__find", True),
            )
        )

    def test_an_exact_name_is_not_part_of_a_longer_one(self):
        self.check(
            (
                ("NotebookEdit", "Edit", False),
                ("Edit", "NotebookEdit", False),
                ("ash", "Bash", False),
                ("bash", "Bash", False),
                ("Edit Write", "Edit", False),
                ("mcp__memory", MCP, False),
                ("mcp__", MCP, False),
                ("Edit|", "Bash", False),
                (",", "Bash", False),
            )
        )

    def test_any_other_character_makes_a_regex_that_matches_anywhere(self):
        self.check(
            (
                ("^NotBash$", "Bash", False),
                ("Edit.*", "NotebookEdit", True),
                ("^Edit$", "NotebookEdit", False),
                ("mcp__.*", MCP, True),
                ("Bash|mcp__.*", "Bash", True),
                ("^Edit, Write$", "Edit", False),
                ("[", "[", False),
                ("Bash[", "Bash[", False),
            )
        )

    def test_without_a_lane_only_a_broken_regex_is_refused(self):
        self.assertFalse(matcher_covers("[", None))
        for matcher in ("Bash", "*", "", "Edit, Write"):
            self.assertTrue(matcher_covers(matcher, None))


class TestCodexMatchers(unittest.TestCase):
    def check(self, cases):
        for matcher, tool, expected in cases:
            with self.subTest(matcher=matcher, tool=tool):
                self.assertEqual(codex_matcher_matches_tool(matcher, tool), expected)
                self.assertEqual(
                    matcher_covers(matcher, tool, codex_matcher_matches_tool), expected
                )

    def test_a_file_edit_answers_to_three_names(self):
        for matcher in ("apply_patch", "^apply_patch$", "Edit", "^Write$", "Bash|apply_patch"):
            self.check((matcher, tool, True) for tool in ("Edit", "Write", "apply_patch"))

    def test_every_matcher_is_a_regex(self):
        self.check(
            (
                ("", "Bash", True),
                ("*", "Edit", True),
                ("Bash", "Bash", True),
                ("Bash", "Edit", False),
                ("apply_patch", "Bash", False),
                ("bash", "Bash", False),
                ("Edit, Write", "Edit", False),
                ("mcp__memory", MCP, True),
                ("[", "Bash", False),
            )
        )
