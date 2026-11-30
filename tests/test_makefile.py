# SPDX-License-Identifier: Apache-2.0
"""Checks on Makefile targets the test image cannot run (it has no make)."""

import unittest
from itertools import takewhile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAKEFILE = (ROOT / "Makefile").read_text()


def recipe(target):
    """The recipe lines of a target, without the leading tab."""
    lines = MAKEFILE.splitlines()
    start = lines.index(f"{target}:") + 1
    return [line[1:] for line in takewhile(lambda line: line.startswith("\t"), lines[start:])]


class CrossReview(unittest.TestCase):
    def test_runs_the_manual_hook_over_all_files(self):
        # The hook runs only in the manual stage, and --all-files keeps
        # pre-commit from setting unstaged changes aside, so the hook can
        # refuse a dirty tree.
        self.assertEqual(
            recipe("cross-review"),
            ["pre-commit run cross-review --hook-stage manual --all-files"],
        )

    def test_is_phony(self):
        phony = next(line for line in MAKEFILE.splitlines() if line.startswith(".PHONY:"))
        self.assertIn("cross-review", phony.split()[1:])


class Recipe(unittest.TestCase):
    def test_stops_at_the_first_line_without_a_tab(self):
        # cross-review is the last target, so its recipe ends at the end of
        # the file; clean's ends at the blank line after it.
        self.assertEqual(recipe("clean"), ["rm -rf dist .coverage .coverage.* coverage.xml"])


if __name__ == "__main__":
    unittest.main()
