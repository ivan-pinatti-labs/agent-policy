# SPDX-License-Identifier: Apache-2.0
"""Checks on Makefile targets the test image cannot run (it has no make)."""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAKEFILE = (ROOT / "Makefile").read_text()


def recipe(target):
    """The recipe lines of a target, without the leading tab."""
    lines = MAKEFILE.splitlines()
    start = lines.index(f"{target}:") + 1
    out = []
    for line in lines[start:]:
        if not line.startswith("\t"):
            break
        out.append(line[1:])
    return out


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


if __name__ == "__main__":
    unittest.main()
