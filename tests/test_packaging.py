"""Packaging metadata tests."""

from __future__ import annotations

import unittest
from pathlib import Path


class TestPackaging(unittest.TestCase):
    def test_project_version_comes_from_package(self) -> None:
        root = Path(__file__).resolve().parents[1]
        content = (root / "pyproject.toml").read_text(encoding="utf-8")

        project = content.split("[project]", 1)[1].split("[tool.", 1)[0]
        self.assertNotRegex(project, r'(?m)^version\s*=')
        self.assertIn('dynamic = ["version"]', project)
        self.assertIn('attr = "crashpull.__version__"', content)


if __name__ == "__main__":
    unittest.main()
