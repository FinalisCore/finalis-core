# SPDX-License-Identifier: MIT

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from scripts.ci.check_md_links import check_file


class CheckMdLinksTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "docs" / "operations").mkdir(parents=True)
        (self.root / "docs" / "operations" / "OPS.md").write_text("# ops\n")
        (self.root / "src").mkdir()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def broken(self, rel: str, text: str) -> list[str]:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return [target for _, _, target in check_file(str(self.root), rel)]

    def test_existing_relative_links_pass(self) -> None:
        text = (
            "[ops](docs/operations/OPS.md) [dir](src/) [frag](docs/operations/OPS.md#ops)\n"
            "[self](#top) [abs](/docs/operations/OPS.md)\n"
            "[ref]: docs/operations/OPS.md\n"
        )
        self.assertEqual(self.broken("README.md", text), [])

    def test_links_resolve_from_the_file_directory(self) -> None:
        self.assertEqual(self.broken("docs/INDEX.md", "[ops](operations/OPS.md)\n"), [])
        self.assertEqual(self.broken("docs/BAD.md", "[ops](docs/operations/OPS.md)\n"),
                         ["docs/operations/OPS.md"])

    def test_missing_targets_are_reported(self) -> None:
        text = "[a](docs/OPS.md) ![img](missing.png)\n[ref]: ../nowhere.md\n"
        self.assertEqual(self.broken("README.md", text), ["docs/OPS.md", "missing.png", "../nowhere.md"])

    def test_external_links_and_code_are_ignored(self) -> None:
        text = (
            "[web](https://example.com/x.md) [mail](mailto:a@b.c)\n"
            "`[code](missing.md)`\n"
            "```\n[fenced](missing.md)\n```\n"
        )
        self.assertEqual(self.broken("README.md", text), [])


if __name__ == "__main__":
    unittest.main()
