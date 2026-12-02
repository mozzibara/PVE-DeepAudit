"""A version-only Worker update must not require editing protected CI/build policy."""
import tempfile
from pathlib import Path
import tomllib
import unittest
from tools.read_release_version import read_version


class ReleaseVersionContractTests(unittest.TestCase):
    def test_version_literal_without_import(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "__init__.py"
            p.write_text('"""metadata"""\n__version__ = "0.5.44"\n')
            self.assertEqual(read_version(p), "0.5.44")

    def test_executable_or_duplicate_metadata_denied(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "__init__.py"
            for source in ('__version__ = "0.5.44"\n__version__ = "0.5.45"\n',
                           '__version__ = str(1)\n',
                           'import os\n__version__ = "0.5.44"\n',
                           '__version__ = "00.5.44"\n'):
                p.write_text(source)
                with self.assertRaises(ValueError):
                    read_version(p)

    def test_workflow_and_distribution_follow_literal(self):
        root = Path(__file__).resolve().parents[1]
        data = tomllib.loads((root / "pyproject.toml").read_text())
        self.assertIn("version", data["project"]["dynamic"])
        self.assertNotIn("version", data["project"])
        self.assertEqual(data["tool"]["setuptools"]["dynamic"]["version"]["attr"],
                         "pve_deepaudit.__version__")
        workflow = (root / ".github/workflows/tests.yml").read_text()
        self.assertIn('VERSION="$(python -I -B tools/read_release_version.py)"', workflow)
        self.assertIn('--version "$VERSION" --signing-key', workflow)
