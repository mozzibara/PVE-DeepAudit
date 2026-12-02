"""Native source/packaging boundary: Worker is not a runtime dependency."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools/audit_native_boundary.py"
spec = importlib.util.spec_from_file_location("audit_native_boundary", TOOL)
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)


class NativeBoundaryTests(unittest.TestCase):
    def test_current_package_has_no_ops_dependencies(self):
        result = audit.inventory(ROOT / "src/pve_deepaudit")
        self.assertTrue(result["ok"], result["violations"])
        self.assertGreaterEqual(result["module_count"], 89)
        self.assertIn("cli.py", result["modules"])
        self.assertIn("predeploy_integration.py", result["modules"])

    def test_explicit_and_literal_dynamic_ops_imports_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "candidate.py"
            path.write_text("import ops.worker.coordinator\n"
                            "from ops import worker\n"
                            "from ops.worker import pipeline\n"
                            "import importlib\n"
                            "importlib.import_module('ops.worker.supervisor')\n"
                            "__import__('ops.worker.autodeploy')\n"
                            "from . import recovery_assurance\n", encoding="utf-8")
            result = audit.inventory(Path(temp))
            self.assertFalse(result["ok"])
            self.assertEqual(len(result["violations"]), 5)

    def test_native_cli_without_repo_or_ops_on_sys_path(self):
        with tempfile.TemporaryDirectory() as temp:
            # Isolated interpreter, external cwd, only source package on
            # sys.path. No host audit or model call is performed.
            script = ("import sys;sys.path.insert(0,sys.argv[1]);"
                      "from pve_deepaudit.cli import main;"
                      "assert not any(n=='ops' or n.startswith('ops.') for n in sys.modules);"
                      "raise SystemExit(main(['--version']))")
            result = subprocess.run([sys.executable, "-I", "-B", "-c", script,
                                     str(ROOT / "src")], cwd=temp,
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr[:500])
            self.assertIn("0.5.", result.stdout)

    def test_signed_release_package_inventory_excludes_worker_tree(self):
        from pve_deepaudit.release_management import _files
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            package = root / "src/pve_deepaudit"
            package.mkdir(parents=True)
            (package / "__init__.py").write_text("__version__ = '0.5.43'\n")
            (package / "cli.py").write_text("pass\n")
            worker = root / "ops/worker"
            worker.mkdir(parents=True)
            (worker / "coordinator.py").write_text("raise RuntimeError('not native')\n")
            self.assertEqual(set(_files(root, bundle=False)),
                             {"src/pve_deepaudit/__init__.py", "src/pve_deepaudit/cli.py"})


if __name__ == "__main__":
    unittest.main()
