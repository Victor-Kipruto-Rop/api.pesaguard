import os
from pathlib import Path
import subprocess
import sys
import unittest


class WorkflowSchedulerImportTests(unittest.TestCase):
    def test_worker_imports_do_not_duplicate_audit_table(self):
        pipeline_root = Path(__file__).resolve().parents[1]
        repository_root = pipeline_root.parent
        environment = os.environ.copy()
        environment["PYTHONPATH"] = os.pathsep.join(
            (str(repository_root), str(pipeline_root))
        )
        environment["DATABASE_URL"] = "sqlite://"

        for module_name in ("workflow_scheduler", "reconciliation_job"):
            with self.subTest(module=module_name):
                result = subprocess.run(
                    [sys.executable, "-c", f"import {module_name}"],
                    cwd=repository_root,
                    env=environment,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
