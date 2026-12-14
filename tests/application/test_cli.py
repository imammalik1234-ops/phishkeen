"""Operator entry points must import and show help without a daemon or credentials."""
from pathlib import Path
import os
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[2]


class CLITests(unittest.TestCase):
    def test_documented_operator_and_qualification_entry_points(self):
        environment=dict(os.environ)
        environment.pop("PYTHONPATH",None)
        for script in ("phishkeen.py","qualify_runtime.py","qualify_maintenance.py","qualify_faults.py","qualify_security.py"):
            with self.subTest(script=script):
                result=subprocess.run([sys.executable,"-B",str(ROOT/"tools"/script),"--help"],
                    cwd="/tmp",env=environment,capture_output=True,text=True,timeout=15)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertIn("usage:",result.stdout)
