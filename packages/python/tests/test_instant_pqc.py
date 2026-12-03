import tempfile
import unittest
from pathlib import Path
from instant_pqc import scan_project, convert_project, rollback_project


class TestInstantPqcPython(unittest.TestCase):
    def test_scan_convert_and_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            app_py = Path(tmp) / "app.py"
            original = "import hashlib\nh = hashlib.md5(b'abc').hexdigest()\n"
            app_py.write_text(original, encoding="utf-8")

            before = scan_project(tmp)
            self.assertEqual(before["total_findings"], 1)

            report = convert_project(tmp, mode="hybrid")
            self.assertEqual(len(report["modified_files"]), 1)
            self.assertIn("hashlib.sha3_256(", app_py.read_text(encoding="utf-8"))

            after = scan_project(tmp)
            self.assertEqual(after["total_findings"], 0)

            rb = rollback_project(tmp)
            self.assertEqual(len(rb["restored_files"]), 1)
            self.assertEqual(app_py.read_text(encoding="utf-8"), original)


if __name__ == "__main__":
    unittest.main()
