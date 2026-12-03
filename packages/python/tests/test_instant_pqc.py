import tempfile
import unittest
from pathlib import Path
from instant_pqc import scan_project, convert_project


class TestInstantPqcPython(unittest.TestCase):
    def test_scan_and_convert(self):
        with tempfile.TemporaryDirectory() as tmp:
            app_py = Path(tmp) / "app.py"
            app_py.write_text("import hashlib\nh = hashlib.md5(b'abc').hexdigest()\n", encoding="utf-8")

            before = scan_project(tmp)
            self.assertEqual(before["total_findings"], 1)

            report = convert_project(tmp, mode="hybrid")
            self.assertEqual(len(report["modified_files"]), 1)
            self.assertIn("hashlib.sha3_256(", app_py.read_text(encoding="utf-8"))

            after = scan_project(tmp)
            self.assertEqual(after["total_findings"], 0)


if __name__ == "__main__":
    unittest.main()
