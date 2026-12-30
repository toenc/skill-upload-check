import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
GOOD = "---\nname: sample-skill\ndescription: Summarize a report.\n---\n# Instructions\nSummarize the report.\n"

class UploadCheckTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.skill = self.root / "sample-skill"
        self.skill.mkdir()
        (self.skill / "SKILL.md").write_text(GOOD)

    def run_tool(self, path=None, target="gemini-apps"):
        p = subprocess.run([sys.executable, str(ROOT / "skillcheck.py"), str(path or self.skill),
                            "--target", target, "--json"], capture_output=True, text=True)
        self.assertIn(p.returncode, (0, 1), p.stderr)
        return p.returncode, json.loads(p.stdout)

    def assert_code(self, report, code):
        self.assertIn(code, [x["code"] for x in report["findings"]])

    def test_good_directory(self):
        rc, report = self.run_tool()
        self.assertEqual(rc, 0)
        self.assertEqual(report["files"], 1)

    def test_gemini_unsupported_types(self):
        (self.skill / "helper.ts").write_text("export const x = 1;")
        rc, report = self.run_tool()
        self.assertEqual(rc, 1)
        self.assert_code(report, "unsupported-extension")
        self.assertEqual(self.run_tool(target="agent-skills")[0], 0)

    def test_missing_root(self):
        (self.skill / "SKILL.md").unlink()
        nested = self.skill / "nested"
        nested.mkdir()
        (nested / "SKILL.md").write_text(GOOD)
        rc, report = self.run_tool()
        self.assertEqual(rc, 1)
        self.assert_code(report, "missing-root-skill")

    def test_invalid_yaml(self):
        (self.skill / "SKILL.md").write_text("---\nname: [\n---\nInstructions")
        rc, report = self.run_tool()
        self.assertEqual(rc, 1)
        self.assert_code(report, "invalid-frontmatter")

    def test_empty_body(self):
        (self.skill / "SKILL.md").write_text(GOOD.split("# Instructions")[0])
        rc, report = self.run_tool()
        self.assertEqual(rc, 1)
        self.assert_code(report, "empty-instructions")

    def test_folder_name_agent_spec(self):
        (self.skill / "SKILL.md").write_text(GOOD.replace("sample-skill", "other-skill"))
        rc, report = self.run_tool(target="agent-skills")
        self.assertEqual(rc, 1)
        self.assert_code(report, "directory-name-mismatch")

    def test_duplicate_yaml(self):
        (self.skill / "SKILL.md").write_text(GOOD.replace("name: sample-skill", "name: sample-skill\nname: second"))
        rc, report = self.run_tool()
        self.assertEqual(rc, 1)
        self.assert_code(report, "invalid-frontmatter")

    def test_archive_good(self):
        p=self.root/"skill.zip"
        with zipfile.ZipFile(p,"w") as z:
            z.writestr("SKILL.md", GOOD)
        self.assertEqual(self.run_tool(p)[0],0)

    def test_archive_traversal(self):
        p=self.root/"skill.zip"
        with zipfile.ZipFile(p,"w") as z:
            z.writestr("SKILL.md", GOOD)
            z.writestr("../outside.txt","unsafe")
        rc, report=self.run_tool(p)
        self.assertEqual(rc,1)
        self.assert_code(report,"unsafe-path")
        self.assertFalse((self.root / "outside.txt").exists())

    def test_archive_dot_entry(self):
        p=self.root/"skill.zip"
        with zipfile.ZipFile(p,"w") as z:
            z.writestr("SKILL.md", GOOD)
            z.writestr(".", "unsafe")
        rc, report=self.run_tool(p)
        self.assertEqual(rc,1)
        self.assert_code(report,"unsafe-path")

    def test_multiple_skill_docs(self):
        nested=self.skill/"second"; nested.mkdir()
        (nested/"SKILL.md").write_text(GOOD)
        rc,report=self.run_tool()
        self.assertEqual(rc,1)
        self.assert_code(report,"multiple-skills")

    def test_file_count(self):
        for i in range(100):
            (self.skill/f"{i}.txt").touch()
        rc,report=self.run_tool()
        self.assertEqual(rc,1)
        self.assert_code(report,"too-many-files")

    def test_large_skill_doc(self):
        with (self.skill/"SKILL.md").open("ab") as f:
            f.truncate(10_000_001)
        rc,report=self.run_tool()
        self.assertEqual(rc,1)
        self.assert_code(report,"skill-too-large")

    def test_symlink_not_followed(self):
        outside=self.root/"private.txt"; outside.write_text("private")
        (self.skill/"link.txt").symlink_to(outside)
        rc,report=self.run_tool()
        self.assertEqual(rc,1)
        self.assert_code(report,"symlink")
        self.assertNotIn("private", json.dumps(report))

    def test_unknown_extension_warns(self):
        (self.skill/"notes.custom").write_text("notes")
        rc,report=self.run_tool()
        self.assertEqual(rc,0)
        self.assert_code(report,"unlisted-extension")

    def test_script_network_hint_no_execution(self):
        (self.skill/"run.py").write_text("import requests\nrequests.get('https://example.invalid')")
        rc,report=self.run_tool()
        self.assertEqual(rc,0)
        self.assert_code(report,"script-review")

if __name__ == "__main__":
    unittest.main()
