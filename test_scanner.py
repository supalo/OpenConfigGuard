import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from openconfigguard.scanner import parse_env, scan
from openconfigguard.cli import main

class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_env_parser(self):
        self.assertEqual(parse_env('export KEY="abc # xyz" # comment\nEMPTY= # blank\n')["KEY"], ("abc # xyz", 1))
        self.assertEqual(parse_env("EMPTY= # blank")["EMPTY"], ("", 1))

    def test_findings_and_redaction(self):
        self.write(".env", "API_KEY=not-a-real-credential\nDEBUG=true\nVERIFY_TLS=false\n")
        result = scan(self.root)
        self.assertEqual({f.rule for f in result}, {"OCG001", "OCG002", "OCG003"})
        self.assertNotIn("not-a-real-credential", repr(result))

    def test_required_variables(self):
        self.write(".env.example", "URL=\nAPI_KEY=your_api_key\nDEBUG=false\n")
        self.write(".env", "URL=https://example.org\nDEBUG=false\n")
        findings = scan(self.root, required=True)
        self.assertEqual([f.rule for f in findings], ["OCG004"])
        self.assertIn("API_KEY", findings[0].message)

    def test_structured_formats(self):
        self.write("settings.json", '{"server":{"debug":true,"verifyTLS":false}}')
        self.write("settings.toml", '[server]\npassword="fake-value"\n')
        self.assertEqual({f.rule for f in scan(self.root)}, {"OCG001", "OCG002", "OCG003"})

    def test_ignore_and_placeholders(self):
        self.write(".env.example", "API_KEY=your_api_key\nDEBUG=true\n")
        self.write("node_modules/config.json", '{"password":"fake"}')
        self.write(".env", "ACCESS_TOKEN=${MY_TOKEN}\n")
        self.assertEqual(scan(self.root), [])

    def test_invalid_json(self):
        self.write("config.json", "{invalid}")
        self.assertEqual(scan(self.root)[0].rule, "OCG005")

    def test_cli_json_and_status(self):
        self.write(".env", "DEBUG=true")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main([str(self.root), "--format", "json", "--fail-on", "medium"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out.getvalue())["findings"][0]["rule"], "OCG002")

    def test_symlink_ignored(self):
        self.write("config.json", '{"debug":true}')
        (self.root / ".env").symlink_to(self.root / "config.json")
        self.assertEqual(len(scan(self.root)), 1)

if __name__ == "__main__":
    unittest.main()
