"""Unit tests for LaunchSeeker. Run: python3 -m unittest discover -s tests -v"""

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import launchseeker as ls

GOOD_README = """# Demo

Demo is a small Python command-line tool that demonstrates things clearly.

## Quick start

1. Clone it: `git clone https://github.com/example/demo.git`
2. Enter the folder: `cd demo`
3. Run it: `python3 main.py`

## Usage

Run `python3 main.py` and read the output.

## License

MIT — see the LICENSE file.
"""

MIT_TEXT = "MIT License\n\nPermission is hereby granted, free of charge.\n"


def make_project(tmp, files):
    root = Path(tmp)
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")
    return root


def clean_files():
    return {
        "README.md": GOOD_README,
        "LICENSE": MIT_TEXT,
        ".gitignore": ".env\n__pycache__/\nnode_modules/\n",
        "main.py": "print('hello')\n",
        "tests/test_main.py": "import unittest\n",
    }


def findings_by_id(root, allowlist=(), allow_emails=()):
    findings, _ = ls.run_checks(Path(root), list(allowlist), list(allow_emails))
    return findings


def status_of(findings, check_id):
    return [f.status for f in findings if f.check_id == check_id]


class TestReadmeLint(unittest.TestCase):
    def test_missing_readme_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_project(tmp, {"main.py": "x = 1\n"})
            f = findings_by_id(tmp)
            self.assertEqual(status_of(f, "R01"), ["fail"])

    def test_good_readme_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_project(tmp, clean_files())
            f = findings_by_id(tmp)
            for cid in ("R01", "R02", "R03", "R04", "R05", "R06", "R07"):
                self.assertEqual(status_of(f, cid), ["pass"], cid)

    def test_missing_title_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["README.md"] = "No heading here, just a long enough opening line of text.\n"
            make_project(tmp, files)
            self.assertEqual(status_of(findings_by_id(tmp), "R02"), ["fail"])

    def test_missing_install_section_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["README.md"] = "# Demo\n\nDemo does a useful thing for people everywhere.\n"
            make_project(tmp, files)
            self.assertEqual(status_of(findings_by_id(tmp), "R04"), ["fail"])

    def test_placeholder_warns(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["README.md"] = GOOD_README + "\nTODO: finish this section.\n"
            make_project(tmp, files)
            self.assertEqual(status_of(findings_by_id(tmp), "R07"), ["warn"])

    def test_no_license_mention_warns(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["README.md"] = GOOD_README.replace("## License\n\nMIT — see the LICENSE file.\n", "")
            make_project(tmp, files)
            self.assertEqual(status_of(findings_by_id(tmp), "R06"), ["warn"])


class TestLeakScan(unittest.TestCase):
    def test_env_file_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files[".env"] = "DEBUG=true\n"
            make_project(tmp, files)
            self.assertIn("fail", status_of(findings_by_id(tmp), "L01"))

    def test_env_example_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files[".env.example"] = "API_KEY=your_key_here\n"
            make_project(tmp, files)
            self.assertEqual(status_of(findings_by_id(tmp), "L01"), ["pass"])

    def test_private_key_fails_and_redacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["key.txt"] = "-----BEGIN RSA PRIVATE KEY-----\nMIIfake\n"
            make_project(tmp, files)
            f = findings_by_id(tmp)
            self.assertIn("fail", status_of(f, "L02"))

    def test_aws_key_fails_and_redacts(self):
        secret = "AKIA" + "IOSFODNN7EXAMPLE"[:16]
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["config.py"] = f'KEY = "{secret}"\n'
            make_project(tmp, files)
            f = findings_by_id(tmp)
            hits = [x for x in f if x.check_id == "L03" and x.status == "fail"]
            self.assertTrue(hits)
            self.assertNotIn(secret, hits[0].message)
            self.assertIn("AKIA", hits[0].message)

    def test_github_token_fails(self):
        token = "ghp_" + "A" * 36
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["config.py"] = f'TOKEN = "{token}"\n'
            make_project(tmp, files)
            f = findings_by_id(tmp)
            hits = [x for x in f if x.check_id == "L04" and x.status == "fail"]
            self.assertTrue(hits)
            self.assertNotIn(token, hits[0].message)

    def test_jwt_fails(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart"
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["data.json"] = '{"t": "' + jwt + '"}\n'
            make_project(tmp, files)
            self.assertIn("fail", status_of(findings_by_id(tmp), "L05"))

    def test_hardcoded_password_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["app.py"] = 'ADMIN_PASSWORD = "correct-horse-battery"\n'
            make_project(tmp, files)
            self.assertIn("fail", status_of(findings_by_id(tmp), "L06"))

    def test_placeholder_password_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["app.py"] = 'PASSWORD = "your_password_here"\n'
            make_project(tmp, files)
            self.assertEqual(status_of(findings_by_id(tmp), "L06"), ["pass"])

    def test_unquoted_env_secret_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["settings.ini"] = "api_key = sk-live-1234567890abcdef\n"
            make_project(tmp, files)
            self.assertIn("fail", status_of(findings_by_id(tmp), "L06"))

    def test_personal_email_warns_and_allowlist_works(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["app.py"] = 'CONTACT = "someone.real@gmail.com"\n'
            make_project(tmp, files)
            self.assertIn("warn", status_of(findings_by_id(tmp), "L07"))
            f2 = findings_by_id(tmp, allow_emails=["someone.real@gmail.com"])
            self.assertEqual(status_of(f2, "L07"), ["pass"])

    def test_example_email_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["app.py"] = 'CONTACT = "dev@example.com"\n'
            make_project(tmp, files)
            self.assertEqual(status_of(findings_by_id(tmp), "L07"), ["pass"])

    def test_home_path_warns(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["app.py"] = 'DATA = "/home/alice/project/data"\n'
            make_project(tmp, files)
            self.assertIn("warn", status_of(findings_by_id(tmp), "L08"))

    def test_windows_home_path_warns(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["app.py"] = 'DATA = "C:\\\\Users\\\\alice\\\\data"\n'
            make_project(tmp, files)
            self.assertIn("warn", status_of(findings_by_id(tmp), "L08"))

    def test_token_file_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["token.json"] = "{}\n"
            make_project(tmp, files)
            self.assertIn("fail", status_of(findings_by_id(tmp), "L09"))

    def test_clean_project_no_leak_hits(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_project(tmp, clean_files())
            f = findings_by_id(tmp)
            for cid in ("L01", "L02", "L03", "L04", "L05", "L06", "L07", "L08", "L09"):
                self.assertEqual(status_of(f, cid), ["pass"], cid)

    def test_redact_limits_output(self):
        self.assertTrue(ls.redact("abcdefghij").startswith("abcd"))
        self.assertNotIn("efghij", ls.redact("abcdefghij"))
        self.assertEqual(ls.redact("abc"), "****")


class TestHygiene(unittest.TestCase):
    def test_missing_license_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            del files["LICENSE"]
            make_project(tmp, files)
            self.assertEqual(status_of(findings_by_id(tmp), "H01"), ["fail"])

    def test_license_mismatch_warns(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["LICENSE"] = "Apache License\nVersion 2.0\n"
            make_project(tmp, files)
            self.assertEqual(status_of(findings_by_id(tmp), "H02"), ["warn"])

    def test_missing_gitignore_warns(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            del files[".gitignore"]
            make_project(tmp, files)
            self.assertEqual(status_of(findings_by_id(tmp), "H03"), ["warn"])

    def test_partial_gitignore_warns(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files[".gitignore"] = "__pycache__/\n"
            make_project(tmp, files)
            hits = [x for x in findings_by_id(tmp) if x.check_id == "H03"]
            self.assertEqual(hits[0].status, "warn")
            self.assertIn(".env", hits[0].message)

    def test_big_file_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["big.dat"] = b"x" * (11 * 1024 * 1024)
            make_project(tmp, files)
            self.assertEqual(status_of(findings_by_id(tmp), "H04"), ["fail"])

    def test_binary_blob_warns(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["tool.exe"] = b"MZ"
            make_project(tmp, files)
            self.assertEqual(status_of(findings_by_id(tmp), "H05"), ["warn"])

    def test_missing_tests_warns(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            del files["tests/test_main.py"]
            make_project(tmp, files)
            self.assertEqual(status_of(findings_by_id(tmp), "H06"), ["warn"])


class TestPacketAndCli(unittest.TestCase):
    def test_packet_generated(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_project(tmp, clean_files())
            findings, readme_text = ls.run_checks(Path(tmp), [], [])
            counts = ls.summarize(findings)
            packet = ls.build_packet(Path(tmp), findings, readme_text, counts, "READY")
            self.assertIn("Suggested repository description", packet)
            self.assertIn("Suggested topics", packet)
            self.assertIn("Release notes skeleton", packet)
            self.assertIn("Social caption skeleton", packet)
            self.assertIn("Pre-publish checklist", packet)
            self.assertIn("New tool live: Demo", packet)

    def test_description_capped_at_350(self):
        long_readme = "# X\n\n" + ("word " * 200) + "\n"
        desc = ls.derive_description(long_readme, "X")
        self.assertLessEqual(len(desc), 350)

    def test_topics_derived(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_project(tmp, clean_files())
            topics = ls.derive_topics(Path(tmp), GOOD_README)
            self.assertIn("python", topics)

    def test_cli_clean_exit_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_project(tmp, clean_files())
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = ls.main([tmp])
            self.assertEqual(code, 0)
            self.assertIn("Verdict: READY", buf.getvalue())

    def test_cli_leaky_exit_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files[".env"] = "DEBUG=true\n"
            make_project(tmp, files)
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = ls.main([tmp])
            self.assertEqual(code, 1)
            self.assertIn("NOT READY", buf.getvalue())

    def test_cli_strict_warn_exit_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            del files["tests/test_main.py"]
            make_project(tmp, files)
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = ls.main([tmp, "--strict"])
            self.assertEqual(code, 1)

    def test_cli_bad_path_exit_2(self):
        self.assertEqual(ls.main(["/nonexistent/path/xyz"]), 2)

    def test_cli_json_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_project(tmp, clean_files())
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = ls.main([tmp, "--json"])
            self.assertEqual(code, 0)
            data = json.loads(buf.getvalue())
            self.assertEqual(data["tool"], "LaunchSeeker")
            self.assertEqual(data["verdict"], "READY")
            self.assertIn("counts", data)
            self.assertTrue(data["findings"])
            first = data["findings"][0]
            for key in ("check", "category", "status", "message", "evidence"):
                self.assertIn(key, first)

    def test_cli_packet_writes_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_project(tmp, clean_files())
            buf = io.StringIO()
            with redirect_stdout(buf):
                ls.main([tmp, "--packet"])
            self.assertTrue((Path(tmp) / "launch-packet.md").is_file())

    def test_allowlist_suppresses_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = clean_files()
            files["fixtures/.env"] = "DEBUG=true\n"
            make_project(tmp, files)
            self.assertIn("fail", status_of(findings_by_id(tmp), "L01"))
            f2 = findings_by_id(tmp, allowlist=["fixtures/"])
            self.assertEqual(status_of(f2, "L01"), ["pass"])


if __name__ == "__main__":
    unittest.main()
