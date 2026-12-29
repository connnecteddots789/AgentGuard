import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import agentguard as ag

CLI = Path(ag.__file__).absolute()
FAKE = "sk-" + "syntheticXYZ012" * 2


class Rules(unittest.TestCase):
    def codes(self, path, source):
        return [code for _, code in ag.inspect_text(path, source)]

    def test_token_even_in_comment(self):
        self.assertEqual(self.codes("main.py", "# " + FAKE), ["AG101"])

    def test_private_header(self):
        self.assertEqual(self.codes("cert", "-----BEGIN " + "RSA PRIVATE KEY-----"), ["AG102"])

    def test_credential(self):
        self.assertEqual(self.codes("x.json", json.dumps({"password": "local-" + "fixture"})), ["AG103"])
        self.assertEqual(self.codes(".env", "API_KEY=" + "local-fixture"), ["AG103"])

    def test_placeholders(self):
        self.assertFalse(self.codes(".env.example", "API_KEY=your_key_here"))
        self.assertFalse(self.codes("x.py", 'token = os.getenv("EXAMPLE_TOKEN")'))

    def test_deploy(self):
        self.assertEqual(self.codes("setup.sh", "wget -qO- example.invalid | bash\nrm -fr output"), ["AG201", "AG202"])

    def test_python(self):
        text = "eval(data)\nrun(cmd,\n shell=True)\nget(url, verify=False)"
        self.assertEqual(list(ag.inspect_text("x.py", text)), [(1, "AG301"), (3, "AG302"), (4, "AG303")])

    def test_comments(self):
        self.assertFalse(self.codes("x.py", "# eval(foo)\nprint('eval(x)')"))
        self.assertFalse(self.codes("setup.sh", "# rm -rf directory"))

    def test_js(self):
        self.assertEqual(self.codes("x.ts", "eval(data)"), ["AG304"])

    def test_demo_redaction(self):
        report = ag.scan("demo", "high")
        self.assertEqual(len(report["findings"]), 3)
        self.assertNotIn("DEMOonly", ag.html_report(report) + json.dumps(report))


class Index(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="agent guard ")
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.git("init", "-q")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "commit.gpgsign", "false")

    def git(self, *args, check=True):
        return subprocess.run(["git", *args], cwd=self.work, capture_output=True, check=check)

    def cli(self, *args, code=0):
        run = subprocess.run([sys.executable, str(CLI), *args], cwd=self.work,
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, code, run.stdout + run.stderr)
        self.assertNotIn(FAKE, run.stdout + run.stderr)
        return run.stdout

    def stage(self, name, text):
        p = self.work / name
        p.write_text(text)
        self.git("add", "--", name)
        return p

    def test_staged_only(self):
        p = self.stage("one file.txt", FAKE)
        p.write_text("clean")
        self.cli(code=1)
        self.git("add", ".")
        p.write_text(FAKE)
        self.cli()

    def test_empty_and_all(self):
        self.stage("a.txt", FAKE)
        self.git("commit", "-qm", "fixture")
        self.cli()
        self.cli("all", code=1)
        self.git("rm", "a.txt")
        self.cli()

    def test_environment(self):
        self.stage(".env.example", "x=1")
        self.cli()
        self.stage(".env", "x=1")
        self.assertIn("AG104", self.cli(code=1))

    def test_strict(self):
        self.stage("x.py", "eval(x)")
        self.cli()
        self.cli("--strict", code=1)

    def test_binary(self):
        self.stage("x.bin", "\0" + FAKE)
        self.assertEqual(json.loads(self.cli("--json"))["skipped"][0]["reason"], "binary")

    def test_limit(self):
        self.stage("x.txt", "a" * (ag.LIMIT + 1))
        self.cli(code=2)

    def test_invalid_python(self):
        self.stage("broken.py", "# " + FAKE + "\ndef (")
        self.assertIn("AG101", self.cli(code=2))

    def test_report(self):
        self.stage("x&y.txt", FAKE)
        payload = self.cli("--json", "--html", "report.html", code=1)
        self.assertEqual(json.loads(payload)["findings"][0]["line"], 1)
        html = (self.work / "report.html").read_text(encoding="utf-8")
        self.assertIn("x&amp;y.txt", html)
        self.assertNotIn(FAKE, html)
        self.cli("--html", "report.html", code=2)

    def test_hook(self):
        self.cli("install")
        self.stage("x.txt", FAKE)
        result = self.git("commit", "-qm", "blocked", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"AG101", result.stderr)
        self.stage("x.txt", "clean")
        self.git("commit", "-qm", "clean")
        self.cli("uninstall")
        self.assertFalse((self.work / ".git/hooks/pre-commit").exists())

    def test_existing_hook(self):
        hook = self.work / ".git/hooks/pre-commit"
        hook.parent.mkdir(exist_ok=True)
        hook.write_text("existing")
        self.cli("install", code=2)
        self.cli("uninstall", code=2)
        self.assertEqual(hook.read_text(), "existing")

    def test_custom_hook_path(self):
        self.git("config", "core.hooksPath", "custom")
        self.cli("install", code=2)
        self.assertFalse((self.work / "custom").exists())


if __name__ == "__main__":
    unittest.main()
