"""AgentGuard checks Git index blobs without executing project code."""
import argparse
import ast
from html import escape
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys

VERSION = "0.1.0"
LIMIT = 2 * 1024 * 1024
RULES = {
    "AG101": ("high", "Possible API token", "Use a secret store. Rotate the credential if exposed."),
    "AG102": ("high", "Private key header", "Keep private keys outside the repository."),
    "AG103": ("high", "Literal credential", "Load credentials at runtime and commit only placeholder settings."),
    "AG104": ("high", "Environment file", "Keep local environment files out of Git."),
    "AG201": ("high", "Download piped to a shell", "Review and verify the download before running it."),
    "AG202": ("high", "Recursive forced removal", "Check the target and limit the deletion scope."),
    "AG301": ("review", "Dynamic Python execution", "Prefer structured parsing or an explicit operation allowlist."),
    "AG302": ("review", "Shell invocation", "Use an argument list and avoid passing user input to a shell."),
    "AG303": ("review", "TLS verification disabled", "Enable verification and configure a trusted CA bundle."),
    "AG304": ("review", "Dynamic JavaScript execution", "Parse data or dispatch to known functions."),
}

TOKEN = re.compile(r"(?<![\w-])(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[\w]{35,}|AKIA[A-Z0-9]{16}|xox[baprs]-[\w-]{20,})")
KEY = re.compile(r"-----BEGIN (?:OPENSSH |RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY-----")
ASSIGN = re.compile(
    r"""(?ix)(?<!\w)(?:\w{1,40}_)?(?:api[_-]?key|access[_-]?token|auth[_-]?token|token|password|passwd|secret|client[_-]?secret)["']?\s*[:=]\s*"""
    r"""(?:(["'])([^"'\r\n]{8,})\1|([A-Za-z0-9_+/=.-]{8,}))"""
)
PIPE = re.compile(r"\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sudo\s+)?(?:/bin/)?(?:ba|z|k)?sh\b")
REMOVE = re.compile(r"(?:^|[;&|( \t])(?:/bin/)?rm\s+((?:-{1,2}[a-zA-Z-]+\s+)+)")
JS = re.compile(r"\b(?:eval|new\s+Function)\s*\(")
SHELL = {".sh", ".bash", ".zsh", ".yml", ".yaml", ".mk"}
ENV = {".env.example", ".env.sample", ".env.template", ".env.dist"}


def is_env(path):
    name = Path(path).name.lower()
    return name == ".env" or name.startswith(".env.")


def literal(line, config):
    for match in ASSIGN.finditer(line):
        value = match[2] or match[3]
        if not match[2] and not config:
            continue
        if value.lower().startswith(("example", "placeholder", "your_", "changeme", "replace_me", "dummy", "$", "{{", "<")):
            continue
        if len(set(value)) > 2:
            return True
    return False


def python_rules(source):
    for call in ast.walk(ast.parse(source)):
        if not isinstance(call, ast.Call):
            continue
        func = call.func
        name = getattr(func, "id", None) or getattr(func, "attr", "")
        if name in {"eval", "exec"}:
            yield call.lineno, "AG301"
        if name in {"system", "popen"} and isinstance(func, ast.Attribute) and getattr(func.value, "id", "") == "os":
            yield call.lineno, "AG302"
        for arg in call.keywords:
            if not isinstance(arg.value, ast.Constant):
                continue
            if arg.arg == "shell" and arg.value.value is True:
                yield arg.lineno, "AG302"
            if arg.arg == "verify" and arg.value.value is False:
                yield arg.lineno, "AG303"


def inspect_text(path, source):
    suffix = Path(path).suffix.lower()
    name = Path(path).name.lower()
    config = is_env(path) or suffix in {".env", ".yml", ".yaml", ".ini", ".cfg", ".conf", ".properties"}
    shell = suffix in SHELL or name in {"dockerfile", "makefile"} or (
        source.startswith("#!") and "sh" in source[:120].split("\n")[0])
    for number, line in enumerate(source.split("\n"), 1):
        if TOKEN.search(line):
            yield number, "AG101"
        elif KEY.search(line):
            yield number, "AG102"
        elif literal(line, config):
            yield number, "AG103"
        if line.lstrip().startswith(("#", "//")):
            continue
        if shell:
            if PIPE.search(line):
                yield number, "AG201"
            for match in REMOVE.finditer(line):
                flags = match[1].lower().replace("--recursive", "-r").replace("--force", "-f")
                if "r" in flags and "f" in flags:
                    yield number, "AG202"
        if suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"} and JS.search(line):
            yield number, "AG304"
    if suffix == ".py":
        yield from python_rules(source)


def git(*args):
    return subprocess.run(["git", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          check=True, timeout=30).stdout


def entries(all_files):
    if all_files:
        for item in git("ls-files", "--full-name", "--stage", "-z").split(b"\0"):
            if item:
                meta, path = item.split(b"\t", 1)
                mode, oid, stage = meta.split()
                yield path, mode, oid, stage != b"0"
    else:
        data = git("diff", "--cached", "--raw", "--no-abbrev", "--no-renames",
                   "--no-ext-diff", "--no-textconv", "--no-relative", "-z", "--").split(b"\0")
        for meta, path in zip(data[::2], data[1::2]):
            _, mode, _, oid, state = meta.split()
            if state != b"D":
                yield path, mode, oid, state == b"U"


def collect(mode):
    if mode == "demo":
        yield "settings.env", 'API_KEY="' + "sk-" + "DEMOonly123" * 3 + '"', None
        yield "deploy.sh", "curl https://example.invalid/setup " + "| sh", None
        yield "client.py", "client.get(url,\n    verify=" + "False)", None
        yield "main.py", "print('Hello')", None
        return
    git("rev-parse", "--show-toplevel")
    for raw, kind, oid, conflict in entries(mode == "all"):
        path = json.dumps(os.fsdecode(raw), ensure_ascii=True)[1:-1]
        if conflict:
            yield path, None, "unmerged"
        elif not kind.startswith(b"100"):
            yield path, None, "link or submodule"
        elif int(git("cat-file", "-s", oid.decode())) > LIMIT:
            yield path, None, "over 2 MiB"
        else:
            blob = git("cat-file", "blob", oid.decode())
            if b"\0" in blob:
                yield path, None, "binary"
                continue
            try:
                yield path, blob.decode("utf-8-sig"), None
            except UnicodeDecodeError:
                yield path, None, "non-UTF-8"


def scan(mode, threshold):
    findings, skipped = [], []
    count = 0
    for path, source, reason in collect(mode):
        hits = set()
        if is_env(path) and Path(path).name.lower() not in ENV:
            hits.add((1, "AG104"))
        if reason:
            skipped.append(dict(path=path, reason=reason))
        else:
            count += 1
            try:
                hits.update(inspect_text(path, source))
            except (SyntaxError, RecursionError, ValueError):
                skipped.append(dict(path=path, reason="Python syntax analysis incomplete"))
        for line, code in sorted(hits):
            level, title, fix = RULES[code]
            findings.append(dict(path=path, line=line, rule=code, level=level, title=title, fix=fix))
    findings.sort(key=lambda f: (f["level"], f["path"], f["line"]))
    blocked = any(f["level"] == "high" or threshold == "review" for f in findings)
    incomplete = any(s["reason"] not in {"binary", "link or submodule"} for s in skipped)
    return dict(mode=mode, threshold=threshold, scanned=count, findings=findings, skipped=skipped,
                exit_code=2 if incomplete else int(blocked))


def render(report):
    status = ["PASS", "BLOCK", "INCOMPLETE"][report["exit_code"]]
    print(f"AgentGuard {VERSION} | {report['mode']} | {report['scanned']} scanned | {status}")
    for f in report["findings"]:
        print(f"{f['level'].upper():6} {f['rule']}  {f['path']}:{f['line']}  {f['title']}\n              {f['fix']}")
    for s in report["skipped"]:
        print(f"SKIP   {s['path']}  ({s['reason']})")
    print(f"{len(report['findings'])} findings | {len(report['skipped'])} skipped or partial")


def html_report(report):
    high = sum(f["level"] == "high" for f in report["findings"])
    status = ["Passed", "Commit blocked", "Incomplete scan"][report["exit_code"]]
    rows = []
    for f in report["findings"]:
        rows.append(f"""<article><div><b class="{f['level']}">{f['level'].upper()}</b>
        <code>{f['rule']}</code></div><div><strong>{f['title']}</strong>
        <p>{f['fix']}</p></div><code>{escape(f['path'])}:{f['line']}</code></article>""")
    for item in report["skipped"]:
        rows.append(f'<article><b>SKIP</b><span>{escape(item["reason"])}</span><code>{escape(item["path"])}</code></article>')
    return """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>AgentGuard • Scan report</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#101622;color:#f1f5fa;font:16px/1.5 system-ui,sans-serif}
main{width:min(1040px,92%);margin:5vh auto}header,section,article{display:flex;align-items:center;justify-content:space-between;gap:16px}
header{padding:18px 0;border-bottom:1px solid #38445a;color:#65e1c4;font-weight:700;font-size:20px}
code,b{font:14px/1.6 monospace;color:#b8c8dd;overflow-wrap:anywhere}header code{text-align:right}
h1{font-size:clamp(32px,5vw,54px);letter-spacing:-.04em;margin:32px 0 14px}
section{background:#1b2638;padding:22px;border-radius:12px;margin-bottom:28px;flex-wrap:wrap}
section div{flex:1;min-width:95px;color:#b8c8dd}em{display:block;font:700 32px system-ui;color:white}
article{display:grid;grid-template-columns:110px 1fr 23%;border-bottom:1px solid #38445a;padding:23px 0}
article div code{display:block}b{font-weight:bold}.high{color:#ff998b}.review{color:#ffda80}
p,footer{margin:5px 0;color:#b8c8dd}footer{margin-top:30px;font-size:14px}
@media(max-width:650px){article{grid-template-columns:1fr;gap:8px}article div code{display:inline}section div{min-width:38%}}
</style><main>""" + f"""
<header>◈ AgentGuard <code>{report['mode'].upper()} / v{VERSION}</code></header>
<h1>{status}</h1>
<section><div><em>{report['scanned']}</em>Files scanned</div><div><em class="high">{high}</em>High</div>
<div><em class="review">{len(report['findings'])-high}</em>Review</div>
<div><em>{len(report['skipped'])}</em>Skipped or partial</div></section>
{''.join(rows) or '<p>No matching patterns.</p>'}
<footer>Blocking threshold · {report['threshold']} &nbsp; / &nbsp; Source lines omitted.
Review flagged locations locally. A passing result does not guarantee safety.</footer></main></html>"""


def hook_path():
    def resolve_git_path(*args):
        raw = git("rev-parse", "--path-format=absolute", *args)
        return Path(os.fsdecode(raw.rstrip(b"\n"))).resolve()

    common = resolve_git_path("--git-common-dir")
    path = common / "hooks" / "pre-commit"
    if path.parent.is_symlink() or path.is_symlink():
        raise ValueError("symbolic hook path")
    if resolve_git_path("--git-path", "hooks/pre-commit") != path:
        raise ValueError("custom hooks")
    return path


def hook(action):
    path = hook_path()
    command = " -I ".join(shlex.quote(Path(p).absolute().as_posix()) for p in (sys.executable, __file__))
    body = "#!/bin/sh\n# AgentGuard managed hook\nexec " + command + " staged\n"
    if action == "install":
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(body)
        path.chmod(0o755)
        print("Installed an AgentGuard pre-commit hook for this repository.")
    else:
        if path.is_symlink() or path.read_text(encoding="utf-8") != body:
            raise ValueError("unmanaged hook")
        path.unlink()
        print("Removed the AgentGuard hook.")
    return 0


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("mode", nargs="?", default="staged",
                     choices=["staged", "all", "demo", "install", "uninstall", "rules"])
    cli.add_argument("--strict", action="store_true", help="Block review findings too")
    cli.add_argument("--json", action="store_true", help="Emit a machine-readable report")
    cli.add_argument("--html", type=Path, metavar="NEW_FILE", help="Write a standalone HTML report")
    cli.add_argument("--version", action="version", version=VERSION)
    args = cli.parse_args(argv)
    try:
        if args.mode in {"install", "uninstall"}:
            return hook(args.mode)
        if args.mode == "rules":
            for code, (level, title, _) in RULES.items():
                print(f"{code}  {level:6}  {title}")
            return 0
        report = scan(args.mode, "review" if args.strict else "high")
        if args.html:
            with args.html.open("x", encoding="utf-8") as output:
                output.write(html_report(report))
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            render(report)
        return report["exit_code"]
    except FileExistsError:
        print("AgentGuard refused to overwrite an existing hook or report.", file=sys.stderr)
    except (OSError, subprocess.SubprocessError, ValueError):
        print("AgentGuard could not complete the operation. Check Git, file access and hook configuration.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
