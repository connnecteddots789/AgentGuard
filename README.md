# AgentGuard

**See what your coding assistant is about to commit.** A local Git check for possible credentials, risky shell commands and code that deserves a closer look.

AgentGuard reads snapshots from the Git index. If you staged a token and then removed it in your editor, the staged copy still gets flagged. Source lines and matched values stay out of diagnostics. No API key, model or third-party runtime library is required.

## Interactive playground

Try the interactive security scanner with synthetic examples, text-file uploads, a findings dashboard and JSON export. Browser scanning uses text heuristics rather than the CLI's Git index and Python AST analysis.

[Open the browser playground](https://connnecteddots789.github.io/AgentGuard/). To run it locally, serve the `docs/` directory with `python -m http.server 8000 --directory docs` and open `http://localhost:8000/`. Files are processed in the browser; review anything you export.

## Try it in a minute

Use Python 3.10+ and Git 2.31+. From the extracted project folder run

    python -I agentguard.py demo --html demo.html

The demo intentionally exits with code 1. Open the new HTML file in your browser to see the three synthetic findings. The example never runs a shell command from the fixture.

| Level | Location | Finding |
| --- | --- | --- |
| High | deploy.sh, line 1 | Download piped to a shell |
| High | settings.env, line 1 | Possible API token |
| Review | client.py, line 2 | TLS verification disabled |

## Check your repository

Install the CLI from this directory with the same Python interpreter you plan to keep using.

    python -m pip install .
    agentguard --version

Or use the single file directly. From your own repository, run the following with the actual path to the downloaded script.

    python -I /path/to/AgentGuard/agentguard.py staged

The following examples use the installed CLI. Run them inside a trusted Git working tree.

| Command | What it does |
| --- | --- |
| agentguard | Check full staged versions of added and modified files, including pre-existing lines |
| agentguard all | Check every indexed file, including unchanged files |
| agentguard staged --strict | Block review findings alongside high findings |
| agentguard staged --json | Write structured results to standard output |
| agentguard all --html agentguard-report.html | Create a standalone report at a new path |
| agentguard rules | List the built-in rules |
| agentguard install | Install a local pre-commit check for this repository |
| agentguard uninstall | Remove the unchanged hook installed by this copy |

To resolve a finding, review the line locally, edit the file, stage the fix and rerun AgentGuard. If a real credential has already been exposed, rotate it with its provider.

## Automatic checks

Run the following in the target repository after reviewing the results manually.

    agentguard install

Git now invokes the staged check during a normal commit. The hook points to the local Python interpreter and script, so keep both available. Uninstall before moving either. Linked worktrees share the hooks directory. Existing hooks, symlinks and custom hook paths are left alone. If you manage your own hook, call the CLI from it and propagate the exit code.

| Exit | Meaning |
| --- | --- |
| 0 | No findings at the selected threshold |
| 1 | At least one blocking finding |
| 2 | Error or incomplete check, including oversized files, invalid UTF-8 or incomplete Python parsing |

Binary blobs containing NUL bytes, symlinks and submodules are listed as skips. Those skips alone do not block a commit. Reports include filenames and line numbers. Check paths for sensitive information before sharing a report.

## What gets checked

- **AG101–104** look for token prefixes, private key headers, literal credentials and local environment filenames. Common example environment filenames still get content checks.
- **AG201–202** flag selected download-to-shell pipelines and forced recursive deletion in shell scripts, Makefiles, Dockerfiles and YAML.
- **AG301–303** inspect Python syntax for dynamic execution, shell calls and disabled verification.
- **AG304** checks JavaScript and TypeScript text for dynamic execution.

This is a small, heuristic review aid. Matches can be benign, and secrets without a recognized pattern can be missed. The scanner does not validate credentials, determine who wrote code, inspect dependencies or scan earlier commits. Untracked files and unstaged edits are outside the index. Files larger than 2 MiB require separate review. Only run Git in repositories you trust.

## Contributing

    python -m unittest discover -s tests -v
    python -I agentguard.py all --strict

Regression tests use temporary repositories and synthetic values. Include a match and a benign counterexample for each rule change. Keep credentials, private reports and proprietary source out of issues. A GitHub Actions workflow runs the suite and the strict self-check on pushes and pull requests.

## License

[MIT](LICENSE) · Chinmay Pujari
