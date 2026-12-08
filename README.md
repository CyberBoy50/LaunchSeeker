# LaunchSeeker

LaunchSeeker is a Python command-line tool that checks whether a project folder is ready to publish on GitHub — README lint, secret-leak scan, repo hygiene — and writes a launch packet with a repo description, topics, release-notes skeleton, social caption skeleton and a pre-publish checklist.

AUTHORIZED USE ONLY — only scan projects you own or have written permission to test. The operator alone is responsible.

## Quick start (step by step)

1. Download the tool:

```bash
git clone https://github.com/CyberBoy50/LaunchSeeker.git
cd LaunchSeeker
```

Expected result: the `LaunchSeeker` folder now contains `launchseeker.py`, `tests/` and `samples/`.

2. Check it runs:

```bash
python3 launchseeker.py --version
```

Expected output:

```text
LaunchSeeker 1.0.0
```

3. Run the included leaky example (it is supposed to fail):

```bash
python3 launchseeker.py samples/sample-leaky
```

Expected output (real captured run):

```text
LaunchSeeker 1.0.0 — launch-readiness check
Project: samples/sample-leaky
AUTHORIZED USE ONLY — only scan projects you own or have written permission to test. The operator alone is responsible.

== FAIL — blockers (5) ==
  R04 No install / quick-start section heading
  L01 .env file present in project (likely committed secrets)  [.env]
  L04 GitHub token: ghp_********(len 40)  [config.py:4]
  L06 hardcoded secret assignment: hunt********(len 24)  [config.py:5]
  H01 No LICENSE file in project root

== WARN (7) ==
  R05 No usage/example section heading
  R06 README does not state a license
  R07 Placeholder text left in README  [README.md:3]
  L07 personal email address: dev.personal@gmail.com  [config.py:6]
  L08 absolute home-directory path: /home/testuser/  [config.py:7]
  H03 No .gitignore file
  H06 No tests folder or test files found

Summary: 9 pass, 7 warn, 5 fail, 2 info
Verdict: NOT READY
```

Exit code is `1` because blockers were found. Secret values are always redacted (first 4 characters at most).

4. Run the included clean example (it should pass):

```bash
python3 launchseeker.py samples/sample-clean
```

Expected output ends with:

```text
Summary: 22 pass, 0 warn, 0 fail, 1 info
Verdict: READY
```

Exit code is `0`.

5. Run it on your own project and generate a launch packet:

```bash
python3 launchseeker.py /path/to/your-project --packet
```

Expected result: the report prints, and `launch-packet.md` is written into your project folder with a suggested repo description (max 350 characters), topics, a release-notes skeleton, a social caption skeleton and the pre-publish checklist.

## Usage

```bash
python3 launchseeker.py [path] [--json] [--strict] [--packet] [--packet-out FILE]
                        [--allowlist FILE] [--allow-email SUBSTR]
```

- `--json` — machine-readable JSON report (verdict, counts, findings with file:line evidence).
- `--strict` — warnings also block (exit 1).
- `--packet` — write `launch-packet.md` into the project folder.
- `--packet-out FILE` — write the packet to a chosen file.
- `--allowlist FILE` — one path-substring or literal per line; matching findings are suppressed (use for test fixtures).
- `--allow-email SUBSTR` — allow an email substring (repeatable), e.g. your public contact address.

Exit codes: `0` ready, `1` blockers found, `2` usage error. That makes LaunchSeeker usable as a CI gate before publishing.

## What it checks

| ID | Check | Fails when |
|----|-------|-----------|
| R01 | README exists | no README in project root |
| R02 | README title | no `# Title` heading |
| R03 | One-line description | warns when missing |
| R04 | Install / quick-start | no section (fail); section without numbered steps + commands (warn) |
| R05 | Usage / example section | warns when missing |
| R06 | License stated in README | warns when missing |
| R07 | Placeholder text | warns on to-do markers, dummy Latin filler, triple-X and to-be-decided markers |
| R08 | Badges | info only |
| L01 | `.env` files | a real `.env` (not `.env.example`) is present |
| L02 | Private keys | `BEGIN ... PRIVATE KEY` material found |
| L03 | AWS access key IDs | `AKIA...` pattern found |
| L04 | GitHub tokens | `ghp_...` / `github_pat_...` pattern found |
| L05 | JWTs | JWT-shaped string found |
| L06 | Hardcoded secrets | `password`/`api_key`/`secret`/`token` assigned a real-looking value (quoted or env-style) |
| L07 | Personal emails | warns; example/noreply addresses and `--allow-email` are exempt |
| L08 | Absolute home paths | warns on `/home/<user>/`, `/Users/<user>/`, `C:\Users\<user>\` |
| L09 | Credential files | `token.json`, `credentials.json`, `id_rsa`, `*.key` present (fail); `*.pem` warns |
| H01 | LICENSE file | missing |
| H02 | LICENSE vs README | warns when they name different licenses |
| H03 | `.gitignore` coverage | warns when `.env`, `__pycache__` or `node_modules` is not covered |
| H04 | File size | any file over 10 MB |
| H05 | Binary blobs | warns on exe/dll/so/zip-style blobs |
| H06 | Tests present | warns when no tests folder or test files |

Every finding carries `file:line` evidence. Secret values are redacted to the first 4 characters plus length — LaunchSeeker never prints a full secret.

## The launch packet

`--packet` writes `launch-packet.md` containing:

- a suggested repository description derived from your README (capped at 350 characters, with the character count),
- suggested GitHub topics derived from README keywords and file types,
- a release-notes skeleton built from your README headings,
- a social caption skeleton (replace bracketed parts with measured numbers),
- a pre-publish checklist with every check result ticked or open.

## Honest limits

- The leak scan is pattern-based. It catches common secret formats (AWS keys, GitHub tokens, JWTs, private keys, obvious assignments) but can miss novel or split/obfuscated secret formats.
- It scans the working tree only. It does **not** scan git history — a secret committed and later deleted is still in history. Check history separately before publishing (the packet checklist reminds you).
- Files over 2 MB are skipped for content scanning (they are still size-checked by H04).
- Email and home-path findings are warnings by design: some projects legitimately publish a contact email. Use `--allow-email` / `--allowlist` for known-good cases.
- The bundled `samples/sample-leaky` contains inert fake fixtures so the scan has something to find. Running LaunchSeeker on LaunchSeeker itself flags those fixtures — use `--allowlist` with `samples/sample-leaky` for a self-check.

## Development

Run the test suite (39 tests, standard library only):

```bash
python3 -m unittest discover -s tests -v
```

Expected result: `Ran 39 tests ... OK`.

## Credit

LaunchSeeker is Cyber's edition of [zhaomason1991/ship-to-github](https://github.com/zhaomason1991/ship-to-github) (MIT), a launch-packet skill with a README linter and leak scan. This version is rewritten from scratch as a standalone, dependency-free Python CLI: numbered-check report with file:line evidence, redacted leak findings, CI exit codes with a strict mode, JSON output, allowlists, and a generated launch packet (description, topics, release notes, caption, checklist). The original's human sign-off gates are preserved as the packet's pre-publish checklist — LaunchSeeker never pushes or publishes anything itself.

## License

MIT — see the LICENSE file.
