#!/usr/bin/env python3
"""LaunchSeeker — launch-readiness checker and launch-packet generator.

Point it at a project folder before you publish it. LaunchSeeker lints the
README, scans for leaked secrets (values always redacted in output), checks
repo hygiene, and can write a launch-packet.md with a suggested repo
description, topics, release-notes skeleton, social caption skeleton and a
pre-publish checklist.

AUTHORIZED USE ONLY — only scan projects you own or have written permission
to test. The operator alone is responsible.

Standard library only. Python 3.10+.
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

VERSION = "1.0.0"

DISCLAIMER = (
    "AUTHORIZED USE ONLY — only scan projects you own or have written "
    "permission to test. The operator alone is responsible."
)

SKIP_DIRS = {
    ".git", "__pycache__", "node_modules", "venv", ".venv", ".tox",
    ".mypy_cache", ".pytest_cache", "dist", "build", ".idea", ".vscode",
}
TEXT_EXTS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".c", ".h", ".cpp", ".cs",
    ".go", ".rs", ".rb", ".php", ".sh", ".bash", ".zsh", ".ps1", ".bat",
    ".md", ".txt", ".rst", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg",
    ".conf", ".env", ".xml", ".html", ".css", ".sql", ".properties", ".gradle",
    ".tf", ".dockerfile", "",
}
BINARY_WARN_EXTS = {".exe", ".dll", ".so", ".dylib", ".bin", ".zip", ".tar",
                    ".gz", ".7z", ".rar", ".msi", ".deb", ".rpm", ".class", ".jar"}
MAX_SCAN_BYTES = 2 * 1024 * 1024
MAX_FILE_BYTES = 10 * 1024 * 1024

PLACEHOLDER_VALUES = (
    "your_", "your-", "example", "placeholder", "changeme", "change-me",
    "xxx", "<", "${", "test", "fake", "dummy", "sample", "todo", "none",
    "null", "redacted", "insert", "replace",
)
LICENSE_WORDS = {
    "mit": "MIT", "apache": "Apache-2.0", "bsd": "BSD", "gpl": "GPL",
    "lgpl": "LGPL", "mpl": "MPL-2.0", "unlicense": "Unlicense",
}
TOPIC_KEYWORDS = {
    "python": ("python", ".py"), "javascript": ("javascript", ".js"),
    "typescript": ("typescript", ".ts"), "cli": ("command-line", "cli", "argparse"),
    "security": ("security", "vulnerab", "pentest", "scanner"),
    "devsecops": ("devsecops", "ci/cd", "pipeline"),
    "open-source": ("open source", "open-source"),
    "automation": ("automat", "workflow"),
    "linter": ("lint", "static analysis"),
    "secret-scanning": ("secret", "credential", "leak"),
    "documentation": ("readme", "documentation"),
    "developer-tools": ("developer", "dev tool"),
    "github": ("github", "repository", "repo"),
    "testing": ("test", "coverage"),
    "api": ("api", "rest", "endpoint"),
    "web": ("web", "http", "website"),
    "network": ("network", "packet", "dns"),
    "ai": ("ai ", "llm", "machine learning"),
    "data": ("data", "csv", "json"),
    "productivity": ("productivity", "launch"),
}

# Leak patterns: (check_id, label, regex, status)
LEAK_PATTERNS = [
    ("L02", "private key material",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"), "fail"),
    ("L03", "AWS access key id",
     re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "fail"),
    ("L04", "GitHub token",
     re.compile(r"\b(?:ghp_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{36,})\b"), "fail"),
    ("L05", "JSON Web Token",
     re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "fail"),
    ("L06", "hardcoded secret assignment",
     re.compile(r"(?i)[\w-]*(api[_-]?key|client[_-]?secret|secret|password|passwd|auth[_-]?token|access[_-]?token|token)\s*[:=]\s*['\"]([^'\"]{8,})['\"]"), "fail"),
    ("L07", "personal email address",
     re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "warn"),
    ("L08", "absolute home-directory path",
     re.compile(r"(?:/home/[a-z][\w.-]*/|/Users/[\w.-]+/|[A-Za-z]:\\{1,2}Users\\{1,2}[\w.-]+\\{1,2})"), "warn"),
]
TOKEN_FILENAMES = {"token.json", "credentials.json", ".credentials", "id_rsa",
                   "id_ed25519", "id_ecdsa", ".envrc"}


def redact(value: str) -> str:
    """Show at most the first 4 characters of a secret."""
    if len(value) <= 4:
        return "****"
    return value[:4] + "*" * 8 + f"(len {len(value)})"


def is_placeholder_value(value: str) -> bool:
    v = value.strip().lower()
    return any(p in v for p in PLACEHOLDER_VALUES)


class Finding:
    def __init__(self, check_id, category, status, message, evidence=""):
        self.check_id = check_id
        self.category = category
        self.status = status  # pass | warn | fail | info
        self.message = message
        self.evidence = evidence

    def to_dict(self):
        return {
            "check": self.check_id,
            "category": self.category,
            "status": self.status,
            "message": self.message,
            "evidence": self.evidence,
        }


def iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            yield Path(dirpath) / name


def rel(root: Path, path: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def read_text(path: Path):
    try:
        data = path.read_bytes()[:MAX_SCAN_BYTES]
        return data.decode("utf-8", errors="ignore")
    except OSError:
        return ""


def find_readme(root: Path):
    for name in ("README.md", "README.rst", "README.txt", "README"):
        p = root / name
        if p.is_file():
            return p
    for p in root.iterdir():
        if p.is_file() and p.name.lower().startswith("readme"):
            return p
    return None


def detect_license_name(text: str):
    low = text.lower()
    for word, name in LICENSE_WORDS.items():
        if word in low:
            return name
    return None


# ---------------------------------------------------------------- README lint

def check_readme(root: Path, findings):
    readme = find_readme(root)
    if readme is None:
        findings.append(Finding("R01", "readme", "fail",
                                "No README file found in project root"))
        return None, ""
    text = read_text(readme)
    rname = rel(root, readme)
    findings.append(Finding("R01", "readme", "pass", f"README found: {rname}"))

    lines = text.splitlines()
    title = None
    title_line = 0
    for i, line in enumerate(lines, 1):
        if re.match(r"^#\s+\S", line):
            title = line[2:].strip()
            title_line = i
            break
    if title:
        findings.append(Finding("R02", "readme", "pass",
                                f"Title present: {title!r}", f"{rname}:{title_line}"))
    else:
        findings.append(Finding("R02", "readme", "fail",
                                "README has no top-level '# Title' heading"))

    description = ""
    for i, line in enumerate(lines, 1):
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("![") or s.startswith("[!["):
            continue
        if len(s) >= 20:
            description = s
            findings.append(Finding("R03", "readme", "pass",
                                    "One-line description present", f"{rname}:{i}"))
            break
    if not description:
        findings.append(Finding("R03", "readme", "warn",
                                "No one-line description after the title"))

    low = text.lower()
    has_install = bool(re.search(r"^#{1,4}.*(install|quick start|getting started|setup)", text, re.I | re.M))
    numbered = bool(re.search(r"^\s*1[.)]\s+\S", text, re.M)) and bool(re.search(r"^\s*2[.)]\s+\S", text, re.M))
    has_command = ("```" in text or
                   bool(re.search(r"^\s*\d+[.)][^\n]*`[^`\n]+`", text, re.M)))
    if not has_install:
        findings.append(Finding("R04", "readme", "fail",
                                "No install / quick-start section heading"))
    elif not numbered or not has_command:
        findings.append(Finding("R04", "readme", "warn",
                                "Install section exists but lacks numbered steps with commands"))
    else:
        findings.append(Finding("R04", "readme", "pass",
                                "Install/quick-start section with numbered steps and commands"))

    has_usage = bool(re.search(r"^#{1,4}.*(usage|example|how to use|running)", text, re.I | re.M))
    if has_usage:
        findings.append(Finding("R05", "readme", "pass", "Usage/example section present"))
    else:
        findings.append(Finding("R05", "readme", "warn",
                                "No usage/example section heading"))

    lic = None
    m = re.search(r"(?im)^#{1,4}.*licen[cs]e.*$|licen[cs]ed under|under the (\w+) licen[cs]e", text)
    if "licen" in low:
        lic = detect_license_name(text)
        findings.append(Finding("R06", "readme", "pass",
                                f"License stated in README ({lic or 'mentioned'})"))
    else:
        findings.append(Finding("R06", "readme", "warn",
                                "README does not state a license"))

    placeholders = []
    for i, line in enumerate(lines, 1):
        if re.search(r"\bTODO\b|\blorem ipsum\b|\bXXX\b|\bTBD\b", line, re.I):
            placeholders.append(f"{rname}:{i}")
    if placeholders:
        findings.append(Finding("R07", "readme", "warn",
                                "Placeholder text left in README",
                                ", ".join(placeholders[:5])))
    else:
        findings.append(Finding("R07", "readme", "pass", "No placeholder text (TODO/lorem/XXX)"))

    badges = len(re.findall(r"\[!\[|!\[.*\]\(https?://[^)]*(?:badge|shields)", text))
    findings.append(Finding("R08", "readme", "info",
                            f"Badges: {badges} (optional)"))
    return readme, text


# ------------------------------------------------------------------ leak scan

def check_leaks(root: Path, findings, allowlist, allow_emails):
    hits = {cid: 0 for cid, *_ in LEAK_PATTERNS}
    hits.update({"L01": 0, "L09": 0})

    def suppressed(evidence_text, path_text):
        for entry in allowlist:
            if entry and (entry in path_text or entry in evidence_text):
                return True
        return False

    for path in iter_files(root):
        r = rel(root, path)
        name = path.name
        low_name = name.lower()

        # L01: committed .env
        if (low_name == ".env" or (low_name.startswith(".env.") and
                low_name not in (".env.example", ".env.sample", ".env.template"))):
            if not suppressed(r, r):
                findings.append(Finding("L01", "leaks", "fail",
                                        ".env file present in project (likely committed secrets)", r))
                hits["L01"] += 1
        # L09: token / key files
        if low_name in TOKEN_FILENAMES or path.suffix.lower() == ".key":
            if not suppressed(r, r):
                findings.append(Finding("L09", "leaks", "fail",
                                        f"Credential/token file present: {name}", r))
                hits["L09"] += 1
        elif path.suffix.lower() == ".pem":
            if not suppressed(r, r):
                findings.append(Finding("L09", "leaks", "warn",
                                        f"PEM file present (check it is a public cert only): {name}", r))
                hits["L09"] += 1

        if path.suffix.lower() not in TEXT_EXTS and low_name not in (".env",):
            continue
        if path.stat().st_size > MAX_SCAN_BYTES:
            continue
        text = read_text(path)
        if not text:
            continue
        for cid, label, pattern, status in LEAK_PATTERNS:
            for m in pattern.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                evidence = f"{r}:{line_no}"
                if cid == "L06":
                    value = m.group(2)
                    if is_placeholder_value(value):
                        continue
                    shown = redact(value)
                elif cid == "L07":
                    email = m.group(0)
                    elow = email.lower()
                    if any(s in elow for s in ("example.", "noreply", "no-reply",
                                               "test@", "@test", "users.noreply.github.com")):
                        continue
                    if any(a.lower() in elow for a in allow_emails):
                        continue
                    shown = email
                elif cid == "L08":
                    shown = m.group(0)
                else:
                    shown = redact(m.group(0))
                if suppressed(shown, r):
                    continue
                findings.append(Finding(cid, "leaks", status,
                                        f"{label}: {shown}", evidence))
                hits[cid] += 1

        # L06 (unquoted): KEY=value lines in env/config-style files
        if low_name.startswith(".env") or path.suffix.lower() in (
                ".ini", ".cfg", ".properties", ".yaml", ".yml", ".toml"):
            for m in re.finditer(
                    r"(?im)^\s*(?:export\s+)?[\w-]*(api[_-]?key|secret|password|passwd|token)[\w-]*\s*[:=]\s*([^\s'\"]{8,})\s*$",
                    text):
                value = m.group(2)
                if is_placeholder_value(value):
                    continue
                line_no = text.count("\n", 0, m.start()) + 1
                shown = redact(value)
                if suppressed(shown, r):
                    continue
                findings.append(Finding(
                    "L06", "leaks", "fail",
                    f"hardcoded secret assignment: {shown}", f"{r}:{line_no}"))
                hits["L06"] += 1

    labels = {"L01": ".env files", "L09": "credential/token files"}
    labels.update({cid: label for cid, label, _, _ in LEAK_PATTERNS})
    for cid in sorted(hits):
        if hits[cid] == 0:
            findings.append(Finding(cid, "leaks", "pass",
                                    f"No {labels[cid]} found"))


# --------------------------------------------------------------- repo hygiene

def check_hygiene(root: Path, findings, readme_text):
    license_file = None
    for name in ("LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "LICENCE.md", "COPYING"):
        p = root / name
        if p.is_file():
            license_file = p
            break
    if license_file is None:
        findings.append(Finding("H01", "hygiene", "fail", "No LICENSE file in project root"))
        findings.append(Finding("H02", "hygiene", "info",
                                "License/README match not checked (no LICENSE file)"))
    else:
        findings.append(Finding("H01", "hygiene", "pass",
                                f"LICENSE file present: {license_file.name}"))
        file_lic = detect_license_name(read_text(license_file))
        readme_lic = detect_license_name(readme_text) if readme_text else None
        if file_lic and readme_lic and file_lic != readme_lic:
            findings.append(Finding("H02", "hygiene", "warn",
                                    f"LICENSE file looks like {file_lic} but README claims {readme_lic}"))
        elif file_lic:
            findings.append(Finding("H02", "hygiene", "pass",
                                    f"LICENSE ({file_lic}) consistent with README claim"))
        else:
            findings.append(Finding("H02", "hygiene", "info",
                                    "Could not identify license type from LICENSE file text"))

    gitignore = root / ".gitignore"
    if not gitignore.is_file():
        findings.append(Finding("H03", "hygiene", "warn", "No .gitignore file"))
    else:
        gi = read_text(gitignore)
        missing = [p for p in (".env", "__pycache__", "node_modules") if p not in gi]
        if missing:
            findings.append(Finding("H03", "hygiene", "warn",
                                    ".gitignore does not cover: " + ", ".join(missing)))
        else:
            findings.append(Finding("H03", "hygiene", "pass",
                                    ".gitignore covers .env, __pycache__, node_modules"))

    big = []
    blobs = []
    has_tests = False
    for path in iter_files(root):
        r = rel(root, path)
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > MAX_FILE_BYTES:
            big.append(f"{r} ({size / (1024*1024):.1f} MB)")
        if path.suffix.lower() in BINARY_WARN_EXTS:
            blobs.append(r)
        if ("tests" in path.parts or "test" in path.parts or
                path.name.startswith("test_") or path.name.endswith("_test.py") or
                path.name.endswith(".test.js")):
            has_tests = True

    if big:
        findings.append(Finding("H04", "hygiene", "fail",
                                "Files over 10 MB present", ", ".join(big[:5])))
    else:
        findings.append(Finding("H04", "hygiene", "pass", "No file over 10 MB"))

    if blobs:
        findings.append(Finding("H05", "hygiene", "warn",
                                "Binary/archive blobs present (confirm they belong in the repo)",
                                ", ".join(blobs[:5])))
    else:
        findings.append(Finding("H05", "hygiene", "pass", "No binary/archive blobs"))

    if has_tests:
        findings.append(Finding("H06", "hygiene", "pass", "Tests present"))
    else:
        findings.append(Finding("H06", "hygiene", "warn", "No tests folder or test files found"))


# ------------------------------------------------------------------- packet

def derive_description(readme_text: str, project_name: str) -> str:
    desc = ""
    for line in readme_text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("![") or s.startswith("[!["):
            continue
        if len(s) >= 20:
            desc = re.sub(r"[*_`\[\]()]", "", s)
            break
    if not desc:
        desc = f"{project_name} — see README for details."
    if len(desc) > 350:
        desc = desc[:347].rstrip() + "..."
    return desc


def derive_topics(root: Path, readme_text: str):
    hay = readme_text.lower()
    exts = set()
    for p in iter_files(root):
        exts.add(p.suffix.lower())
    topics = []
    for topic, keys in TOPIC_KEYWORDS.items():
        for k in keys:
            if k.startswith("."):
                if k in exts:
                    topics.append(topic)
                    break
            elif k in hay:
                topics.append(topic)
                break
    return topics[:10]


def readme_headings(readme_text: str):
    out = []
    for line in readme_text.splitlines():
        m = re.match(r"^#{2,3}\s+(.+)", line)
        if m:
            h = m.group(1).strip()
            if h.lower() not in ("license", "licence"):
                out.append(h)
    return out


def build_packet(root: Path, findings, readme_text, counts, verdict):
    name = root.name
    title = name
    m = re.search(r"^#\s+(.+)", readme_text, re.M)
    if m:
        title = m.group(1).strip()
    desc = derive_description(readme_text, title)
    topics = derive_topics(root, readme_text)
    headings = readme_headings(readme_text)
    lic = detect_license_name(readme_text) or "MIT"

    lines = []
    lines.append(f"# Launch packet — {title}")
    lines.append("")
    lines.append("Generated by LaunchSeeker. Review every line before publishing; "
                 "replace bracketed placeholders with measured numbers.")
    lines.append("")
    lines.append("## Suggested repository description (max 350 chars)")
    lines.append("")
    lines.append(desc)
    lines.append("")
    lines.append(f"({len(desc)} characters)")
    lines.append("")
    lines.append("## Suggested topics")
    lines.append("")
    lines.append(", ".join(topics) if topics else "(none derived — add topics manually)")
    lines.append("")
    lines.append("## Release notes skeleton")
    lines.append("")
    lines.append(f"## {title} v1.0.0")
    lines.append("")
    lines.append("First public release.")
    lines.append("")
    lines.append("### Highlights")
    lines.append("")
    if headings:
        for h in headings[:8]:
            lines.append(f"- {h}")
    else:
        lines.append("- [main feature]")
        lines.append("- [second feature]")
    lines.append("")
    lines.append("### Notes")
    lines.append("")
    lines.append(f"- Licence: {lic}.")
    lines.append("- [honest limit or known issue]")
    lines.append("")
    lines.append("## Social caption skeleton")
    lines.append("")
    lines.append(f"New tool live: {title} — [one-line what it does].")
    lines.append("")
    lines.append("[2-3 sentences: the problem it solves, how it works, what is different.]")
    lines.append("")
    lines.append("[N] tests, all passing. Measured on the bundled examples: [real measured result].")
    lines.append("")
    lines.append("Honest limit: [the main limit, stated plainly].")
    lines.append("")
    lines.append(f"Free and open source: https://github.com/CyberBoy50/{title}")
    lines.append("")
    lines.append("#CyberSecurity #OpenSource #Python #CyberBoy50")
    lines.append("")
    lines.append("## Pre-publish checklist")
    lines.append("")
    lines.append(f"LaunchSeeker verdict: **{verdict}** "
                 f"(pass {counts['pass']}, warn {counts['warn']}, fail {counts['fail']})")
    lines.append("")
    for f in findings:
        box = "x" if f.status == "pass" else " "
        ev = f" — {f.evidence}" if f.evidence else ""
        lines.append(f"- [{box}] {f.check_id} {f.status.upper()}: {f.message}{ev}")
    lines.append("")
    lines.append("- [ ] Run the tool once on a clean checkout and confirm the README steps work")
    lines.append("- [ ] Confirm no real secret was ever committed (check git history, not only the tree)")
    lines.append("- [ ] Set repo description + topics from this packet")
    lines.append("- [ ] Publish only after human sign-off")
    lines.append("")
    lines.append(f"_{DISCLAIMER}_")
    lines.append("")
    return "\n".join(lines)


# -------------------------------------------------------------------- report

def summarize(findings):
    counts = {"pass": 0, "warn": 0, "fail": 0, "info": 0}
    for f in findings:
        counts[f.status] = counts.get(f.status, 0) + 1
    return counts


def render_human(root, findings, counts, verdict, strict, display=None):
    out = []
    out.append(f"LaunchSeeker {VERSION} — launch-readiness check")
    out.append(f"Project: {display if display is not None else root}")
    out.append(DISCLAIMER)
    out.append("")
    for status, label in (("fail", "FAIL — blockers"), ("warn", "WARN"),
                          ("pass", "PASS"), ("info", "INFO")):
        group = [f for f in findings if f.status == status]
        if not group:
            continue
        out.append(f"== {label} ({len(group)}) ==")
        for f in group:
            ev = f"  [{f.evidence}]" if f.evidence else ""
            out.append(f"  {f.check_id} {f.message}{ev}")
        out.append("")
    out.append(f"Summary: {counts['pass']} pass, {counts['warn']} warn, "
               f"{counts['fail']} fail, {counts['info']} info")
    out.append(f"Verdict: {verdict}" + (" (strict: warnings block)" if strict else ""))
    return "\n".join(out)


def run_checks(root: Path, allowlist, allow_emails):
    findings = []
    _, readme_text = check_readme(root, findings)
    check_leaks(root, findings, allowlist, allow_emails)
    check_hygiene(root, findings, readme_text)
    return findings, readme_text


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="launchseeker",
        description="Launch-readiness checker: README lint, leak scan, repo hygiene, launch packet.")
    parser.add_argument("path", nargs="?", default=".",
                        help="project folder to check (default: current folder)")
    parser.add_argument("--json", action="store_true", help="output JSON report")
    parser.add_argument("--strict", action="store_true",
                        help="treat warnings as blockers (exit 1)")
    parser.add_argument("--packet", action="store_true",
                        help="write launch-packet.md into the project folder")
    parser.add_argument("--packet-out", default=None,
                        help="write the launch packet to this file instead")
    parser.add_argument("--allowlist", default=None,
                        help="file with one path-substring or literal per line to suppress findings")
    parser.add_argument("--allow-email", action="append", default=[],
                        help="email substring to allow (repeatable)")
    parser.add_argument("--version", action="version", version=f"LaunchSeeker {VERSION}")
    args = parser.parse_args(argv)

    root = Path(args.path)
    if not root.is_dir():
        print(f"error: not a directory: {args.path}", file=sys.stderr)
        return 2
    root = root.resolve()

    allowlist = []
    if args.allowlist:
        try:
            allowlist = [ln.strip() for ln in Path(args.allowlist).read_text(
                encoding="utf-8", errors="ignore").splitlines()
                if ln.strip() and not ln.strip().startswith("#")]
        except OSError as e:
            print(f"error: cannot read allowlist: {e}", file=sys.stderr)
            return 2

    findings, readme_text = run_checks(root, allowlist, args.allow_email)
    counts = summarize(findings)
    blockers = counts["fail"] + (counts["warn"] if args.strict else 0)
    verdict = "READY" if blockers == 0 else "NOT READY"

    packet_path = None
    if args.packet or args.packet_out:
        packet_path = Path(args.packet_out) if args.packet_out else root / "launch-packet.md"
        packet_path.write_text(
            build_packet(root, findings, readme_text, counts, verdict),
            encoding="utf-8")

    if args.json:
        report = {
            "tool": "LaunchSeeker",
            "version": VERSION,
            "project": str(root),
            "verdict": verdict,
            "strict": args.strict,
            "counts": counts,
            "packet": str(packet_path) if packet_path else None,
            "findings": [f.to_dict() for f in findings],
            "disclaimer": DISCLAIMER,
        }
        print(json.dumps(report, indent=2))
    else:
        print(render_human(root, findings, counts, verdict, args.strict,
                           display=args.path))
        if packet_path:
            print(f"Launch packet written: {packet_path}")

    return 0 if blockers == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
