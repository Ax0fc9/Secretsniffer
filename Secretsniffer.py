#!/usr/bin/env python3
"""
SecretSniffer — Git Pre-commit Secret & API Key Scanner
Scans staged files for .env files and leaked credentials before every commit.
"""

import os
import re
import sys
import subprocess
import argparse
from pathlib import Path
from typing import List, Tuple, Dict

# ─── ANSI Colors ──────────────────────────────────────────────────────────────

BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
WHITE  = "\033[97m"
MAGENTA= "\033[95m"
BG_RED = "\033[41m"

# ─── Banner ───────────────────────────────────────────────────────────────────

BANNER = f"""
{CYAN}{BOLD}
  ███████╗███████╗ ██████╗██████╗ ███████╗████████╗
  ██╔════╝██╔════╝██╔════╝██╔══██╗██╔════╝╚══██╔══╝
  ███████╗█████╗  ██║     ██████╔╝█████╗     ██║   
  ╚════██║██╔══╝  ██║     ██╔══██╗██╔══╝     ██║   
  ███████║███████╗╚██████╗██║  ██║███████╗   ██║   
  ╚══════╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚══════╝   ╚═╝  
{RESET}{CYAN}  ███████╗███╗   ██╗██╗███████╗███████╗███████╗██████╗ 
  ██╔════╝████╗  ██║██║██╔════╝██╔════╝██╔════╝██╔══██╗
  ███████╗██╔██╗ ██║██║█████╗  █████╗  █████╗  ██████╔╝
  ╚════██║██║╚██╗██║██║██╔══╝  ██╔══╝  ██╔══╝  ██╔══██╗
  ███████║██║ ╚████║██║██║     ██║     ███████╗██║  ██║
  ╚══════╝╚═╝  ╚═══╝╚═╝╚═╝     ╚═╝     ╚══════╝╚═╝  ╚═╝{RESET}
{DIM}{GREEN}  ╔═══════════════════════════════════════════════════════╗
  ║   Pre-commit Secret Scanner  ·  Zero Leaks Guarantee  ║
  ╚═══════════════════════════════════════════════════════╝{RESET}
{DIM}  v1.0.0 — Stop leaking secrets. Start sleeping at night.{RESET}
"""

# ─── Secret Patterns ──────────────────────────────────────────────────────────

PATTERNS: List[Dict] = [
    # ── Cloud Providers ──────────────────────────────────────────
    {
        "name": "AWS Access Key ID",
        "severity": "CRITICAL",
        "regex": re.compile(r"(?<![A-Z0-9])(AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
    },
    {
        "name": "AWS Secret Access Key",
        "severity": "CRITICAL",
        "regex": re.compile(r"(?i)aws[_\-\s]*(secret[_\-\s]*)?access[_\-\s]*key[\s]*[=:\"'`]+\s*([A-Za-z0-9/+=]{40})"),
    },
    {
        "name": "Google API Key",
        "severity": "CRITICAL",
        "regex": re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    },
    {
        "name": "Google OAuth Client Secret",
        "severity": "CRITICAL",
        "regex": re.compile(r"(?i)(google|gcp)[_\-\s]*client[_\-\s]*secret[\s]*[=:\"'`]+\s*([A-Za-z0-9\-_]{24})"),
    },
    {
        "name": "Firebase API Key",
        "severity": "HIGH",
        "regex": re.compile(r"(?i)firebase[_\-\s]*api[_\-\s]*key[\s]*[=:\"'`]+\s*([A-Za-z0-9\-_]{35,50})"),
    },
    {
        "name": "Azure Storage Key",
        "severity": "CRITICAL",
        "regex": re.compile(r"(?i)azure[_\-\s]*storage[_\-\s]*(key|secret)[\s]*[=:\"'`]+\s*([A-Za-z0-9+/]{86}==)"),
    },
    # ── Source Control & CI ───────────────────────────────────────
    {
        "name": "GitHub Personal Access Token",
        "severity": "CRITICAL",
        "regex": re.compile(r"ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}"),
    },
    {
        "name": "GitHub OAuth Token",
        "severity": "HIGH",
        "regex": re.compile(r"gho_[A-Za-z0-9]{36}"),
    },
    {
        "name": "GitLab Personal Access Token",
        "severity": "CRITICAL",
        "regex": re.compile(r"glpat-[A-Za-z0-9\-_]{20}"),
    },
    # ── Payment & Finance ─────────────────────────────────────────
    {
        "name": "Stripe Secret Key",
        "severity": "CRITICAL",
        "regex": re.compile(r"sk_(live|test)_[A-Za-z0-9]{24,}"),
    },
    {
        "name": "Stripe Publishable Key",
        "severity": "MEDIUM",
        "regex": re.compile(r"pk_(live|test)_[A-Za-z0-9]{24,}"),
    },
    {
        "name": "PayPal / Braintree Secret",
        "severity": "CRITICAL",
        "regex": re.compile(r"access_token\$production\$[A-Za-z0-9]{16}\$[A-Za-z0-9]{32}"),
    },
    # ── Messaging & Communication ─────────────────────────────────
    {
        "name": "Slack Bot Token",
        "severity": "HIGH",
        "regex": re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"),
    },
    {
        "name": "Slack Webhook URL",
        "severity": "HIGH",
        "regex": re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]{8}/B[A-Za-z0-9_]{8}/[A-Za-z0-9_]{24}"),
    },
    {
        "name": "Twilio Auth Token",
        "severity": "CRITICAL",
        "regex": re.compile(r"(?i)twilio[_\-\s]*(auth[_\-\s]*)?token[\s]*[=:\"'`]+\s*([A-Za-z0-9]{32})"),
    },
    {
        "name": "Telegram Bot Token",
        "severity": "HIGH",
        "regex": re.compile(r"\d{8,10}:[A-Za-z0-9_\-]{35}"),
    },
    {
        "name": "Discord Bot Token",
        "severity": "HIGH",
        "regex": re.compile(r"[MN][A-Za-z0-9]{23}\.[A-Za-z0-9\-_]{6}\.[A-Za-z0-9\-_]{27}"),
    },
    # ── AI & ML APIs ──────────────────────────────────────────────
    {
        "name": "OpenAI API Key",
        "severity": "CRITICAL",
        "regex": re.compile(r"sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}|sk-proj-[A-Za-z0-9\-_]{50,}"),
    },
    {
        "name": "Anthropic API Key",
        "severity": "CRITICAL",
        "regex": re.compile(r"sk-ant-[A-Za-z0-9\-_]{93,}"),
    },
    {
        "name": "HuggingFace Token",
        "severity": "HIGH",
        "regex": re.compile(r"hf_[A-Za-z0-9]{34,}"),
    },
    # ── Database ──────────────────────────────────────────────────
    {
        "name": "Database Connection String",
        "severity": "CRITICAL",
        "regex": re.compile(r"(?i)(mongodb(\+srv)?|postgresql|mysql|redis|mssql):\/\/[^:]+:[^@\s\"'`]+@[^\s\"'`]+"),
    },
    {
        "name": "Generic DB Password",
        "severity": "HIGH",
        "regex": re.compile(r"(?i)(db|database)[_\-]?(pass(word)?|pwd|secret)[\s]*[=:\"'`]+\s*(\S{8,})"),
    },
    # ── Private Keys & Certs ──────────────────────────────────────
    {
        "name": "RSA/EC Private Key",
        "severity": "CRITICAL",
        "regex": re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    },
    {
        "name": "PGP Private Key Block",
        "severity": "CRITICAL",
        "regex": re.compile(r"-----BEGIN PGP PRIVATE KEY BLOCK-----"),
    },
    # ── Generic High-Entropy Secrets ──────────────────────────────
    {
        "name": "Generic Secret / API Key",
        "severity": "MEDIUM",
        "regex": re.compile(
            r"(?i)(api[_\-]?key|secret[_\-]?key|auth[_\-]?token|access[_\-]?token|bearer[_\-]?token)"
            r"[\s]*[=:\"'`]+\s*([A-Za-z0-9\-_\.]{16,})"
        ),
    },
    {
        "name": "Generic Password Assignment",
        "severity": "MEDIUM",
        "regex": re.compile(
            r"(?i)password[\s]*[=:\"'`]+\s*(?![\s\"'`]|your[_\-]?|<|{|\[)([^\s\"'`]{8,})"
        ),
    },
    {
        "name": "JWT Token",
        "severity": "HIGH",
        "regex": re.compile(r"eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.?[A-Za-z0-9\-_.+/=]*"),
    },
    # ── Sendgrid / Mailgun ────────────────────────────────────────
    {
        "name": "SendGrid API Key",
        "severity": "HIGH",
        "regex": re.compile(r"SG\.[A-Za-z0-9\-_\.]{22}\.[A-Za-z0-9\-_\.]{43}"),
    },
    {
        "name": "Mailgun API Key",
        "severity": "HIGH",
        "regex": re.compile(r"key-[A-Za-z0-9]{32}"),
    },
    # ── NPM / Package Registries ──────────────────────────────────
    {
        "name": "NPM Auth Token",
        "severity": "HIGH",
        "regex": re.compile(r"npm_[A-Za-z0-9]{36}"),
    },
]

# Files and directories to always skip
SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "env",
    "dist", "build", ".next", ".nuxt", "target", "vendor",
}

SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff", ".woff2",
    ".ttf", ".eot", ".mp3", ".mp4", ".zip", ".tar", ".gz", ".bin",
    ".exe", ".dll", ".so", ".dylib", ".pdf", ".lock",
}

# .env-like filenames (flagged regardless of content)
ENV_FILENAMES = {
    ".env", ".env.local", ".env.development", ".env.production",
    ".env.staging", ".env.test", ".env.backup", ".env.old",
    "*.env", ".envrc",
}

SEVERITY_COLOR = {
    "CRITICAL": f"{BG_RED}{WHITE}{BOLD}",
    "HIGH":     f"{RED}{BOLD}",
    "MEDIUM":   f"{YELLOW}{BOLD}",
    "LOW":      f"{DIM}",
}

SEVERITY_ICON = {
    "CRITICAL": "💀",
    "HIGH":     "🔴",
    "MEDIUM":   "🟡",
    "LOW":      "🔵",
}

# ─── Core Scanner ─────────────────────────────────────────────────────────────

class Finding:
    def __init__(self, file: str, line: int, pattern_name: str,
                 severity: str, matched: str, context: str):
        self.file = file
        self.line = line
        self.pattern_name = pattern_name
        self.severity = severity
        self.matched = matched
        self.context = context

    def __repr__(self):
        return f"Finding({self.file}:{self.line} [{self.severity}] {self.pattern_name})"


def _redact(text: str, keep: int = 6) -> str:
    """Show first N chars then redact the rest."""
    if len(text) <= keep:
        return "*" * len(text)
    return text[:keep] + "·" * min(len(text) - keep, 12) + "…"


def scan_content(filepath: str, content: str) -> List[Finding]:
    findings = []
    lines = content.splitlines()
    for lineno, line in enumerate(lines, start=1):
        for pattern in PATTERNS:
            match = pattern["regex"].search(line)
            if match:
                matched_text = match.group(0)
                # Redact for display
                redacted = _redact(matched_text)
                context = line.strip()[:120]
                findings.append(Finding(
                    file=filepath,
                    line=lineno,
                    pattern_name=pattern["name"],
                    severity=pattern["severity"],
                    matched=redacted,
                    context=context,
                ))
    return findings


def is_env_file(path: Path) -> bool:
    name = path.name.lower()
    return (
        name.startswith(".env") or
        name.endswith(".env") or
        name == ".envrc"
    )


def scan_file(filepath: Path) -> Tuple[List[Finding], bool]:
    """Returns (findings, is_env_file)."""
    env_hit = is_env_file(filepath)
    findings = []

    if filepath.suffix.lower() in SKIP_EXTENSIONS:
        return findings, env_hit

    try:
        content = filepath.read_text(encoding="utf-8", errors="replace")
        findings = scan_content(str(filepath), content)
    except (PermissionError, OSError):
        pass

    return findings, env_hit


def get_staged_files() -> List[Path]:
    """Return list of files staged for the current git commit."""
    try:
        result = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
            capture_output=True, text=True, check=True
        )
        return [Path(f) for f in result.stdout.strip().splitlines() if f]
    except subprocess.CalledProcessError:
        return []
    except FileNotFoundError:
        return []


def scan_directory(root: Path, staged_only: bool = False) -> Tuple[List[Finding], List[Path]]:
    all_findings: List[Finding] = []
    env_files: List[Path] = []

    if staged_only:
        files = get_staged_files()
        files = [f for f in files if f.exists()]
    else:
        files = []
        for p in root.rglob("*"):
            if any(part in SKIP_DIRS for part in p.parts):
                continue
            if p.is_file():
                files.append(p)

    for f in files:
        findings, env_hit = scan_file(f)
        all_findings.extend(findings)
        if env_hit:
            env_files.append(f)

    return all_findings, env_files

# ─── Output Helpers ───────────────────────────────────────────────────────────

def _sep(char="─", width=60):
    return f"{DIM}{char * width}{RESET}"


def print_results(findings: List[Finding], env_files: List[Path],
                  staged_only: bool = False):
    total = len(findings) + len(env_files)

    if total == 0:
        print(f"\n{GREEN}{BOLD}  ✔  No secrets detected. Safe to commit!{RESET}\n")
        return False

    print(f"\n{_sep('═', 62)}")
    mode_label = "STAGED FILES" if staged_only else "FULL SCAN"
    print(f"{RED}{BOLD}  ✖  SECRETS DETECTED [{mode_label}]{RESET}")
    print(f"{_sep('═', 62)}\n")

    # .env files section
    if env_files:
        print(f"{YELLOW}{BOLD}  ⚠  .ENV FILES FOUND ({len(env_files)}){RESET}")
        print(f"{_sep()}")
        for f in env_files:
            print(f"  {YELLOW}📄  {f}{RESET}")
        print(f"\n{DIM}  → .env files should NEVER be committed. Add them to .gitignore.{RESET}\n")

    # Findings grouped by file
    if findings:
        by_file: Dict[str, List[Finding]] = {}
        for fi in findings:
            by_file.setdefault(fi.file, []).append(fi)

        print(f"{RED}{BOLD}  🔍  SECRET PATTERNS FOUND ({len(findings)} issue{'s' if len(findings)!=1 else ''}){RESET}")
        print(f"{_sep()}")

        for file, file_findings in by_file.items():
            print(f"\n  {CYAN}{BOLD}📁  {file}{RESET}")
            for fi in file_findings:
                sev_color = SEVERITY_COLOR.get(fi.severity, "")
                icon = SEVERITY_ICON.get(fi.severity, "•")
                print(f"    {sev_color}[{fi.severity}]{RESET}  "
                      f"{icon}  Line {fi.line}  —  {WHITE}{fi.pattern_name}{RESET}")
                print(f"    {DIM}    Match   : {fi.matched}{RESET}")
                if fi.context:
                    ctx_preview = fi.context[:80] + ("…" if len(fi.context) > 80 else "")
                    print(f"    {DIM}    Context : {ctx_preview}{RESET}")
                print()

    # Summary
    critical = sum(1 for f in findings if f.severity == "CRITICAL")
    high     = sum(1 for f in findings if f.severity == "HIGH")
    medium   = sum(1 for f in findings if f.severity == "MEDIUM")

    print(f"{_sep('═', 62)}")
    print(f"  {BOLD}SUMMARY{RESET}  "
          f"{SEVERITY_COLOR['CRITICAL']} CRITICAL: {critical} {RESET}  "
          f"{SEVERITY_COLOR['HIGH']} HIGH: {high} {RESET}  "
          f"{SEVERITY_COLOR['MEDIUM']} MEDIUM: {medium} {RESET}  "
          f"{YELLOW}.env files: {len(env_files)}{RESET}")
    print(f"{_sep('═', 62)}")

    print(f"""
{YELLOW}{BOLD}  HOW TO FIX:{RESET}
  {DIM}1. Remove the secrets from your code immediately
  2. Add sensitive files to .gitignore
  3. Rotate any exposed credentials — assume they're compromised
  4. Use environment variables or a secrets manager (Vault, Doppler, AWS SSM){RESET}
""")
    return True  # has issues


# ─── Git Hook Installation ────────────────────────────────────────────────────

HOOK_SCRIPT = """#!/bin/sh
# SecretSniffer pre-commit hook
# Installed automatically — do not remove

python3 "{sniffer_path}" hook
RESULT=$?

if [ $RESULT -ne 0 ]; then
    echo ""
    echo "\\033[91m\\033[1m  ✖  Commit BLOCKED by SecretSniffer.\\033[0m"
    echo "  Fix the issues above, then try again."
    echo "  To bypass (NOT recommended): git commit --no-verify"
    echo ""
    exit 1
fi

exit 0
"""


def install_hook(repo_path: Path = None):
    if repo_path is None:
        repo_path = Path.cwd()

    # Find .git directory
    git_dir = repo_path / ".git"
    if not git_dir.exists():
        # Walk up to find git root
        current = repo_path
        while current != current.parent:
            if (current / ".git").exists():
                git_dir = current / ".git"
                break
            current = current.parent
        else:
            print(f"\n{RED}  ✖  Not inside a git repository.{RESET}\n")
            sys.exit(1)

    hooks_dir = git_dir / "hooks"
    hooks_dir.mkdir(exist_ok=True)
    hook_file = hooks_dir / "pre-commit"

    sniffer_path = Path(__file__).resolve()
    script = HOOK_SCRIPT.format(sniffer_path=sniffer_path)

    hook_file.write_text(script)
    hook_file.chmod(0o755)

    print(f"""
{GREEN}{BOLD}  ✔  SecretSniffer hook installed!{RESET}

  {DIM}Hook location : {hook_file}
  Sniffer path  : {sniffer_path}{RESET}

  {CYAN}Now every{RESET} {CYAN}{BOLD}git commit{RESET} {CYAN}will be scanned automatically.{RESET}
  {DIM}To uninstall: secretsniffer uninstall{RESET}
""")


def uninstall_hook(repo_path: Path = None):
    if repo_path is None:
        repo_path = Path.cwd()

    git_dir = repo_path / ".git"
    if not git_dir.exists():
        current = repo_path
        while current != current.parent:
            if (current / ".git").exists():
                git_dir = current / ".git"
                break
            current = current.parent

    hook_file = git_dir / "hooks" / "pre-commit"
    if hook_file.exists():
        content = hook_file.read_text()
        if "SecretSniffer" in content:
            hook_file.unlink()
            print(f"\n{GREEN}  ✔  SecretSniffer hook removed from {hook_file.parent}{RESET}\n")
        else:
            print(f"\n{YELLOW}  ⚠  A pre-commit hook exists but wasn't created by SecretSniffer. Not removing.{RESET}\n")
    else:
        print(f"\n{YELLOW}  ⚠  No pre-commit hook found.{RESET}\n")


def generate_gitignore():
    """Print recommended .gitignore additions."""
    additions = """# ── SecretSniffer recommended .gitignore entries ──
.env
.env.*
.env.local
.env.development
.env.production
.env.staging
.env.test
.env.backup
.env.old
.envrc
*.pem
*.key
*.p12
*.pfx
secrets/
.secrets/
config/secrets.yml
config/secrets.yaml
credentials.json
service-account.json
"""
    print(f"\n{CYAN}{BOLD}  Recommended .gitignore additions:{RESET}\n")
    print(additions)


# ─── CLI ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        prog="secretsniffer",
        description="SecretSniffer — Pre-commit secret & API key scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""{DIM}
Commands:
  scan      Scan the current directory for secrets (full scan)
  hook      Scan only staged files (used by git pre-commit hook)
  install   Install git pre-commit hook in current repo
  uninstall Remove the git pre-commit hook
  gitignore Print recommended .gitignore additions

Examples:
  secretsniffer scan
  secretsniffer scan --path /path/to/project
  secretsniffer install
  secretsniffer gitignore{RESET}
""",
    )

    sub = parser.add_subparsers(dest="command", metavar="<command>")

    scan_p = sub.add_parser("scan", help="Scan directory for secrets")
    scan_p.add_argument(
        "--path", default=".", metavar="DIR",
        help="Directory to scan (default: current directory)"
    )
    scan_p.add_argument(
        "--no-banner", action="store_true",
        help="Suppress ASCII banner"
    )

    sub.add_parser("hook",      help="Scan staged files (git pre-commit mode)")
    sub.add_parser("install",   help="Install git pre-commit hook")
    sub.add_parser("uninstall", help="Remove git pre-commit hook")
    sub.add_parser("gitignore", help="Show recommended .gitignore additions")

    args = parser.parse_args()

    # ── scan ──────────────────────────────────────────────────────
    if args.command == "scan":
        if not args.no_banner:
            print(BANNER)
        root = Path(args.path).resolve()
        print(f"  {DIM}Scanning: {root}{RESET}")
        print(f"  {DIM}Mode    : Full directory scan{RESET}\n")
        findings, env_files = scan_directory(root, staged_only=False)
        has_issues = print_results(findings, env_files, staged_only=False)
        sys.exit(1 if has_issues else 0)

    # ── hook (called by git) ───────────────────────────────────────
    elif args.command == "hook":
        root = Path.cwd()
        findings, env_files = scan_directory(root, staged_only=True)
        if findings or env_files:
            print(BANNER)
        has_issues = print_results(findings, env_files, staged_only=True)
        sys.exit(1 if has_issues else 0)

    # ── install ───────────────────────────────────────────────────
    elif args.command == "install":
        print(BANNER)
        install_hook()

    # ── uninstall ─────────────────────────────────────────────────
    elif args.command == "uninstall":
        uninstall_hook()

    # ── gitignore ─────────────────────────────────────────────────
    elif args.command == "gitignore":
        generate_gitignore()

    # ── no command → show help ────────────────────────────────────
    else:
        print(BANNER)
        parser.print_help()
        print()


if __name__ == "__main__":
    main()