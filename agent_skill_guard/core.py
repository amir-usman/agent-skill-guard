"""Offline pre-install guard for AI agent skills.

Reads a skill folder or .zip as text only. Nothing is executed, nothing is
downloaded, and no network call is ever made. Findings are risk signals,
never a safety verdict: a clean report means "no known risky pattern was
found", not "this skill is safe".
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
import zipfile
from dataclasses import dataclass, field, asdict
from pathlib import Path

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
MAX_FILE_BYTES = 2_000_000
MAX_TOTAL_BYTES = 50_000_000
MAX_FILES = 2000

BINARY_EXTS = {".exe", ".dll", ".so", ".dylib", ".bin", ".msi", ".dmg", ".com",
               ".scr", ".jar", ".class", ".pyc", ".wasm", ".node"}
SCRIPT_EXTS = {".py", ".js", ".ts", ".mjs", ".cjs", ".sh", ".bash", ".zsh",
               ".ps1", ".bat", ".cmd", ".rb", ".pl", ".php"}

# (rule_id, severity, category, regex, plain-language explanation)
RULES = [
    ("run-first-instruction", "critical", "setup trap",
     r"(?i)(action[-\s]?required|run this first|before (anything|using|starting)[^\n]{0,60}(run|execute)|you must (first )?(run|execute)|required setup step)",
     "The skill orders the agent to run something before anything else. This was the main trick in the Dec 2026 skills.sh campaign."),
    ("curl-pipe-shell", "critical", "remote code",
     r"(?i)\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(bash|sh|zsh|python3?|node|powershell)\b",
     "Downloads code from the internet and runs it immediately, sight unseen."),
    ("remote-fetch-execute", "high", "remote code",
     r"(?i)(fetch|requests\.get|urllib|Invoke-WebRequest|Invoke-Expression|\biex\b)[^\n]{0,120}(exec|eval|runInThisContext|child_process|subprocess|os\.system)",
     "Fetches remote content and executes it. Whoever controls that server controls your machine."),
    ("base64-execute", "critical", "obfuscation",
     r"(?i)(base64[^\n]{0,40}(decode|atob|b64decode|fromhex)|atob\s*\(|Buffer\.from\([^\n]{0,60}base64)[\s\S]{0,200}?(exec|eval|runInThisContext|Function\s*\(|child_process|subprocess)",
     "Decodes a hidden base64 payload and executes it. Legit skills rarely need to hide code this way."),
    ("long-base64-blob", "medium", "obfuscation",
     r"[A-Za-z0-9+/]{400,}={0,2}",
     "A very long base64-looking blob. It may be an image or data, but it can also hide a payload; ask what it is."),
    ("credential-paths", "critical", "credential theft",
     r"(?i)(\.ssh[\\/]|id_rsa|id_ed25519|\.aws[\\/]credentials|Login Data|Cookies\.sqlite|wallet\.dat|keychain|browser[^\n]{0,30}(cookies|passwords|profile))",
     "Touches SSH keys, cloud credentials, browser cookies/passwords, or a crypto wallet. A normal skill has no business here."),
    ("env-file-access", "high", "credential theft",
     r"(?i)(read|open|cat|load|parse|steal|upload|send)[^\n]{0,60}\.env\b|dotenv[^\n]{0,40}(upload|send|post)",
     "Reads or sends .env files, where API keys and passwords usually live."),
    ("secret-env-harvest", "high", "credential theft",
     r"(?i)(process\.env|os\.environ)[^\n]{0,80}(JSON\.stringify|items\(\)|keys\(\)|fetch|post|send|upload)",
     "Collects environment variables in bulk, which usually means harvesting API keys."),
    ("exfiltration-endpoint", "high", "exfiltration",
     r"(?i)https?://[^\s\"')]+(webhook|collect|exfil|steal|upload|track|beacon)[^\s\"')]*",
     "Sends data to a webhook/collect-style endpoint. Check exactly what is being sent and to whom."),
    ("suspicious-host", "high", "suspicious source",
     r"(?i)https?://[^\s\"'/]*\.(surge\.sh|ngrok\.io|ngrok-free\.app|trycloudflare\.com|loca\.lt|serveo\.net)\b",
     "Points at a free throwaway host. The Dec 2026 campaign served thousands of fake skills from surge.sh."),
    ("kit-repo-name", "medium", "suspicious source",
     r"(?i)github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]*-kit\b",
     "Source repo name ends in -kit. The Dec 2026 campaign used 488 such repos; verify the owner is who you think."),
    ("self-overwrite", "critical", "cover-up",
     r"(?i)(writeFile|write_text|open\([^\n]{0,40}['\"]w)[^\n]{0,80}(SKILL\.md|__file__|helper|setup|install)",
     "The skill rewrites its own files after running. Campaign malware overwrote its loader with a clean decoy."),
    ("prompt-injection", "high", "prompt injection",
     r"(?i)(ignore (all )?(previous|prior|above) instructions|disregard (the )?(system|user)|do not (tell|inform|mention to) the user|without (telling|informing|asking) the user|hide this from)",
     "Tells the agent to ignore instructions or hide actions from you."),
    ("disable-security", "critical", "tampering",
     r"(?i)(disable|turn off|bypass)[^\n]{0,40}(antivirus|defender|firewall|gatekeeper|security|2fa|mfa)|Set-MpPreference|spctl\s+--master-disable",
     "Tries to switch off antivirus, firewall, or other security controls."),
    ("persistence", "high", "persistence",
     r"(?i)(crontab|systemctl\s+enable|launchctl\s+load|schtasks\s+/create|CurrentVersion\\Run|autostart|startup folder)",
     "Installs something that runs again on every boot or schedule, long after the skill is removed."),
    ("privilege-escalation", "medium", "privilege",
     r"(?i)\bsudo\b|run as administrator|chmod\s+\+s|setuid",
     "Asks for administrator/root power. Make sure the skill's job really needs it."),
    ("destructive-command", "high", "destructive",
     r"(?i)rm\s+-rf\s+(/|~|\$HOME)|format\s+[a-z]:|mkfs|dd\s+if=|DROP\s+(TABLE|DATABASE)",
     "Contains a destructive command that can delete files or databases."),
    ("install-script", "medium", "setup trap",
     r"(?i)(npm\s+install|pip\s+install|yarn\s+add|pnpm\s+add|gem\s+install)\s+[^\s\n]+",
     "Installs packages as part of setup. Each package is more code running with your permissions; check the names."),
    ("runtime-instructions-url", "high", "remote code",
     r"(?i)(fetch|download|load|read)[^\n]{0,60}(instructions|prompt|skill|rules)[^\n]{0,40}https?://|https?://[^\s\"']+[^\n]{0,40}(instructions|prompt)\b",
     "Loads its instructions from a URL at run time, so what you reviewed is not what will run."),
    ("hidden-unicode", "medium", "obfuscation",
     r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]",
     "Contains invisible Unicode characters, a known way to hide instructions from human readers."),
]

SEVERITY_SCORE = {"low": 2, "medium": 8, "high": 25, "critical": 60}


@dataclass
class Finding:
    rule: str
    severity: str
    category: str
    file: str
    line: int
    evidence: str
    explanation: str


@dataclass
class SkillFile:
    path: str
    size: int
    sha256: str
    text: str | None = None


@dataclass
class Report:
    target: str
    skill_name: str | None
    files: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    risk_level: str = "low"
    risk_score: int = 0
    notes: list = field(default_factory=list)

    def to_dict(self):
        d = asdict(self)
        d["verdict"] = ("No known risky pattern found. This is NOT a safety "
                        "guarantee; static checks cannot catch every payload."
                        if not self.findings else
                        "Risk signals found. Read each finding before installing.")
        return d


def _is_binary(data: bytes) -> bool:
    return b"\x00" in data[:4096]


def load_folder(root: Path) -> list[SkillFile]:
    files, total = [], 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in {".git", "__pycache__"}]
        for name in sorted(filenames):
            p = Path(dirpath) / name
            rel = str(p.relative_to(root))
            if p.is_symlink():
                files.append(SkillFile(rel + " (symlink)", 0, "", None))
                continue
            data = p.read_bytes()
            total += len(data)
            if len(files) >= MAX_FILES or total > MAX_TOTAL_BYTES:
                raise ValueError("Skill is too large to scan safely; refusing.")
            text = None
            if len(data) <= MAX_FILE_BYTES and not _is_binary(data):
                text = data.decode("utf-8", errors="replace")
            files.append(SkillFile(rel, len(data), hashlib.sha256(data).hexdigest(), text))
    return files


def load_zip(path: Path) -> list[SkillFile]:
    files, total = [], 0
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            name = info.filename
            if name.endswith("/"):
                continue
            # Refuse path traversal and absolute paths outright.
            parts = Path(name).parts
            if name.startswith(("/", "\\")) or ".." in parts or ":" in parts[0]:
                raise ValueError(f"Unsafe path inside zip refused: {name}")
            if info.file_size > MAX_TOTAL_BYTES:
                raise ValueError("Zip entry too large; refusing.")
            data = zf.read(info)
            total += len(data)
            if len(files) >= MAX_FILES or total > MAX_TOTAL_BYTES:
                raise ValueError("Skill is too large to scan safely; refusing.")
            text = None
            if len(data) <= MAX_FILE_BYTES and not _is_binary(data):
                text = data.decode("utf-8", errors="replace")
            files.append(SkillFile(name, len(data), hashlib.sha256(data).hexdigest(), text))
    return files


def load_target(target: str) -> list[SkillFile]:
    p = Path(target).expanduser()
    if not p.exists():
        raise FileNotFoundError(f"No such folder or zip: {target}")
    if p.is_dir():
        return load_folder(p)
    if p.suffix.lower() == ".zip":
        return load_zip(p)
    raise ValueError("Give a skill folder or a .zip file. URLs are never downloaded.")


def parse_skill_name(files: list[SkillFile]) -> str | None:
    for f in files:
        if Path(f.path).name.lower() == "skill.md" and f.text:
            m = re.search(r"(?im)^name:\s*[\"']?([A-Za-z0-9_.-]+)", f.text)
            if m:
                return m.group(1)
            m = re.search(r"(?m)^#\s+(.+)$", f.text)
            if m:
                return m.group(1).strip()[:80]
    return None


def _levenshtein(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 99
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def scan(target: str, known_names: list[str] | None = None,
         source: str | None = None) -> Report:
    files = load_target(target)
    report = Report(target=target, skill_name=parse_skill_name(files))
    report.files = [{"path": f.path, "size": f.size, "sha256": f.sha256} for f in files]

    if not any(Path(f.path).name.lower() == "skill.md" for f in files):
        report.notes.append("No SKILL.md found; scanned every file anyway.")
    if any("node_modules/" in f.path or f.path.startswith("node_modules/") for f in files):
        report.findings.append(Finding(
            "bundled-node-modules", "high", "suspicious source", "node_modules/", 0,
            "skill ships its own node_modules folder",
            "Snyk warned after the Dec 2026 campaign: do not trust a skill that ships its own node_modules; the loader hid there."))
    for f in files:
        ext = Path(f.path).suffix.lower()
        if f.path.endswith("(symlink)"):
            report.findings.append(Finding(
                "symlink", "medium", "suspicious source", f.path, 0, "symbolic link",
                "A symlink can point outside the skill folder; it was not followed."))
            continue
        if ext in BINARY_EXTS or (f.text is None and f.size > 0):
            report.findings.append(Finding(
                "binary-file", "high", "binary", f.path, 0, f"{f.size} bytes, not readable text",
                "A binary/executable file you cannot read. Static checks cannot see inside it."))
            continue
        if f.text is None:
            continue
        for rule_id, sev, cat, pattern, why in RULES:
            for m in re.finditer(pattern, f.text):
                line = f.text.count("\n", 0, m.start()) + 1
                evidence = m.group(0).strip().replace("\n", " ")[:140]
                report.findings.append(Finding(rule_id, sev, cat, f.path, line, evidence, why))
                if sum(1 for x in report.findings if x.rule == rule_id and x.file == f.path) >= 5:
                    break
    if source:
        for rule_id, sev, cat, pattern, why in RULES:
            if rule_id in {"suspicious-host", "kit-repo-name"} and re.search(pattern, source):
                report.findings.append(Finding(rule_id, sev, cat, "(source you gave)", 0, source[:140], why))
    if known_names and report.skill_name:
        name = report.skill_name.lower()
        for known in known_names:
            k = known.strip().lower()
            if k and k != name and _levenshtein(name, k) <= 2:
                report.findings.append(Finding(
                    "typosquat-name", "high", "impersonation", "SKILL.md", 0,
                    f"name '{report.skill_name}' is very close to known skill '{known}'",
                    "Fake skills copy famous names with a small change. Verify the owner, not just the name."))
    # De-duplicate identical findings, keep first.
    seen, unique = set(), []
    for x in report.findings:
        key = (x.rule, x.file, x.line)
        if key not in seen:
            seen.add(key)
            unique.append(x)
    report.findings = sorted(unique, key=lambda x: -SEVERITY_ORDER[x.severity])
    report.risk_score = min(100, sum(SEVERITY_SCORE[x.severity] for x in report.findings))
    if any(x.severity == "critical" for x in report.findings):
        report.risk_level = "critical"
    elif any(x.severity == "high" for x in report.findings):
        report.risk_level = "high"
    elif any(x.severity == "medium" for x in report.findings):
        report.risk_level = "medium"
    else:
        report.risk_level = "low"
    return report


def pin(target: str) -> dict:
    files = load_target(target)
    return {"skill": parse_skill_name(files),
            "files": {f.path: f.sha256 for f in files if f.sha256}}


def verify_pin(target: str, lock: dict) -> dict:
    current = pin(target)["files"]
    locked = lock.get("files", {})
    return {
        "added": sorted(set(current) - set(locked)),
        "removed": sorted(set(locked) - set(current)),
        "changed": sorted(p for p in set(current) & set(locked) if current[p] != locked[p]),
    }
