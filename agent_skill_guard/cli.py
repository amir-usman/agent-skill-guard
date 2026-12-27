"""Command line interface: setup, doctor, check, pin, verify."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import SEVERITY_ORDER, pin, scan, verify_pin

CONFIG_NAME = "skill-guard.config.json"


def _load_config(path: str | None) -> dict:
    p = Path(path) if path else Path(CONFIG_NAME)
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return {}


def cmd_setup(args) -> int:
    print("Agent Skill Guard setup")
    print("This guard is fully offline: it never executes skill code and never")
    print("makes a network call. It only reads files you point it at.\n")
    known = args.known or input(
        "Known skill names you trust (comma separated, optional): ").strip()
    fail_on = args.fail_on or input(
        "Fail (non-zero exit) at which risk level? [high] ").strip() or "high"
    if fail_on not in SEVERITY_ORDER:
        print(f"Unknown level '{fail_on}'. Use low, medium, high or critical.")
        return 2
    config = {"known_names": [k.strip() for k in known.split(",") if k.strip()],
              "fail_on": fail_on}
    out = Path(args.config or CONFIG_NAME)
    if out.exists() and not args.force:
        answer = input(f"{out} exists. Overwrite? [y/N] ").strip().lower()
        if answer != "y":
            print("Kept existing config.")
            return 0
    out.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    print(f"\nWrote {out}")
    print("Next: agent-skill-guard check ./downloaded-skill-folder")
    return 0


def cmd_doctor(args) -> int:
    ok = True
    print(f"agent-skill-guard {__version__}")
    print(f"Python {sys.version.split()[0]}")
    cfg_path = Path(args.config or CONFIG_NAME)
    if cfg_path.exists():
        try:
            cfg = _load_config(str(cfg_path))
            print(f"Config OK: {cfg_path} (fail_on={cfg.get('fail_on', 'high')}, "
                  f"{len(cfg.get('known_names', []))} known names)")
        except Exception as exc:  # noqa: BLE001
            ok = False
            print(f"Config problem: {exc}")
    else:
        print(f"No config at {cfg_path}; defaults will be used. Run setup to create one.")
    print("Offline: no network calls, nothing executed. Ever.")
    return 0 if ok else 2


def _print_report(report) -> None:
    print(f"Skill: {report.skill_name or '(no name found)'}")
    print(f"Files: {len(report.files)}")
    for note in report.notes:
        print(f"Note: {note}")
    print(f"Risk level: {report.risk_level.upper()}  (score {report.risk_score}/100)")
    if not report.findings:
        print("\nNo known risky pattern found.")
        print("This is NOT a safety guarantee. Static checks cannot catch every")
        print("payload; still read SKILL.md yourself before installing.")
        return
    print()
    for f in report.findings:
        where = f"{f.file}:{f.line}" if f.line else f.file
        print(f"[{f.severity.upper()}] {f.rule}  {where}")
        print(f"  Evidence: {f.evidence}")
        print(f"  Why it matters: {f.explanation}")
    print("\nRead every finding before installing. If you still trust this skill,")
    print("pin it: agent-skill-guard pin <folder> --out skill.lock.json")


def cmd_check(args) -> int:
    cfg = _load_config(args.config)
    known = list(cfg.get("known_names", []))
    if args.known:
        known += [k.strip() for k in args.known.split(",") if k.strip()]
    try:
        report = scan(args.target, known_names=known, source=args.source)
    except (FileNotFoundError, ValueError) as exc:
        print(f"Refused: {exc}")
        return 2
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        _print_report(report)
    fail_on = args.fail_on or cfg.get("fail_on", "high")
    if SEVERITY_ORDER[report.risk_level] >= SEVERITY_ORDER[fail_on] and report.findings:
        return 2
    return 0


def cmd_pin(args) -> int:
    try:
        lock = pin(args.target)
    except (FileNotFoundError, ValueError) as exc:
        print(f"Refused: {exc}")
        return 2
    out = Path(args.out)
    if out.exists() and not args.force:
        print(f"{out} exists. Use --force to replace the pin.")
        return 2
    out.write_text(json.dumps(lock, indent=2) + "\n", encoding="utf-8")
    print(f"Pinned {len(lock['files'])} files of '{lock['skill']}' into {out}")
    print("Later: agent-skill-guard verify <folder> --lock " + str(out))
    return 0


def cmd_verify(args) -> int:
    lock = json.loads(Path(args.lock).read_text(encoding="utf-8"))
    try:
        diff = verify_pin(args.target, lock)
    except (FileNotFoundError, ValueError) as exc:
        print(f"Refused: {exc}")
        return 2
    if args.json:
        print(json.dumps(diff, indent=2))
    changed = diff["added"] or diff["removed"] or diff["changed"]
    if not changed:
        if not args.json:
            print("No change since pin. Same files, same hashes.")
        return 0
    if not args.json:
        print("CHANGED since pin (possible rug pull). Review before using:")
        for label in ("added", "removed", "changed"):
            for p in diff[label]:
                print(f"  {label}: {p}")
    return 2


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-skill-guard",
        description="Offline pre-install guard for AI agent skills. Reads files only; "
                    "executes nothing, downloads nothing.")
    parser.add_argument("--version", action="version",
                        version=f"agent-skill-guard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("setup", help="create config (known names, fail level)")
    p.add_argument("--known", help="comma-separated trusted skill names")
    p.add_argument("--fail-on", choices=list(SEVERITY_ORDER))
    p.add_argument("--config")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_setup)

    p = sub.add_parser("doctor", help="check config and environment")
    p.add_argument("--config")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("check", help="scan a skill folder or .zip before installing")
    p.add_argument("target")
    p.add_argument("--source", help="where you got it (URL or owner/repo), checked for suspicious hosts")
    p.add_argument("--known", help="comma-separated trusted skill names for typosquat check")
    p.add_argument("--fail-on", choices=list(SEVERITY_ORDER))
    p.add_argument("--config")
    p.add_argument("--json", action="store_true", help="machine-readable report for agents/CI")
    p.set_defaults(func=cmd_check)

    p = sub.add_parser("pin", help="lock file hashes of a skill you reviewed")
    p.add_argument("target")
    p.add_argument("--out", default="skill.lock.json")
    p.add_argument("--force", action="store_true")
    p.set_defaults(func=cmd_pin)

    p = sub.add_parser("verify", help="alert if a pinned skill changed")
    p.add_argument("target")
    p.add_argument("--lock", default="skill.lock.json")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
