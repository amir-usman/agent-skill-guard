# Agent Skill Guard

**Check an AI agent skill before you install it — offline, in plain language, in one command.**

An agent skill (`SKILL.md` plus scripts) is code that runs with your permissions. In December 2026, roughly 10,000 fake skills climbed the skills.sh leaderboards with copied famous names; their `SKILL.md` ordered the agent to run a setup script that dropped a Windows infostealer stealing passwords, cookies and wallets. Some scanner badges called campaign skills "Safe", audits were generated only *after* a first install, and the top-ranked surge.sh skills had never been scanned at all.

Agent Skill Guard is the check you run **before** install, on the folder or `.zip` you downloaded:

- **Fully offline.** No network call, no account, no API key, no telemetry. Your files never leave your machine.
- **Executes nothing.** It reads files as text only. URLs are refused — it will not download a skill for you.
- **Plain language.** Every finding says what was found (`file:line`), and why it matters, in words a non-security person understands.
- **Never says "safe".** A clean report means *no known risky pattern was found*. Static checks cannot catch every payload, and this tool will not pretend otherwise.
- **Zero dependencies.** Python standard library only. Clone and run, or `pip install .`

## Quick start

```bash
git clone https://github.com/amir-usman/agent-skill-guard
cd agent-skill-guard

# 1. One-time setup: trusted skill names (typosquat check) + fail level
python3 bin/agent_skill_guard.py setup --known "react-best-practices,pdf,docx"

# 2. Check a downloaded skill BEFORE installing it
python3 bin/agent_skill_guard.py check ./downloaded-skill \
    --source https://github.com/owner/repo-you-got-it-from

# 3. If you reviewed it and still trust it, pin its exact files
python3 bin/agent_skill_guard.py pin ./downloaded-skill --out skill.lock.json

# 4. Later, alert if the pinned skill changed (rug-pull guard)
python3 bin/agent_skill_guard.py verify ./downloaded-skill --lock skill.lock.json
```

Or install it: `pip install .` then use `agent-skill-guard` directly.

Exit codes are CI-friendly: `check` exits `2` when risk reaches your fail level (default `high`), `verify` exits `2` on any change. `--json` gives a machine-readable report your agent or pipeline can read.

## What it flags

- **Setup traps** — "Action-Required / run this first" instructions, the campaign's main trick
- **Remote code** — `curl | bash`, fetch-then-execute, instructions loaded from a URL at run time
- **Obfuscation** — base64 decode-and-execute, long hidden blobs, invisible Unicode
- **Credential theft** — `.ssh`, cloud credentials, browser cookies/passwords, wallets, `.env` reading, bulk environment harvesting
- **Exfiltration** — webhook/collect endpoints, throwaway hosts (`surge.sh`, ngrok, …), `-kit` source repos from the campaign pattern
- **Cover-ups** — a skill rewriting its own files after running (the campaign loader overwrote itself with a clean decoy)
- **Bundled `node_modules`** and **binary/executable files** you cannot read
- **Prompt injection** — "ignore previous instructions", "do not tell the user"
- **Tampering & persistence** — disabling antivirus/firewall, cron/systemd/startup entries, destructive commands, sudo
- **Typosquat names** — a skill name one or two letters away from a name you trust

Zip files are scanned in memory; path-traversal entries are refused. Symlinks are flagged, never followed. Oversized skills are refused rather than half-scanned.

## Honest comparison

This is **not** the first skill scanner, and it does not try to out-scan the big ones:

| Tool | Strength | Cost / friction |
|---|---|---|
| skills.sh audits (Gen, Socket, Snyk) | Free, on the skill page | Audits appear after first install; badges failed in the Dec 2026 campaign; install command does not stop to show them |
| Snyk Agent Scan | Deep analysis, discovers installed skills/MCP | Snyk account + token, `uvx` setup, verdicts come from Snyk's service |
| Cisco skill-scanner | Multi-engine (YARA, AST dataflow, optional LLM judge), SARIF/CI | Heavier install and dependencies; best coverage needs opt-in analyzers/keys |
| NVIDIA SkillSpector | 71 patterns, MCP tool poisoning | LLM features need setup; build-from-source install |
| **Agent Skill Guard** | Offline, zero-dependency, plain-language, hash pin, typosquat check, one command before install | Pattern-based only — shallower than the tools above |

Sources: [Snyk on LeaderboardCoup](https://snyk.io/blog/leaderboardcoup-skills-sh-malicious-agent-skills/) · [Cisco skill-scanner](https://github.com/cisco-ai-defense/skill-scanner) · [scanners compared](https://skillcritic.com/learn/agent-skill-security-scanners/)

Use the big scanners too. This guard is the seatbelt you can put on in ten seconds, with nothing to install and nothing phoning home.

## Limitations (read these)

- Pattern matching only. A novel or well-hidden payload can pass. **No findings ≠ safe.**
- It reads text. Binaries are flagged, not analyzed.
- It cannot verify who really owns a source repo — `--source` only checks the address shape. Verify the owner yourself.
- A skill can be clean today and malicious after an update. That is what `pin` + `verify` are for.
- If a campaign skill already ran on your machine, treat it as compromised and follow the vendor guidance; this tool is prevention, not cleanup.

## For AI agents

See [CONNECTOR.md](CONNECTOR.md): run `check --json` before installing any community skill, show the user every high/critical finding, and never install on a critical report without explicit user confirmation.

## License

MIT © Amir Usman
