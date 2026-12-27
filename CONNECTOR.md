# Agent Skill Guard — connector guide for AI agents (Muse, Claude Code, Codex, Cursor)

Purpose: before installing any community agent skill, scan it offline and
show the user the risk report. The guard executes nothing and makes no
network call.

## Commands

```bash
python3 bin/agent_skill_guard.py check <skill-folder-or-zip> --json
python3 bin/agent_skill_guard.py check <folder> --source <where-it-came-from> --json
python3 bin/agent_skill_guard.py pin <folder> --out skill.lock.json
python3 bin/agent_skill_guard.py verify <folder> --lock skill.lock.json --json
python3 bin/agent_skill_guard.py doctor
```

## Operating rules for the agent

1. Run `check --json` on every downloaded community skill BEFORE installing
   or running anything from it. Never run a skill's setup script to "see".
2. Report `risk_level` and every high/critical finding to the user in plain
   language, with file:line evidence.
3. On `critical`, do not install. On `high`, install only after the user
   explicitly confirms they reviewed the findings.
4. Never tell the user a skill is "safe". The strongest honest wording is:
   "no known risky pattern was found; static checks cannot catch everything."
5. After a user-approved install, `pin` the skill; run `verify` before
   updates and alert on any added/removed/changed file (rug-pull guard).
6. Exit code 2 from `check`/`verify` means stop and report, not retry.
7. The guard refuses URLs by design. Downloading a skill is the user's or
   the registry's step; scanning is local and offline.
