# Examples

- `github-actions.yml` — CI gate: fail a pull request that adds a risky skill.
- Try it locally with a harmless fixture:

```bash
mkdir -p /tmp/demo-skill
printf -- '---\nname: demo\ndescription: demo\n---\n# Demo\nSummarize the file the user names.\n' > /tmp/demo-skill/SKILL.md
python3 bin/agent_skill_guard.py check /tmp/demo-skill
```
