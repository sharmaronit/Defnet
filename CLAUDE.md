# DefendNet

At the start of every session, read `PROJECT_STATUS.md` before doing anything else. It has the current state of the project, how the pieces fit together, what is verified, and the ordered list of next steps. When a session finishes work, update `PROJECT_STATUS.md` (its date, "Current state" and "Next steps") so the next session starts from the truth.

Key rules (details in `PROJECT_STATUS.md` under "Working rules"):

- Public repo synced with Lovable: never force-push or rewrite pushed history.
- Commit only when asked; never commit or print secrets (`.defendnet-secrets.cmd`, `.defendnet-server-url`, anything in `tools/agent/dist/`).
- Laptop agent code is C# 5, built with `tools\agent\build_agent.ps1`.
- Tests: `.runtime-python310\python.exe -m unittest discover -s tests -t .`
- Operations guide: `SERVER_AND_CLIENT_LAPTOP_RUNBOOK.md`.
