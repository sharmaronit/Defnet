# DefendNet: project status and next steps

_Last updated: 2026-12-04. Update this file at the end of every working session._

## What DefendNet is

A security platform for a small company with laptops on different networks.

- **Modelling side.** A company network is loaded as a graph of machines, connections and known vulnerabilities (CVEs). An attacker AI and a defender AI, trained with multi-agent reinforcement learning on a graph neural network, play against each other on it. From that the platform works out real attack paths, exposure, and which patches remove the most risk for the effort.
- **Live side.** A Windows agent on each company laptop reports security events (Sysmon, Microsoft Defender) to an office server. Analysts see them on the website and can quarantine a laptop with one click. The laptop user has a desktop app showing protection status and a form to report problems.

## How it runs

| Piece | Where | Notes |
|---|---|---|
| Backend API | `web/backend/server.py`, `web/backend/database.py` (SQLite `web/backend/defendnet.db`) | FastAPI on port **8010** |
| Website | `web/` (React, TanStack routes in `web/src/routes`) | port **5173**; synced with Lovable |
| Start both | `powershell -ExecutionPolicy Bypass -File .\run.ps1` | uses `.runtime-python310\python.exe` |
| AI, simulation and analysis | `src/` (`graph`, `envs`, `models`, `training`, `analysis`, `simulator`) | trained models in `checkpoints/` |
| Laptop agent, app and installer | `tools/agent/` (C# 5, built by `tools\agent\build_agent.ps1`) | output in git-ignored `tools/agent/dist/` |
| Office server on Tailscale | `tools/tailscale/setup_office_server.ps1` (`-BuildBundles`, `-Stop`) | serves `https://<pc>.<tailnet>.ts.net`, tailnet-only |
| Older Sysmon forwarder and heartbeat scripts | `tools/sysmon/`, `tools/endpoint_heartbeat/` | same quarantine behaviour as the agent |
| Step-by-step operations guide | `SERVER_AND_CLIENT_LAPTOP_RUNBOOK.md` | install, update, quarantine, troubleshooting |

Website pages: Overview, Topology (digital twin), Simulation (attack replay), Exposure, Patches (impact vs effort, what-if curves), Benchmark (proof page), Telemetry (laptops, events, quarantine).

**Secrets and private settings (never commit or print):**
- `.defendnet-secrets.cmd`: telemetry key (laptops), response key (quarantine, remove laptop), other API keys. Loaded by `tools\load_secrets.ps1`.
- `.defendnet-server-url`: this office PC's Tailscale HTTPS address.
- `tools/agent/dist/DefendNetSetup.exe`: no key inside since per-laptop keys (2026-12-04), only the private Tailscale address. A `-SharedKey` build does contain the shared key.

## How the live side works

1. **Tailscale** puts the office PC and every laptop on one private network, so laptops can be anywhere. `tailscale serve` publishes the backend at the office PC's `https://….ts.net` address, reachable only inside the tailnet.
2. **DefendNet Agent** (Windows service, `tools/agent/src/Agent.cs`). Every few seconds it:
   - sends a heartbeat;
   - forwards new Sysmon and Defender events (it remembers its place, so nothing is lost while offline);
   - asks for pending commands.
3. **Quarantine.** An analyst clicks Quarantine and gives a reason. On the next check the agent adds firewall rules that block the laptop from private-network devices, while keeping the internet and the DefendNet server reachable. It then acknowledges the command. Restore removes the rules.
4. **DefendNet app** (`tools/agent/src/Tray.cs`). It sits next to the clock and talks to the service over a local named pipe; it never sees the key. It's styled like the website, with IBM Plex Sans and Windows light/dark, and has five pages:
   - **Status:** status card with the quarantine reason, plus tiles with sparklines.
   - **Activity:** timeline grouped by day.
   - **Report a problem:** form that sends to the dashboard as a "user report".
   - **My reports:** reports sent from this laptop.
   - **About.**
5. **Setup** (`tools/agent/src/Setup.cs`): one exe with the server address inside (no key). The user types the enrollment code from IT.
   - Options: `/quiet`, `/uninstall`, `/check`, `/server=`, `/code=`, `/key=`, `/name=`, `/sysmon`.
   - Exit codes: 0 ok, 1 failed, 2 bad arguments, 3 server or key rejected, 4 another setup already running.
   - Logs to `C:\ProgramData\DefendNet\Agent\logs\setup.log`; the agent logs to `agent.log` in the same folder.
6. **Per-laptop keys.** IT clicks **Add laptop** on the Endpoints page and gets a one-time code (`ABCD-EFGH-JKMN`, valid 1 to 7 days). Setup calls `POST /api/enroll` with it and saves the laptop's own `dnk_…` key; the server stores only SHA-256 hashes (tables `enrollment_codes`, `endpoint_keys`). A laptop key can act only for its own endpoint id (403 otherwise), and ingest from it is always recorded as that laptop. **Revoke key** on the website stops one laptop at once (401). Once a laptop has had its own key, the shared key is refused for it; `DEFENDNET_REQUIRE_ENROLLED_KEYS=1` refuses the shared key for everyone. A code cannot replace a laptop's active key (409; IT revokes first), so it cannot be used to take over another laptop. Findings import (`/api/vulnerabilities/ingest`) accepts the IT key or shared key for any laptop, a laptop key only for itself. Wrong codes: 20 per 10 minutes server-wide, then 429. Removing a laptop deletes its key too.
7. **Removing a laptop:** the **Remove** button on the website's Endpoints page, or `DELETE /api/endpoints/{id}?reason=…&requested_by=…` with the response key. It deletes the laptop's events, reports, commands and alerts. It's refused while the laptop is quarantined. The removal is recorded as a notification, which stays after the data is gone.

## Current state (2026-12-04)

**Done and verified on the office PC:**
- Tailscale installed and signed in; `tailscale serve` live, and HTTPS health check passes over the tailnet address.
- Agent install and update, Sysmon and Defender forwarding, a real quarantine and restore, user reports reaching the dashboard.
- One-setup-at-a-time lock (exit 4), step-by-step setup log, app reopening after a quiet update.
- App redesign (website style) and smooth animations. A refresh is about 1.5 ms (was 38 ms); the sidebar slides at about 50 fps.
- Test laptop `agent-test-pc` and its test reports deleted. Only the office PC is registered.
- Website **Remove** button for laptops (2026-12-04): backend test, TypeScript check and production build pass, and the website forwards the call to the backend (401 without a key). It hasn't been clicked in a browser yet.
- The office PC's own agent intentionally talks to `http://127.0.0.1:8010`. The laptop installer in `dist/` points at the Tailscale address.
- **Per-laptop keys** (2026-12-04): backend tests (`tests/test_endpoint_keys_api.py`), TypeScript check and production build pass. Checked live against the running server: code created, setup-style enroll, own key accepted, other laptop's commands refused (403), `DefendNetSetup.exe /check` exit 0, revoke, then 401 and `/check` exit 3, office PC unaffected; the test laptop was removed afterwards. The **Add laptop** dialog and **Revoke key** button have not been clicked in a browser yet, and no real install has used a code yet.
- `tools\agent\dist\DefendNetSetup.exe` is now the keyless enrollment build. The office PC's own agent still uses the shared key (that keeps working).
- **Live attack runs** (2026-12-04): "Run simulation" on Attack replay now starts a background job (`POST /api/simulate/jobs`, poll `GET /api/simulate/jobs/{id}`, `/current`, `/cancel`). The analyzer reports after every simulated attack (results are identical with or without it; tested). The page shows a real progress bar with speed, time left and Stop; one sampled attacker every second or so moving link by link on the map, with link heat and chokepoint rings growing live; ticking outcome counters and success rate; a feed of the latest attacks. It picks up a run already in progress when the page opens. One run at a time (409). About 15 to 25 attacks per second on this PC. Checked with screenshots of a real run; not yet watched by the user.
- `run.ps1`'s uvicorn `--reload` watcher process had used about 16,000 CPU-seconds after two days running; worth checking what it watches if the PC feels slow.
- All Python tests pass (52): `.runtime-python310\python.exe -m unittest discover -s tests -t .`

**Not verified yet:**
- A real second laptop over Tailscale (install, events, report, quarantine and restore).
- The one-off agent service crash on 2026-12-03 at 22:52 has no known cause. Windows logged no error, so it was probably ended from outside. Crashes are now logged as `[CRASH]` lines in `agent.log`; check there if it happens again.
- App text size on a real 150% display (only simulated).

## Next steps (in order)

1. **First real laptop over Tailscale.** On the laptop:
   - install Tailscale and sign in with the same account;
   - on the website click **Endpoints > Add laptop**, then run the current `tools\agent\dist\DefendNetSetup.exe` on the laptop and type the code.

   Then check that its key shows **Own key**, that it appears on Telemetry/Endpoints, that a report from its app arrives, and that quarantine blocks the office PC but not the internet. Restore afterwards. Fix whatever breaks.
2. **Finish moving off the shared key.** Enrol the office PC's own agent with a code (`DefendNetSetup.exe /quiet /server=http://127.0.0.1:8010 /code=…` via RunAs), then set `DEFENDNET_REQUIRE_ENROLLED_KEYS=1` for the backend (e.g. in `run.ps1`) and rotate the old shared key. The Mac heartbeat and older Python bundles still use the shared key: give them enrollment too or retire them first.
3. **Mac agent.** Macs only send a heartbeat today (no quarantine). A real agent would forward events and quarantine using the Mac firewall (`pf`). Needs a Mac to test on.
4. **Signed installer.** SmartScreen warns about the unsigned setup. Needs a code-signing certificate (paid); the user decides.
5. Later phases from the rollout plan:
   - offices and network context, offline queue;
   - Postgres, job workers, SSO, signed commands;
   - one digital twin per office.

## Working rules for this repo

- The repo is **public** and **synced with Lovable**. Never force-push, rebase, amend or squash pushed commits. Keep `main` working.
- Commit only when asked, then push to `main`. Pushing needs `git -c credential.helper= -c "credential.helper=!gh auth git-credential" push origin main` (gh is signed in; plain `git push` has no credentials).
- Never print or commit secrets: check diffs against the values in `.defendnet-secrets.cmd` before committing.
- Agent code must stay **C# 5**: no `$""`, `?.`, `nameof`, `=>` members, auto-property initialisers. It is built with the .NET Framework compiler; there is no .NET SDK on this PC.
- Python: use `.runtime-python310\python.exe`; import `torch` before anything that imports sklearn.
- Put temporary files, caches and builds on the **D:** drive; C: is nearly full.
- An elevated setup window left open locks `dist\DefendNetSetup.exe`. Close old setup windows before building or updating.
