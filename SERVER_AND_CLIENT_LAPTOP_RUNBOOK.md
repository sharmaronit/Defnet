# DefendNet Server and Client Laptop Runbook

This runbook starts DefendNet on one **server laptop** and connects Windows or macOS client laptops on the same trusted LAN or hotspot.

The current web stack uses:

| Service | Address | Purpose |
| --- | --- | --- |
| FastAPI API | `http://SERVER_IP:8010` | Endpoints, telemetry, simulation, patch ranking, reports |
| React dashboard | `http://SERVER_IP:5173` | Analyst interface |
| API health check | `http://SERVER_IP:8010/api/health` | Confirms the backend is online |

Do not use the older `8000` examples found in legacy files. The active React development configuration proxies API traffic to port **8010**.

---

## 1. Choose the laptop roles

| Role | Required software | What it does |
| --- | --- | --- |
| Server laptop | Windows, Node.js 18+, Python runtime, DefendNet repository | Runs the API and dashboard |
| Windows client laptop | Windows PowerShell 5.1+ | Sends heartbeats and optional Defender/telemetry evidence |
| macOS client laptop | macOS with Terminal and `curl` | Sends heartbeats only (plus an optional safe demo detection) |
| Optional Sysmon client | Windows local administrator rights | Sends persistent Sysmon telemetry and **is the only agent that can be quarantined** |

What each agent can do:

| Agent | Online status | Detections | Quarantine/restore |
|---|---|---|---|
| **DefendNet Agent** (`DefendNetSetup.exe`, section 1B) | Yes, as a Windows service | Sysmon events and Defender alerts | **Yes** (Windows Firewall rules on the protected ports) |
| Sysmon forwarder (`tools/sysmon`, section 10, legacy Python) | Yes | Sysmon process/network events and Defender alerts | **Yes** (Windows Firewall rules on the protected ports) |
| `windows_live_endpoint_agent.ps1` (section 6) | Yes | Defender alerts; optional safe demo detection | No |
| `windows_heartbeat_agent.ps1` (section 5) | Yes | No | No |
| macOS agents (section 8) | Yes | Optional safe demo detection only | No |

Heartbeat-only agents report `response_capable=false`. The dashboard hides the quarantine button for them and the API rejects commands for them with `409`, so a command never gets stuck pending.

There are two ways to connect laptops:

- **Laptops on different networks (office, home, hotspot): use section 1A.** The office PC gets a fixed HTTPS address through Tailscale, and every laptop reports to it from anywhere. This is the normal setup.
- **Everything on one Wi-Fi, LAN or hotspot (quick demo).** Use the server's LAN IP as in sections 3 and 9. The bundles break whenever that IP changes, and traffic is plain HTTP.

---

## 1A. Laptops on different networks (Tailscale)

Tailscale joins the office PC and the company laptops into one private, encrypted network. The office PC gets a permanent address such as `https://office-pc.your-tailnet.ts.net` that works from any network. No router ports are opened. The backend stays on `127.0.0.1:8010` and Tailscale forwards HTTPS to it.

**One time, in the Tailscale admin console (company account):**

1. Create the tailnet (sign up at <https://tailscale.com> with the company Google or Microsoft account).
2. In **DNS**, turn on **MagicDNS** and, under **HTTPS Certificates**, click **Enable**.
3. Optional but recommended: in **Access controls**, allow laptops to reach only the office PC on port 443, not each other.

**On the office PC:**

1. Install Tailscale for Windows (<https://tailscale.com/download/windows>, about 50 MB on C:) and sign in.
2. Start DefendNet with `run.ps1`.
3. Publish it and rebuild the laptop bundles for the new address:

   ```powershell
   cd D:\DefendNet
   powershell -ExecutionPolicy Bypass -File tools\tailscale\setup_office_server.ps1 -BuildBundles
   ```

   The script checks Tailscale, publishes the backend on `https://<pc>.<tailnet>.ts.net`, saves that address to `.defendnet-server-url` (not committed), checks `/api/health` through it, and rebuilds the heartbeat bundles (section 9) and the Sysmon bundle (section 10) to use it. `tailscale serve` keeps running after a reboot. Stop it with `-Stop`.

**On each company laptop:**

1. Install Tailscale (Windows or macOS) and sign in to the same company account.
2. Windows: run `DefendNetSetup.exe` (section 1B). Mac: run `DefendNet-Mac-Connect.zip` (heartbeat only for now).

The same bundle works on every laptop: each one reports under its own computer name, so laptops never overwrite each other. The dashboard stays on the office PC at `http://127.0.0.1:5173`.

Check from any laptop: open `https://<pc>.<tailnet>.ts.net/api/health` in a browser.

> Bundles contain the telemetry key. Share them only with company laptops, and rebuild them after every key rotation. If you later use Tailscale pre-auth keys for unattended installs, treat them as secrets too: never commit them.

---

## 1B. DefendNet Agent for Windows laptops (recommended)

`DefendNetSetup.exe` installs the **DefendNet Agent**, a Windows service that replaces the double-click scripts and the Python forwarder. It needs nothing else installed (it uses the .NET Framework built into Windows 10/11), starts with Windows, restarts itself if it stops, and keeps working when the laptop changes network.

What the agent does every 5 seconds:

- sends a heartbeat (shown under its computer name, for example `ronit`);
- forwards new Sysmon events (process, network, file, registry) and Microsoft Defender detections;
- applies **quarantine / restore** commands from the dashboard;
- after a network outage, catches up on the events it missed (it reads the Windows event log by record number and only moves on once the server has them). On first install it starts from "now", not the laptop's whole history.

**Build it on the office PC** (done automatically by `setup_office_server.ps1 -BuildBundles`):

```powershell
powershell -ExecutionPolicy Bypass -File tools\agent\build_agent.ps1
```

This writes `tools\agent\dist\DefendNetSetup.exe` (about 800 KB), prefilled with the saved Tailscale address. It holds **no key**: every laptop is enrolled with a one-time code and gets its own key, which IT can revoke without touching other laptops. (`-SharedKey` builds in the older shared telemetry key instead; then the file must stay inside the company and be rebuilt after every key rotation.)

**Enrollment codes (one per laptop).** On the website, open **Endpoints** and click **Add laptop**. Enter who the laptop is for, pick how long the code is valid (1, 3 or 7 days) and your response key. The code (for example `ABCD-EFGH-JKMN`) is shown once: copy it and give it to the person setting up the laptop. It works once. Unused codes are listed in the same dialog and can be cancelled. Wrong codes are limited to 20 per 10 minutes for the whole server.

**Per-laptop keys.** Setup swaps the code for the laptop's own key (`dnk_…`), stored only in the laptop's admin-only settings; the server keeps just a hash. That key can act only for its own laptop: it cannot send heartbeats, events or command replies for another laptop. The Endpoints page shows each laptop's key (**Own key**, **Shared key** or **Revoked**). **Revoke key** stops one laptop's key at once: it can no longer report or receive commands, including a lift of quarantine, until it is enrolled again with a new code. Once a laptop has had its own key, the shared key is refused for it. To turn the shared key off for every laptop, set `DEFENDNET_REQUIRE_ENROLLED_KEYS=1` for the backend (only after every laptop has its own key).

**Install on a laptop:** run `DefendNetSetup.exe`, type the enrollment code from IT and click **Install**. Windows asks for administrator rights. Setup checks that the server answers, swaps the code for the laptop's own key and checks it before changing anything else, can install Microsoft Sysmon (downloaded from Microsoft) for live detection, and turns off the old Python forwarder task if it finds one. The laptop appears on the dashboard within a few seconds.

| Task | Command |
|---|---|
| Unattended install (Intune, GPO) | `DefendNetSetup.exe /quiet /sysmon /code=ABCD-EFGH-JKMN` (one code per laptop; add `/server=URL` to override, `/key=KEY` only for the old shared key; log in `%TEMP%\DefendNetSetup.log`) |
| Test the server and key only | `DefendNetSetup.exe /check` (exit code 0 = OK, 3 = rejected) |
| Update | run a newer `DefendNetSetup.exe`; settings, laptop name and the laptop's own key are kept (no code needed), and the app reopens if it was open. Only one setup can run at a time: a second one exits with code 4. Copying can pause for up to a minute while Windows security checks the new programs. |
| Uninstall | **Settings → Apps → DefendNet Agent**, or `DefendNetSetup.exe /uninstall [/quiet]`. It removes any quarantine rules, the service, and the saved key. Sysmon stays. |
| Remove a laptop from the dashboard | **Remove** on the Endpoints page, or `DELETE /api/endpoints/<laptop-id>` with the response key (`Authorization: Bearer …`). Deletes its events, reports, commands, alerts and its own key. Refused while it is quarantined: restore it first. A laptop with its own key stays gone until enrolled again with a new code; one on the old shared key reappears at its next check-in, so uninstall it first. |

**What the laptop user sees: the DefendNet tray app.** Setup also installs `DefendNetTray.exe`, which starts at every sign-in and puts a shield icon next to the clock. The coloured dot on the icon shows the status: teal protected, amber not connected, red quarantined or service stopped. Clicking the icon opens the DefendNet app. It is styled like the website (same IBM Plex Sans font, colours and black sidebar), follows the Windows light or dark setting, and has these pages:

- **Status**: the status in plain words (for example *Quarantined by your security team: connections to other company devices are blocked, the internet still works, contact IT*), with the reason and who quarantined it when the security team gave one. Below that are tiles for events sent today (with a per-minute sparkline for the last hour), server response time (with a sparkline), last contact and live detection, followed by recent activity and the laptop's name, server and Tailscale address. **Check connection** makes the agent contact the server immediately.
- **Activity**: everything the agent did since it started (connected, lost contact, quarantine applied or lifted, reports sent), grouped by day.
- **Report a problem**: the user picks a category (suspicious email or link, unknown program or pop-up, laptop acting strangely, lost or stolen, something else) and describes it. The report appears on the dashboard's Endpoints page as *Reported by laptop user*, with the laptop name and the Windows user.
- **My reports**: the reports this Windows user sent from this laptop (kept only on the laptop, in `%LOCALAPPDATA%\DefendNet\reports.json`).
- **About**: what the agent collects and what quarantine means, plus the agent and Windows versions.

The app also shows a Windows notification when the laptop is quarantined or released, or has been offline for more than 90 seconds. It opens by itself the first time each user signs in after install. Closing the window or hiding the icon does not stop protection: the service keeps running. The app talks to the service over a local pipe and never sees the telemetry key.

Files on the laptop: program in `C:\Program Files\DefendNet\Agent`; settings, state and logs in `C:\ProgramData\DefendNet\Agent` (readable by administrators only, because they contain the key). Troubleshoot with `logs\agent.log` there (a crash is recorded as a `[CRASH]` line with its cause) and `logs\setup.log` (every install, update and uninstall, step by step).

**What quarantine blocks.** The quarantine rules block inbound TCP to the protected ports, and outbound TCP to those ports **towards private and tailnet networks only** (10/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10, fc00::/7, fe80::/10). The DefendNet server's own addresses are cut out of those ranges. That contains lateral movement inside the company while the laptop can still receive the **restore** command, and Tailscale's relays (public, TCP 443) keep working. It does **not** cut the laptop off from the internet. The Python forwarder uses the same rules.

Windows shows a SmartScreen warning for the setup until it is code-signed (choose **More info → Run anyway**). Sign it with the company's code-signing certificate before a wide rollout.

---

## 2. One-time server preparation

Open **PowerShell** on the server laptop.

```powershell
cd D:\DefendNet
```

### Verify the required tools

```powershell
node --version
npm --version
.\.runtime-python310\python.exe --version
```

If PowerShell blocks scripts, allow locally created scripts for the current Windows user:

```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser
```

### Install frontend dependencies once

```powershell
cd D:\DefendNet\web
npm.cmd install
```

### Configure API keys

Client heartbeats and telemetry require `DEFENDNET_TELEMETRY_INGEST_API_KEY`. Endpoint response actions and cost-model changes require `DEFENDNET_RESPONSE_API_KEY`.

The server decides the caller's role from the key it presents, not from the role picker in the UI:

| Key | Role | Allowed |
|---|---|---|
| `DEFENDNET_RESPONSE_API_KEY` | architect | endpoint quarantine/restore, incident resolve, server link, cost-model changes |
| `DEFENDNET_ANALYST_API_KEY` (optional) | analyst | endpoint quarantine/restore, incident resolve, server link; **not** cost-model changes (403) |

There is no localhost exception: if no response key is set, response actions return 503 even from the server itself. `run.ps1` generates and loads the keys automatically.

Create new keys for a new deployment. Keep them private and never paste them into slides, source code, or public chat. The script writes three 256-bit random keys (ingest, architect, analyst) and never prints them:

```powershell
cd D:\DefendNet
.\tools\rotate_keys.ps1          # first time
.\tools\rotate_keys.ps1 -Force   # replace existing keys
```

After rotating keys:

1. Restart the backend (`run.ps1`), because it reads the response keys at startup.
2. Rebuild the client bundles (section 9 and section 10) and hand them out again. Every agent still using an old key gets `401`.

All setup scripts that start a backend (`run.ps1`, `combined_server_client_setup.ps1`, `setup_internet_access.ps1`) load this same file, so the backend, the dashboard and the bundles always use the same keys.

Load those keys into the **current PowerShell window** before starting the backend:

```powershell
Get-Content .\.defendnet-secrets.cmd | ForEach-Object {
  if ($_ -match '^set\s+([^=]+)=(.+)$') {
    [Environment]::SetEnvironmentVariable($matches[1], $matches[2], 'Process')
  }
}
```

Confirm only that the variables exist. Do not print the values.

```powershell
[bool]$env:DEFENDNET_TELEMETRY_INGEST_API_KEY
[bool]$env:DEFENDNET_RESPONSE_API_KEY
```

Expected result: two lines showing `True`.

> `.defendnet-secrets.cmd` contains secrets. Keep it local, add it to `.gitignore`, and securely share only the telemetry key with approved client laptops.

---

## 3. Find the server laptop IP address

Run this on the server laptop after all laptops join the same network:

```powershell
Get-NetIPAddress -AddressFamily IPv4 |
  Where-Object {
    $_.IPAddress -notlike '127.*' -and
    $_.IPAddress -notlike '169.254.*' -and
    $_.PrefixOrigin -ne 'WellKnown'
  } |
  Select-Object IPAddress, InterfaceAlias
```

Choose the address of the active Wi-Fi, Ethernet, or hotspot interface, for example `192.168.137.1`. In this runbook, replace `SERVER_IP` with that address.

---

## 4. Start DefendNet on the server laptop

Keep the PowerShell window where you loaded the API keys open.

### Terminal 1: FastAPI backend

```powershell
cd D:\DefendNet\web
$env:BACKEND_PYTHON = 'D:\DefendNet\.runtime-python310\python.exe'
npm.cmd run dev:backend
```

The API must report that Uvicorn is listening on `0.0.0.0:8010`.

### Terminal 2: React dashboard

Open a second PowerShell window:

```powershell
cd D:\DefendNet\web
npm.cmd run dev:frontend -- --host 0.0.0.0
```

Open the dashboard locally at `http://localhost:5173`. Other laptops can open `http://SERVER_IP:5173`.

### Verify the backend

Run from the server laptop:

```powershell
Invoke-RestMethod http://127.0.0.1:8010/api/health
```

Then test from a client laptop browser or PowerShell:

```powershell
Invoke-RestMethod http://SERVER_IP:8010/api/health
```

Both checks should return a healthy response.

### Allow LAN access through Windows Firewall

Run these commands once in **Administrator PowerShell** on the server laptop. Restrict `RemoteAddress` to the trusted LAN range when possible.

```powershell
New-NetFirewallRule -DisplayName 'DefendNet API 8010' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 8010 -Profile Private
New-NetFirewallRule -DisplayName 'DefendNet Dashboard 5173' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 5173 -Profile Private
```

Do not expose these development ports directly to the public internet.

---

## 5. Fastest client connection: Windows heartbeat agent

Use this path when you need connected laptops to appear in the Reality-mode topology. It sends a heartbeat and observed network connections. It does not install software and does not execute endpoint response commands.

Copy this file from the server to each Windows client laptop:

```text
D:\DefendNet\tools\endpoint_heartbeat\windows_heartbeat_agent.ps1
```

On each Windows client laptop, open PowerShell in the folder containing the file and run the following. Without `-EndpointId` the laptop reports under its own computer name (lowercased), which is unique per laptop. Pass `-EndpointId` only to choose a different name. Use the Tailscale address from section 1A, or `http://SERVER_IP:8010` on a single LAN.

```powershell
.\windows_heartbeat_agent.ps1 `
  -ApiUrl 'https://office-pc.your-tailnet.ts.net' `
  -ApiKey 'TELEMETRY_INGEST_API_KEY' `
  -Topology 'enterprise_20n' `
  -PollSeconds 5
```

Keep this window open during the demonstration. Stop the agent with `Ctrl+C`.

Verify the client registered from the server laptop:

```powershell
Invoke-RestMethod 'http://127.0.0.1:8010/api/endpoints?topology=enterprise_20n&mode=reality'
```

Open **Topology** in the dashboard and select **Reality** mode. The endpoint should appear as active within roughly 30 seconds.

---

## 6. Windows client with Defender detections

Use the live endpoint agent when you want heartbeats plus Microsoft Defender detection forwarding.

Copy this file to the Windows client:

```text
D:\DefendNet\tools\endpoint_heartbeat\windows_live_endpoint_agent.ps1
```

Start it with a unique endpoint ID:

```powershell
.\windows_live_endpoint_agent.ps1 `
  -ApiUrl 'http://SERVER_IP:8010' `
  -ApiKey 'TELEMETRY_INGEST_API_KEY' `
  -EndpointId 'laptop-b' `
  -Topology 'enterprise_20n' `
  -PollSeconds 5
```

For a safe rehearsal event only, use the built-in simulated-detection switch. It does **not** create malware or a test file.

```powershell
.\windows_live_endpoint_agent.ps1 `
  -ApiUrl 'http://SERVER_IP:8010' `
  -ApiKey 'TELEMETRY_INGEST_API_KEY' `
  -EndpointId 'laptop-b' `
  -EmitSimulatedDetection
```

The telemetry event appears in the Reality-mode telemetry and incident views.

---

## 7. Windows client with live telemetry collection

Use `live_laptop_telemetry.ps1` to submit a bounded sample of established TCP connections and high-CPU processes. `pure` sends observed data only. `enriched` adds clearly synthetic rehearsal events, so reserve it for demos.

Copy this file to the client laptop:

```text
D:\DefendNet\tools\live_laptop_telemetry.ps1
```

### Real observed telemetry

```powershell
.\live_laptop_telemetry.ps1 `
  -IngestUrl 'http://SERVER_IP:8010/api/telemetry/ingest' `
  -ApiKey 'TELEMETRY_INGEST_API_KEY' `
  -Topology 'enterprise_20n' `
  -Mode pure `
  -TargetNode 'node_05_app'
```

### Safe enriched demo telemetry

```powershell
.\live_laptop_telemetry.ps1 `
  -IngestUrl 'http://SERVER_IP:8010/api/telemetry/ingest' `
  -ApiKey 'TELEMETRY_INGEST_API_KEY' `
  -Topology 'enterprise_20n' `
  -Mode enriched `
  -TargetNode 'node_05_app'
```

Verify ingestion on the server:

```powershell
Invoke-RestMethod 'http://127.0.0.1:8010/api/telemetry/status?topology=enterprise_20n'
```

---

## 8. macOS client heartbeat agent

The Mac agent reports the Mac as a connected endpoint. It does **not** collect security telemetry and it **cannot** be quarantined, so present it as "connected endpoint", not as a protected one. Use a Windows laptop with the Sysmon forwarder to show detection and containment.

The easiest route is the prebuilt bundle (section 9): `DefendNet-Mac-Connect.zip` keeps the Mac connected, and `DefendNet-Mac-Judges-Demo.zip` sends one clearly labelled, harmless demo detection and exits. After unzipping, macOS may block the `.command` file the first time: right-click it, choose **Open**, then confirm.

To run it by hand, copy `tools/endpoint_heartbeat/macos_heartbeat_agent.sh` to the Mac. In Terminal:

```bash
chmod +x macos_heartbeat_agent.sh
export DEFENDNET_API_URL='http://SERVER_IP:8010'
export DEFENDNET_INGEST_API_KEY='TELEMETRY_INGEST_API_KEY'
export DEFENDNET_TOPOLOGY='enterprise_20n'
./macos_heartbeat_agent.sh
```

The Mac reports under its network name (`scutil --get LocalHostName`, lowercased). Set `DEFENDNET_ENDPOINT_ID` only to choose a different name. Keep the terminal open. Stop it with `Ctrl+C`. Add `export DEFENDNET_EMIT_SIMULATED_DETECTION=1` before starting it to send one safe demo detection instead.

`macos_connect_agent.sh` is an interactive alternative: it asks for the server URL (unless `DEFENDNET_API_URL` is set) and the telemetry key, so nothing is stored in the file.

---

## 9. Direct-connect bundles for a demo

The project can generate Windows and macOS heartbeat bundles prefilled with the server address and telemetry key.

On the server, after creating `.defendnet-secrets.cmd`, run:

```powershell
cd D:\DefendNet
.\tools\endpoint_heartbeat\rebuild_direct_connect_bundles.ps1
# or choose the address yourself:
.\tools\endpoint_heartbeat\rebuild_direct_connect_bundles.ps1 -ServerUrl 'https://office-pc.your-tailnet.ts.net'
```

Without `-ServerUrl` the script uses the Tailscale address saved by section 1A. If there is none, it falls back to the server's current LAN IP on port 8010 and warns you. Those LAN bundles work only on that network, so **run it on the demo network itself**: if the IP changes, the bundles point at the wrong address. Rerun it after every key rotation.

The output appears here:

```text
D:\DefendNet\tools\endpoint_heartbeat\dist\
```

| Bundle | For | Does |
|---|---|---|
| `DefendNet-Windows-Connect.zip` | Windows client | Heartbeat only |
| `DefendNet-Judges-Virus-Demo.zip` | Windows client | Sends one safe demo detection as `virus-laptop` |
| `DefendNet-Mac-Connect.zip` | Mac | Heartbeat only |
| `DefendNet-Mac-Judges-Demo.zip` | Mac | Sends one safe demo detection as `mac-virus-demo` |
| `DefendNet-Server-Laptop-Connect.zip` | Server laptop | Registers the server laptop itself |

Transfer the appropriate ZIP file privately, extract it, and run its launcher.

> The Windows and Mac connect bundles contain no endpoint ID: each laptop reports under its own computer name, so one bundle serves any number of laptops. The two judge-demo bundles keep their fixed labels. Do not distribute a bundle outside the company, because it contains the telemetry key.

---

## 10. Persistent Sysmon forwarding (advanced)

Use the Sysmon path only when you need continuous Windows event forwarding after reboot. It needs Administrator rights on each client and is more suitable for a prepared lab than a quick presentation.

### Build a LAN client bundle on the server laptop

```powershell
cd D:\DefendNet\tools\sysmon
.\build_client_bundle.ps1 `
  -PresetIngestUrl 'http://SERVER_IP:8010/api/telemetry/ingest' `
  -PresetApiKey 'TELEMETRY_INGEST_API_KEY' `
  -PresetTopology 'enterprise_20n' `
  -PresetSource 'sysmon_forwarder'
```

Transfer the created ZIP from `tools\sysmon\dist` to each Windows client.

### Install on each client laptop

1. Extract the ZIP.
2. Open `installer_defaults.json` and confirm the server address and topology.
3. Right-click `RUN_SETUP_AS_ADMIN.cmd` and choose **Run as administrator**.
4. Wait for the installation to finish. The installer creates a scheduled task for the forwarder.

Check telemetry on the server:

```powershell
Invoke-RestMethod 'http://127.0.0.1:8010/api/telemetry/status?topology=enterprise_20n'
```

For configuration details, see `tools\sysmon\SETUP_OTHER_LAPTOP.md`.

---

## 11. How to run a complete multi-laptop demonstration

1. Connect all laptops to the same trusted network.
2. On the server laptop, load API keys and start the backend on port `8010`.
3. Start the React dashboard on port `5173`.
4. Confirm `http://SERVER_IP:8010/api/health` from a client laptop.
5. Start the heartbeat or live-endpoint agent on every client with a unique endpoint ID.
6. Open the dashboard on the server laptop at `http://localhost:5173` and switch to **Reality** mode.
7. Show newly connected endpoints in **Topology** and telemetry evidence in **Telemetry**.
8. Use the simulation page to run the offline world-model scenario. Real endpoint telemetry remains evidence and does not become simulated attacker input.
9. Review the ranked actions in **Patches**. Enter the response API key only when saving the cost model or sending an authorized response action.

---

## 12. Troubleshooting

### Client cannot reach the API

On the client:

```powershell
Test-NetConnection SERVER_IP -Port 8010
```

- Confirm the server backend is running with host `0.0.0.0`.
- Confirm the server laptop and client are on the same network.
- Confirm the Windows Firewall rule for port `8010` is enabled.
- Confirm you used the LAN IP, not `127.0.0.1` or `localhost`.

### Dashboard is not reachable from another laptop

- Start Vite with `--host 0.0.0.0` as shown in section 4.
- Confirm TCP port `5173` is allowed through the Private firewall profile.
- The dashboard proxy only works when the API is running locally on the server laptop at port `8010`.

### API returns `401 Unauthorized`

- The telemetry key is missing or out of date. After `rotate_keys.ps1`, every old bundle and installed agent is rejected: rebuild the bundles and reinstall them.
- The backend always uses the ingest key in `.defendnet-secrets.cmd` when that file exists, even if an environment variable says otherwise.
- Make sure the client sends the key in the command shown in this guide.

### Quarantine returns `409`

- The endpoint runs a heartbeat-only agent (Mac, Windows heartbeat or Defender polling). Only the Sysmon forwarder can apply quarantine.
- Or a previous command for that endpoint is still pending; wait for the agent to acknowledge it.

### Client appears offline

- Keep the agent terminal window open.
- The API marks an endpoint offline when no heartbeat arrives for about 30 seconds.
- Use a unique `EndpointId` for every client.

### Port already in use

Find the process on the server laptop:

```powershell
Get-NetTCPConnection -LocalPort 8010 -State Listen | Select-Object OwningProcess
Get-NetTCPConnection -LocalPort 5173 -State Listen | Select-Object OwningProcess
```

Stop only the identified DefendNet process, then restart the relevant terminal command.

---

## 13. Stop the system safely

- Press `Ctrl+C` in the backend terminal.
- Press `Ctrl+C` in the frontend terminal.
- Press `Ctrl+C` in each client agent terminal.
- For Sysmon forwarding, remove or disable the scheduled task only if you no longer want telemetry forwarding.
- Rotate the telemetry and response keys after a public demo or whenever a client bundle may have been copied outside the team.
