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
| Sysmon forwarder (`tools/sysmon`, section 10) | Yes | Sysmon process/network events and Defender alerts | **Yes** (Windows Firewall rules on the protected ports) |
| `windows_live_endpoint_agent.ps1` (section 6) | Yes | Defender alerts; optional safe demo detection | No |
| `windows_heartbeat_agent.ps1` (section 5) | Yes | No | No |
| macOS agents (section 8) | Yes | Optional safe demo detection only | No |

Heartbeat-only agents report `response_capable=false`. The dashboard hides the quarantine button for them and the API rejects commands for them with `409`, so a command never gets stuck pending.

All devices must join the same trusted Wi-Fi, Ethernet LAN, or hotspot. For a quick live demonstration, make the server laptop the Wi-Fi hotspot and connect the other laptops to it.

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

On each Windows client laptop, open PowerShell in the folder containing the file and run the following. Use a **unique** endpoint ID for every laptop.

```powershell
.\windows_heartbeat_agent.ps1 `
  -ApiUrl 'http://SERVER_IP:8010' `
  -ApiKey 'TELEMETRY_INGEST_API_KEY' `
  -EndpointId 'laptop-b' `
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
export DEFENDNET_ENDPOINT_ID='macbook-demo'
export DEFENDNET_TOPOLOGY='enterprise_20n'
./macos_heartbeat_agent.sh
```

Keep the terminal open. Stop it with `Ctrl+C`. Add `export DEFENDNET_EMIT_SIMULATED_DETECTION=1` before starting it to send one safe demo detection instead.

`macos_connect_agent.sh` is an interactive alternative: it asks for the server URL (unless `DEFENDNET_API_URL` is set) and the telemetry key, so nothing is stored in the file.

---

## 9. Direct-connect bundles for a demo

The project can generate Windows and macOS heartbeat bundles prefilled with the current server IP and telemetry key.

On the server laptop, after creating `.defendnet-secrets.cmd`, connect to the Wi-Fi/hotspot and run:

```powershell
cd D:\DefendNet
.\tools\endpoint_heartbeat\rebuild_direct_connect_bundles.ps1
```

The script detects the server laptop's current LAN IP and uses port 8010. **Run it on the demo network itself** (for example after turning on the hotspot): if the IP changes, the bundles point at the wrong address. Rerun it after every key rotation.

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

> The generated Windows bundle uses one preset endpoint ID. For more than one Windows client, use the manual command in section 5 or edit the launcher so each laptop has a unique endpoint ID. Do not distribute a bundle outside the trusted demo network because it contains the telemetry key.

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
