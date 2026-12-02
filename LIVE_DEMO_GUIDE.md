# DefendNet — Live Multi-Laptop Demo Guide

> **Purpose:** Step-by-step instructions to demonstrate DefendNet detecting simulated malware
> across 2–3 real laptops connected to a shared network, live in front of hackathon judges.

---

## Table of Contents

- [Prerequisites (Both Approaches)](#prerequisites-both-approaches)
- [Approach 1 — WiFi Hotspot + Live Telemetry Agents (⭐ Recommended)](#approach-1--wifi-hotspot--live-telemetry-agents--recommended)
- [Approach 2 — Sysmon + Windows Event Forwarding (Advanced)](#approach-2--sysmon--windows-event-forwarding-advanced)
- [The "Attack" — What To Run on the VM](#the-attack--what-to-run-on-the-vm)
- [Demo Script for Judges (3-Minute Talk Track)](#demo-script-for-judges-3-minute-talk-track)
- [Troubleshooting](#troubleshooting)

---

## Prerequisites (Both Approaches)

### Hardware

| Role | Machine | Requirements |
|---|---|---|
| **Laptop A** (Server) | Your primary laptop | Runs DefendNet backend + React dashboard |
| **Laptop B** (Agent) | A teammate's laptop | Windows 10/11, PowerShell 5.1+ |
| **Laptop C** (Attacker) | Your or another teammate's laptop | Windows with VirtualBox or Hyper-V, a lightweight Linux VM (Kali/Ubuntu) |

### Software Pre-Installed

- **Laptop A:** Python 3.10+, Node.js 18+, DefendNet repo at `D:\DefendNet`
- **Laptop B:** PowerShell 5.1+ (built into Windows)
- **Laptop C:** VirtualBox/Hyper-V with a Linux VM (Kali Linux recommended for pre-installed `nmap`, `netcat`, etc.)

### Network

- All laptops must be on the **same network**. The easiest way:
  - Turn on **Mobile Hotspot** on Laptop A (Settings → Network → Mobile Hotspot)
  - Connect Laptops B & C to that hotspot
  - Note Laptop A's IP on the hotspot interface (e.g., `192.168.137.1`)

---

## Approach 1 — WiFi Hotspot + Live Telemetry Agents (⭐ Recommended)

> **Why this approach:** Zero installation on agent laptops. Uses the existing
> `live_laptop_telemetry.ps1` script that ships with DefendNet. Works in 10 minutes of setup.

### Phase 1 — Start DefendNet Server on Laptop A

Start the whole web stack with the launcher. It generates and loads the API keys,
starts the backend on `0.0.0.0:8010` and the frontend on `0.0.0.0:5173`, and wires the
frontend proxy to the backend:

```powershell
cd D:\DefendNet
powershell -ExecutionPolicy Bypass -File .\run.ps1
```

> Both servers listen on all interfaces, so Laptops B and C can reach them over the hotspot.
> Response actions (quarantine/restore) need the response key from `.defendnet-secrets.cmd`.
> There is no localhost bypass. Keep that file off slides and screenshots.

**Verify:** Open `http://192.168.137.1:5173` (replace with Laptop A's actual hotspot IP) in a browser.
You should see the DefendNet dashboard.

### Phase 2 — Find Laptop A's Hotspot IP

```powershell
# Run on Laptop A
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -like "*Wi-Fi*" -or $_.InterfaceAlias -like "*Hotspot*" } | Select-Object IPAddress, InterfaceAlias
```

Note the IP (e.g., `192.168.137.1`). This is `$SERVER_IP` in all commands below.

### Phase 3 — Run Telemetry Agent on Laptop B

Copy just one file to Laptop B: `D:\DefendNet\tools\live_laptop_telemetry.ps1`

> You can use a USB drive, email, or shared folder to copy this file. It's a single self-contained script.

On **Laptop B**, open PowerShell and run:

```powershell
# Replace 192.168.137.1 with Laptop A's actual IP
.\live_laptop_telemetry.ps1 `
  -IngestUrl "http://192.168.137.1:8010/api/telemetry/ingest" `
  -Topology "enterprise_20n" `
  -Mode "enriched" `
  -TargetNode "node_05_app"
```

**What this does:**
- Scrapes all active TCP connections (`Get-NetTCPConnection`)
- Scrapes top running processes (`Get-Process`)
- In `enriched` mode, adds realistic seed attack events (credential access, lateral movement, privilege escalation)
- Sends everything to DefendNet's `/api/telemetry/ingest` endpoint
- Events appear on the dashboard under **Telemetry Status**

### Phase 4 — Run Telemetry Agent on Laptop C (Host OS)

Same as Laptop B. Copy the script and run:

```powershell
.\live_laptop_telemetry.ps1 `
  -IngestUrl "http://192.168.137.1:8010/api/telemetry/ingest" `
  -Topology "enterprise_20n" `
  -Mode "pure" `
  -TargetNode "node_03_workstation"
```

> Use `"pure"` mode on Laptop C's host OS so it only sends real telemetry. The VM will
> generate the "suspicious" activity later.

### Phase 5 — Launch the "Attack" VM on Laptop C

See [The "Attack" section](#the-attack--what-to-run-on-the-vm) below for what to run inside the VM.

After the attack runs, re-run the telemetry script on Laptop C's host:

```powershell
# The new suspicious connections from the VM will now appear in Get-NetTCPConnection
.\live_laptop_telemetry.ps1 `
  -IngestUrl "http://192.168.137.1:8010/api/telemetry/ingest" `
  -Topology "enterprise_20n" `
  -Mode "enriched" `
  -TargetNode "node_09_db"
```

> Switching to `enriched` mode now injects the attack chain seed events alongside the real
> connections, simulating what a real SIEM integration would detect.

### Phase 6 — Show Results on the Dashboard

On **Laptop A's browser** (the dashboard):

1. Open **Live Endpoint Telemetry** (`/telemetry`). The attacked laptop's heartbeat,
   the new suspicious events and its security state appear here. This page is the
   *live* part of the demo: detection, plus quarantine/restore with the response key.
2. Open **Attack Simulation Replay** (`/simulation`). Pick the topology, the
   **World model engine** (`Rule-based` or `Learned GNN`) and a seed, then click
   **Run new simulation**. This is an *offline* world model. It never uses live
   telemetry as attack input and sends no packets. The evidence panel shows the
   attacker policy, the world-model engine and the seed, so any run can be reproduced.
3. Open **Patch Optimization & ROI** (`/patches`). It ranks every (node, CVE) patch by
   how many simulated attacks it blocks, next to its CVSS rank.

**Verify telemetry was ingested:**
```powershell
# Run from any machine
Invoke-RestMethod "http://192.168.137.1:8010/api/telemetry/status?topology=enterprise_20n"
```

Expected output includes `event_count > 0`, `critical_reaches > 0`.

### Phase 7 — Run the Full Live Demo Script (Optional, Automated)

DefendNet ships with an automated demo orchestrator that chains ingest → simulate → patch optimize:

```powershell
# Run on Laptop A
cd D:\DefendNet\tools
.\run_live_demo.ps1 `
  -ApiBaseUrl "http://127.0.0.1:8010" `
  -Topology "enterprise_20n" `
  -Mode "enriched" `
  -Episodes 1000 `
  -TelemetryWeight 0.6
```

This prints a summary: telemetry event counts, the simulated attack success rate,
the number of distinct attack paths, the most common path, and the top patch actions
with their simulated impact. **Read the numbers off your own run.** They depend on
the topology, the seed and the trained checkpoints, so do not quote numbers from
an older rehearsal.

---

## Approach 2 — Sysmon + Windows Event Forwarding (Advanced)

> **Why this approach:** Captures kernel-level events (process creation, network connections,
> registry modifications, DLL loads) via Microsoft Sysmon. Far richer and more realistic
> telemetry than Approach 1. **Tradeoff:** More setup time required (20–30 minutes per laptop).

### Phase 1 — Start DefendNet Server on Laptop A

Same as Approach 1, Phase 1. Start backend on `0.0.0.0:8010` and frontend on `0.0.0.0:5173`.

### Phase 2 — Build a Client Bundle on Laptop A

DefendNet includes a one-command bundle builder that packages everything the agent laptops need:

```powershell
cd D:\DefendNet\tools\sysmon

# Build a pre-filled bundle with your server's IP baked in
.\build_client_bundle.ps1 `
  -PresetIngestUrl "http://192.168.137.1:8010/api/telemetry/ingest" `
  -PresetApiKey "" `
  -PresetTopology "enterprise_20n" `
  -PresetSource "sysmon_forwarder"
```

This creates a zip file at:
```
tools/sysmon/dist/DefendNetSysmonClientBundle-YYYYMMDD-HHMMSS.zip
```

### Phase 3 — Deploy Bundle to Laptops B & C

**Option A — USB Drive (Simplest):**
1. Copy the generated `.zip` to a USB drive
2. Plug into Laptop B, extract the zip
3. Right-click `RUN_SETUP_AS_ADMIN.cmd` → **Run as administrator**
4. Repeat for Laptop C

**Option B — LAN Share (No USB needed):**

On Laptop A:
```powershell
cd D:\DefendNet\tools\sysmon
.\prepare_and_share_bundle_lan.ps1 -CreateSmbShare -Force
```

On Laptop B/C (Admin PowerShell):
```powershell
# Replace LAPTOP-A with Laptop A's hostname
$bundle = "\\LAPTOP-A\DefendNetBundle\DefendNetSysmonClientBundle-latest.zip"
.\download_and_setup_other_laptop.ps1 -BundleSource $bundle
```

**Option C — Remote Push from Laptop A (Zero-Touch):**
```powershell
cd D:\DefendNet\tools\sysmon
$cred = Get-Credential  # Admin creds for target laptops

.\deploy_bundle_to_laptops.ps1 `
  -ComputerName LAPTOP-B,LAPTOP-C `
  -Credential $cred `
  -Force
```

> This remotely copies the bundle, creates a scheduled task, and starts the Sysmon forwarder —
> all without touching the target laptops.

### Phase 4 — What Gets Installed on Agent Laptops

The bundle installs and configures:

| Component | Purpose |
|---|---|
| **Sysmon** (`sysmonconfig.xml`) | Captures process creation (Event 1), network connections (Event 3), file creation (Event 11), registry modifications (Event 13) |
| **forwarder.py** | Python script that reads Windows Event Log for Sysmon events, batches them, and POSTs to DefendNet's ingest API every 5 seconds |
| **Scheduled Task** | Runs forwarder automatically on boot (SYSTEM account) |
| **forwarder.env** | Pre-configured with your server IP, topology, and API key |

### Phase 5 — Verify Sysmon Is Forwarding

On Laptop B/C, check forwarder is running:
```powershell
Get-ScheduledTask -TaskName "DefendNetSysmonForwarder" | Select-Object State
# Should show: Running
```

On Laptop A, check events are being received:
```powershell
Invoke-RestMethod "http://127.0.0.1:8010/api/telemetry/status?topology=enterprise_20n"
# event_count should be > 0 and increasing
```

### Phase 6 — Launch the Attack VM & Detect

Same as Approach 1. Run the attack on Laptop C's VM (see next section).

**The difference with Sysmon:** When the VM runs `nmap` or connects to other machines, Sysmon on Laptop C's host captures:
- **Event 3 (Network Connect):** VM bridged adapter connections to other IPs
- **Event 1 (Process Create):** Any suspicious processes spawned
- **Event 11 (File Create):** Dropped files from the "malware"

These are all forwarded to DefendNet automatically by the forwarder service, creating a rich event stream that the hybrid simulation uses to detect the attack path.

### Phase 7 — Show Results

Same as Approach 1, Phase 6. Open the dashboard on Laptop A and run a hybrid simulation.

---

## The "Attack" — What To Run on the VM

> These are **safe, non-malicious** network scanning commands that produce the kind of telemetry
> DefendNet is designed to detect. They look suspicious to monitoring tools without causing harm.

### Option A — Simple Port Scan (Recommended for Demo)

Inside the Linux VM on Laptop C:

```bash
# Scan Laptop A (the server)
nmap -sT -T4 192.168.137.1

# Scan Laptop B
nmap -sT -T4 192.168.137.X

# Rapid connection attempts (simulates brute force)
for i in $(seq 1 50); do
  nc -z -w1 192.168.137.1 22 80 443 3389 8010 5432 2>/dev/null
  echo "Attempt $i"
done
```

### Option B — Simulated Lateral Movement

```bash
# SSH brute-force attempt (will fail, but generates connection telemetry)
for i in $(seq 1 20); do
  ssh -o ConnectTimeout=1 -o StrictHostKeyChecking=no admin@192.168.137.1 2>/dev/null
  ssh -o ConnectTimeout=1 -o StrictHostKeyChecking=no admin@192.168.137.X 2>/dev/null
done

# HTTP reconnaissance
curl -s http://192.168.137.1:8010/api/status
curl -s http://192.168.137.1:8010/api/topology/enterprise_20n
curl -s http://192.168.137.1:8010/api/telemetry/status
```

### Option C — "Malware-Like" File Drop (Visual Impact)

```bash
# Create a suspicious-looking file (harmless)
echo "This is a simulated ransomware payload" > /tmp/ransomware_payload.exe
echo "Exfiltrating data..." > /tmp/exfil_log.txt

# Simulate data exfiltration attempt
curl -X POST http://192.168.137.1:8010/api/telemetry/ingest \
  -H "Content-Type: application/json" \
  -d '{
    "source": "malware_vm",
    "topology": "enterprise_20n",
    "events": [{
      "event_id": "malware-001",
      "timestamp": "'$(date -u +%Y-%m-%dT%H:%M:%SZ)'",
      "source_node": "'"$HOSTNAME"'",
      "target_node": "customer_db",
      "event_type": "data_exfiltration",
      "cve_id": "CVE-2024-DEMO-001",
      "cvss_score": 9.5,
      "confidence": 0.92,
      "blocked": false,
      "reached_critical": true,
      "raw": {
        "payload_type": "ransomware_simulator",
        "bytes_attempted": 50000,
        "target_data": "customer_records"
      }
    }]
  }'
```

> **This is the money shot for the demo.** This directly injects a high-confidence, critical-reaching
> event into DefendNet. The dashboard will immediately show a spike in risk and recommend patching
> the attack path.

---

## Demo Script for Judges (3-Minute Talk Track)

| Time | What You Do | What You Say |
|:---:|---|---|
| **0:00** | Show the Executive Overview with healthy endpoints | *"This is DefendNet monitoring our live network. 3 machines, all healthy."* |
| **0:30** | Point to telemetry panel showing events from Laptops B & C | *"Each machine runs a lightweight telemetry agent — it sends real OS-level network and process data to DefendNet."* |
| **1:00** | Switch to VM on Laptop C, run the nmap scan | *"Now I'm simulating a compromised machine. This VM is running a port scan — the kind of thing real malware does for reconnaissance."* |
| **1:30** | Back on Laptop A, open **Live Endpoint Telemetry** | *"The agent's events arrive within seconds. DefendNet flags the machine, and an analyst can quarantine it from here. That action is authenticated and audited."* (Quarantine only the laptop running the **Sysmon forwarder**. Heartbeat-only and Mac agents have no quarantine button, and the API answers 409.) |
| **1:45** | Open **Attack Simulation Replay** and run a simulation | *"Separately, we ask: if an attacker got a foothold, where could they go? DefendNet runs thousands of offline attack episodes on a digital twin of this network. Nothing touches the real machines."* |
| **2:15** | Results appear: success rate, replayed path, evidence panel | *"Here is the simulated success rate and the most common route to the crown-jewel asset. The evidence panel records the model, engine and seed, so anyone can reproduce this run."* (Read the numbers from the screen.) |
| **2:30** | Open **Patch Optimization & ROI** | *"Here is the actionable output: the patch that blocks the most simulated attacks, next to its CVSS rank. The highest-CVSS vulnerability is often not the one that matters on this network."* |
| **2:50** | Show the benchmark (`reports/benchmark_patch_ranking.md`) | *"We tested this on three networks, three seeds and held-out simulated attacks. If the crown-jewel server itself can be patched, a careful admin who patches critical assets first does as well as we do. The difference shows when it can't be patched: with three patches we cut simulated attack success by about 7 points on the 20-node network, where CVSS order cuts 3, and by 8.7 versus 3.2 on the 30-node network."* (Quote Scenario B, k=3. The 20-node figure is 7.2 ± 2.1 across seeds. The ground truth is our own simulator, so do not claim real-world validation.) |

---

## Troubleshooting

### "Connection refused" from Laptops B/C

- Ensure backend is started with `--host 0.0.0.0`, NOT `--host 127.0.0.1`
- Check Windows Firewall on Laptop A: allow inbound on port `8010` and `5173`
  ```powershell
  # Run on Laptop A (Admin PowerShell)
  New-NetFirewallRule -DisplayName "DefendNet Backend" -Direction Inbound -Port 8010 -Protocol TCP -Action Allow
  New-NetFirewallRule -DisplayName "DefendNet Frontend" -Direction Inbound -Port 5173 -Protocol TCP -Action Allow
  ```

### Hotspot IP not found

```powershell
ipconfig | Select-String -Pattern "192.168" -Context 1,0
```
Look for the adapter named "Local Area Connection* X" or "Wi-Fi Direct".

### Telemetry not appearing on dashboard

1. Check ingest worked: `Invoke-RestMethod "http://$SERVER_IP:8010/api/telemetry/status?topology=enterprise_20n"`
2. Make sure Data Source is set to `hybrid` or `telemetry` (not `simulation`)
3. Re-run the telemetry script — it's a one-shot, not a daemon

### VM can't reach the network

- VirtualBox: Set network adapter to **Bridged Adapter** (bridges to the hotspot)
- Hyper-V: Create an **External Switch** bound to the WiFi adapter
- Verify: From inside the VM, `ping 192.168.137.1` should work

### Sysmon forwarder not starting (Approach 2)

```powershell
# Check task status
Get-ScheduledTask -TaskName "DefendNetSysmonForwarder" | Format-List *

# Check Sysmon is installed
sysmon -c

# Manually start forwarder for debugging
cd C:\ProgramData\DefendNet\SysmonForwarder
.\.venv\Scripts\python.exe forwarder.py
```

---

## Pre-Demo Checklist

- [ ] Laptop A hotspot is ON and IP is noted
- [ ] Backend is running on `0.0.0.0:8010` (check with `curl http://localhost:8010/api/status`)
- [ ] Frontend is running on `0.0.0.0:5173`
- [ ] Firewall rules added for ports 8010 and 5173
- [ ] Laptop B connected to hotspot and telemetry script tested
- [ ] Laptop C connected to hotspot, host telemetry tested
- [ ] VM on Laptop C has bridged networking and can ping Laptop A
- [ ] Attack commands tested inside VM at least once
- [ ] Dashboard opens from Laptop B/C's browser (sanity check)
- [ ] Ran full demo flow end-to-end at least once in rehearsal
- [ ] `.runtime-python310\python.exe -m unittest discover -s tests -t .` passes on the demo laptop
- [ ] `/api/status` lists `gnn` under `transition_engines.available` (otherwise demo the rule-based engine only)
- [ ] The laptop you will quarantine runs the **Sysmon forwarder**, installed from a client bundle built **after** the last key rotation; quarantine and restore both tested once
- [ ] Endpoint bundles rebuilt **on the demo hotspot** (`tools\endpoint_heartbeat\rebuild_direct_connect_bundles.ps1`), so they contain the hotspot IP and the current key
- [ ] Backend restarted after any key rotation (it reads the response keys at startup)
