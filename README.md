# DefendNet: The Cyber-Security "War Game" Dreamer

![DefendNet](https://img.shields.io/badge/AI-Cybersecurity-blue)
![Python](https://img.shields.io/badge/Python-3.11+-green)
![Status](https://img.shields.io/badge/Status-Prototype-orange)

DefendNet is an AI-powered cybersecurity platform that creates a digital twin of an organization's network and runs continuous multi-agent reinforcement learning (MARL) "war games" overnight to proactively identify and prioritize critical vulnerabilities.

Instead of relying on periodic penetration tests or reactive alerts, DefendNet continuously simulates thousands of zero-day attacks inside a learned world model. By morning, it provides a single, actionable priority—such as "Patch Sarah's VPN client"—which will statistically disrupt the majority of successful attack paths.

## 🚀 Key Features

*   **Network Knowledge Graph**: Automatically maps devices, connections, software, and vulnerabilities (CVEs) into a unified graph representation.
*   **World Model ("Dream Engine")**: Learns the network's transition dynamics, predicting how attacks move through systems without touching real infrastructure.
*   **Multi-Agent RL**: Pits a Red Agent (Attacker) against a Blue Agent (Defender) in a simulated arms race to discover novel, complex attack chains that humans might miss.
*   **Prioritized Actionable Reports**: Analyzes 10,000+ simulated attack episodes to recommend the most critical bottleneck patch, eliminating overwhelming alert noise.
*   **Interactive Dashboard**: A robust Streamlit and web frontend to visualize network topology, review MARL progress, and read generated morning security reports.

## 📂 Project Structure

```text
D:\DefendNet\
├── checkpoints/       # Trained agent models and GNN checkpoints
├── configs/           # Configuration files for training and simulation
├── data/              # Training data, episode logs, transitions
├── demo/              # Streamlit demo application and UI
├── docs/              # Additional documentation
├── logs/              # Application and training execution logs
├── notebooks/         # Jupyter notebooks for data exploration
├── reports/           # Generated PDF and JSON morning security reports
├── src/ / lib/        # Core engine, environments, and world model logic
├── tests/             # Unit and integration tests
├── web/               # Frontend React application components
├── start.ps1          # Main Windows execution script
└── requirements.txt   # Exact pinned dependencies
```

## 🛠 Getting Started

DefendNet is optimized for Windows PowerShell environments. The `start.ps1` script handles virtual environment creation, dependency installation, and GPU detection automatically.

### Option 1: Quick Demo (Recommended)
Starts the interactive Streamlit dashboard immediately, assuming pre-trained models exist.

```powershell
cd D:\DefendNet
.\start.ps1 demo
```
*Opens `http://localhost:8501` in your browser.*

### Option 2: Full Training
Runs the complete 8-stage pipeline from data generation to MARL self-play and report generation. **Note: This process takes ~12-14 hours.**

```powershell
cd D:\DefendNet
.\start.ps1 train
```

### Option 3: Training + Demo
Runs the full training pipeline and automatically launches the Streamlit dashboard upon completion.

```powershell
cd D:\DefendNet
.\start.ps1 full
```

## 📊 Dashboard Overview

Once the dashboard is running (`http://localhost:8501`), you have access to four main views:
1. **Interactive Network Graph**: Visualizes the organizational network topology and asset connections.
2. **Patch Ranking (CVSS vs DefendNet)**: Shows why DefendNet's contextual recommendations outperform standard CVE severity scores.
3. **MARL Arms Race**: Charts the 5-round learning curve of the Red vs. Blue agents.
4. **Morning Report**: Provides the synthesized daily recommendations with the top 5 patches.

## ⚙️ Tech Stack

*   **Machine Learning**: `torch`, `torch-geometric`, `stable-baselines3`, `sb3-contrib`
*   **Reinforcement Learning Environment**: `gymnasium`, `pettingzoo`, `supersuit`
*   **Data & Graphs**: `networkx`, `numpy`, `pandas`, `h5py`
*   **Visualization & UI**: `streamlit`, `pyvis`, `plotly`
*   **Reporting**: `weasyprint`, `reportlab`, `jinja2`

## 🐛 Troubleshooting

*   **Execution Policy Error**: Run `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser` in PowerShell.
*   **GPU Missing**: The script will automatically fall back to CPU, though training will be significantly slower.
*   **Port 8501 In Use**: Stop the existing Streamlit process (`Get-Process streamlit | Stop-Process -Force`) or specify a different port.

*Refer to `START_GUIDE.md` for more detailed troubleshooting.*
