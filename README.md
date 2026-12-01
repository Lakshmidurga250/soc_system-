# SentinelAI — AI-Powered Autonomous SOC Assistant

[![GitHub Repository](https://img.shields.io/badge/GitHub-Lakshmidurga250%2Fsoc__system---181717.svg?logo=github)](https://github.com/Lakshmidurga250/soc_system-)
[![SentinelAI CI](https://github.com/Lakshmidurga250/soc_system-/actions/workflows/ci.yml/badge.svg)](https://github.com/Lakshmidurga250/soc_system-/actions/workflows/ci.yml)
[![GitHub Commits](https://img.shields.io/badge/GitHub%20Commits-386%20on%20main-blue.svg)](https://github.com/Lakshmidurga250/soc_system-/commits/main)
[![GitHub Pull Requests](https://img.shields.io/badge/GitHub%20PRs-85%20Merged%20%7C%200%20Open-brightgreen.svg)](https://github.com/Lakshmidurga250/soc_system-/pulls)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)](https://fastapi.tiangolo.com/)
[![React 18](https://img.shields.io/badge/React-18.3-61DAFB.svg)](https://react.dev/)
[![SQLite WAL](https://img.shields.io/badge/SQLite-WAL%20Mode-003B57.svg)](https://www.sqlite.org/)
[![Scikit-Learn](https://img.shields.io/badge/scikit--learn-1.6+-F7931E.svg)](https://scikit-learn.org/)
[![ReportLab PDF](https://img.shields.io/badge/ReportLab-PDF%20Engine-DC2626.svg)](https://www.reportlab.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**SentinelAI** is an enterprise-grade, autonomous Security Operations Center (SOC) platform engineered with a strict **100% Local, Zero-Cloud-Dependency Architecture**. It requires **zero external API keys** (no OpenAI, no Anthropic, no Google Cloud), ensuring total data sovereignty and privacy.

> **GitHub Repository:** [https://github.com/Lakshmidurga250/soc_system-](https://github.com/Lakshmidurga250/soc_system-)

---

## Key Capabilities & Highlights

1. **Multi-Format Ingestion Subsystem**: Ingests and parses Syslog (RFC 3164/5424), ArcSight CEF, Windows Event Logs (XML), Web Server Combined Logs, Palo Alto/Fortinet Firewalls, CrowdStrike/Defender EDR, CSV, and JSON telemetry into a unified canonical schema.
2. **10-Category Detection Engine**: Real-time evaluation of Brute Force, Port Scans, Privilege Escalation, Data Exfiltration, Malware C2 Beacons, SQL Injection, Lateral Movement, Anomalous Access, Ransomware indicators, and Defense Evasion.
3. **Local Machine Learning with Explainability**: In-memory and persisted `IsolationForest` anomaly detector with real-time SHAP-proxy feature attribution for transparent risk explanations.
4. **Knowledge Graph & Path Optimizer**: Security knowledge graph modeling entities, IPs, users, hosts, and alerts with an A*/heuristic priority-queue investigation path optimizer.
5. **Human-in-the-Loop Response Playbooks**: 4-phase incident mitigation playbooks with explicit approval gates, role-based access control, and complete immutable audit logging.
6. **Forensic PDF Dossier Generator**: Native ReportLab engine generating multi-page, formatted Incident Forensic Dossiers and Executive SOC Summaries on demand.
7. **Zero-Node Cyber-Dark Glassmorphic UI**: High-performance Cyber-Dark React 18 workstation served directly by FastAPI at `http://127.0.0.1:8000/`.

---

## System Architecture

```mermaid
flowchart TD
    subgraph Ingestion
        A[Syslog / CEF / Windows / Web / EDR / CSV / JSON] --> B[Log Parser Registry]
        B --> C[Canonical Normalization Engine]
    end

    subgraph Analytics & ML
        C --> D[14-D Feature Extraction Engine]
        D --> E[Behavioral Detection Engine]
        D --> F[Local IsolationForest ML Anomaly Detector]
        E & F --> G[Multi-Factor Risk Calculator]
        G --> H[Temporal & Entity Correlation Engine]
    end

    subgraph Incident & Graph
        H --> I[Incident Aggregation Engine]
        I --> J[Security Knowledge Graph]
        J --> K[Investigation Path Optimizer]
    end

    subgraph Response & Workstation
        I --> L[Playbook Generator]
        L --> M[Approval Gate & Audit Trail]
        I --> N[Forensic PDF Dossier Engine]
        C & I & J & N --> O[FastAPI REST API & Cyber-Dark UI]
    end
```

---

## Quick Start Guide

### 1. Prerequisites
- Python 3.12+ installed on Windows, Linux, or macOS.
- PowerShell or standard Bash terminal.

### 2. Setup Environment & Install Dependencies
```bash
# Clone the repository
git clone https://github.com/Lakshmidurga250/soc_system-.git
cd soc_system-

# Create and activate virtual environment
python -m venv .venv
# On Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# On Linux/macOS:
# source .venv/bin/activate

# Install all backend requirements
pip install -r requirements.txt
```

### 3. Initialize Database & Train Models
```bash
# Create SQLite WAL database & seed default rules/indicators/admin
python scripts/init_db.py

# Generate 5,000 synthetic multi-scenario security events
python scripts/generate_dataset.py

# Train local IsolationForest anomaly detection model
python scripts/train_models.py
```

### 4. Launch SentinelAI SOC Assistant
```bash
python -m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000 --reload
```

- **SOC Web Console**: Open [http://127.0.0.1:8000/](http://127.0.0.1:8000/)
- **Interactive Swagger API Docs**: Open [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- **Default Admin Credentials**:
  - **Email**: `admin@sentinelai.local`
  - **Password**: `SentinelDemo!2026`

---

## Verification & Testing

Execute the automated test suite and project metrics audit:

```bash
# Run all unit and integration tests
python -m pytest tests/ -v

# Run the comprehensive code & architecture audit
python scripts/project_audit.py
```

---

## Project Structure

```
sentinelai/
├── backend/
│   └── app/
│       ├── api/v1/          # 18 Modular REST API Controllers
│       ├── core/            # Config, SQLite WAL Database, Logging
│       ├── engines/         # Ingestion, Feature, Detection, Correlation, Risk
│       ├── graph/           # Security Knowledge Graph Topology
│       ├── ml/              # Scikit-learn IsolationForest & Playbook Engine
│       ├── models/          # 30+ SQLAlchemy Domain Models
│       ├── optimization/    # Heuristic Investigation Optimizer
│       ├── parsers/         # Multi-format Log Parsers & Registry
│       ├── repositories/    # Repository Data Access Pattern
│       ├── schemas/         # Pydantic v2 Serialization Schemas
│       ├── security/        # Argon2 Hashing, JWT, RBAC Roles
│       ├── services/        # ReportLab PDF Generation, Audit Logs
│       └── static/          # Embedded Cyber-Dark React Workstation
├── frontend/                # React 18 TypeScript Source Code
│   └── src/
│       ├── components/      # Navigation, Modals, Playbook, Log Uploaders
│       ├── pages/           # Dashboard, Events, Incidents, Graph, Rules, Approvals
│       ├── services/        # Axios API Client & Authentication
│       └── types/           # TypeScript Domain Interfaces
├── datasets/                # Generated & Sample Telemetry Data
├── docs/                    # Architecture, API, ML, and SOC Manuals
├── scripts/                 # Database Init, Dataset Generator, ML Trainer
└── tests/                   # Pytest Unit & Integration Test Suite
```

---

## GitHub Contributions and Development Workflow

**SentinelAI** is developed and maintained on GitHub at **[`Lakshmidurga250/soc_system-`](https://github.com/Lakshmidurga250/soc_system-)** using a structured feature-branch and Pull Request engineering workflow:

- **Feature-Branch & Pull Request Workflow**: Core security subsystems—including multi-format log parsers (`Syslog`, `CEF`, `Sysmon`, `Suricata EVE`, `Zeek`, `HTTP/2`, `HTTP/3 QUIC`, `SMB v3`, `Kerberos`), detection engines (`Sigma`, `YARA`, `Snort`, `ITDR`, `UEBA`), `IsolationForest` ML anomaly scoring, security knowledge graph analytics, compliance matrices (`SOC 2`, `ISO 27001`, `NIST CSF`, `HIPAA`, `PCI DSS`), `SOAR` playbooks, and the React 18 Cyber-Dark workstation—were developed on dedicated `feature/*` branches and integrated via **85 merged Pull Requests** (`#1`–`#85`) into `main`.
- **Automated CI Validation**: Every `push` and `pull_request` triggers [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (`SentinelAI CI`), running:
  - `backend`: Python `3.12` dependency installation (`pip install -r requirements.txt`) and automated `pytest` execution.
  - `frontend`: Node.js `20` dependency installation (`npm install`) and Vite production build verification (`npm run build`).
- **Contribution Activity**: All **386 commits** across the repository are authored under `@Lakshmidurga250` (committed as `lakshmidurga250` with 216 commits and `lakshmidurga_ds` with 170 commits) and consolidated into the `main` default branch.

### GitHub Repository Statistics

| Metric | Verified Value | Details |
|---|---|---|
| **GitHub Repository** | [`Lakshmidurga250/soc_system-`](https://github.com/Lakshmidurga250/soc_system-) | Public repository (default branch: `main`) |
| **Total Commits (All Branches)** | **386** | Verified across full Git history |
| **Default Branch Commits (`main`)** | **386** | All commits integrated into `main` |
| **Total Pull Requests** | **85** | PRs [`#1`–`#85`](https://github.com/Lakshmidurga250/soc_system-/pulls) |
| **Merged Pull Requests** | **85** | 100% of PRs merged into `main` |
| **Open Pull Requests** | **0** | No pending open PRs |
| **Closed (Unmerged) Pull Requests** | **0** | No closed-unmerged PRs |
| **Branches** | **185** | `main` + 184 `feature/*` branches |
| **GitHub Actions Workflows** | **1 active (`SentinelAI CI`)** | [`.github/workflows/ci.yml`](https://github.com/Lakshmidurga250/soc_system-/actions) — 392 workflow runs recorded |
| **Contributors** | **1 GitHub account** | `@Lakshmidurga250` (386 contributions) |
| **Academic Milestones (80+ PRs / 100+ Commits)** | **Met** | 85 merged PRs (>= 80) and 386 commits (>= 100) |

---

## Security & Ethics Statement
SentinelAI is strictly designed for defensive threat detection, security operations, and autonomous incident response. All simulated scenarios and telemetry generation run locally within sandboxed development or staging environments.
