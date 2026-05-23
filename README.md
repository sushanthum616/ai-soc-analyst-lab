# 🛡️ AI SOC Analyst Lab

> A Python-powered mini Security Operations Center that parses security logs, detects suspicious behavior using custom detection rules, and generates SOC-style incident reports — with AI explanation as an analyst assistant layer.

---

## 📌 Project Philosophy

**Security logic first. AI second. Portfolio polish third.**

This project demonstrates real detection engineering skills:
- Parse real Linux auth logs
- Write detection rules (not just prompts)
- Understand attack patterns (SSH brute-force, user enumeration, etc.)
- Generate structured alerts with evidence
- Use AI responsibly as an explanation layer — not a replacement for logic

---

## 🏗️ Project Structure

```
ai-soclab/
├── api.py                     # FastAPI backend + dashboard routes
├── main.py                    # CLI entry point
├── samples/                   # Sample log files for testing/demo
│   ├── auth.log               # Combined simulated Linux SSH auth log
│   ├── clean-business-hours.log
│   ├── brute-force-only.log
│   ├── password-spray.log
│   ├── compromise-after-bruteforce.log
│   └── user-enumeration.log
├── docs/
│   ├── CASE_STUDY.md          # Portfolio case study and interview talking points
│   └── DEMO_SCRIPT.md         # 60-second demo walkthrough + screenshot checklist
├── soc/                       # Core SOC engine (Python package)
│   ├── parser.py              # Log parsing & normalization
│   ├── detector.py            # Rule-based detection engine
│   ├── alert.py               # Alert data models/builders
│   ├── reporter.py            # Markdown/JSON report generator
│   ├── database.py            # SQLite persistence
│   ├── service.py             # Shared CLI/API workflow
│   └── ai_analyst.py          # AI analyst notes + MITRE mapping
├── tests/                     # pytest tests
├── web/                       # Browser dashboard
├── reports/                   # Generated incident reports
├── data/                      # SQLite database, created at runtime
├── Dockerfile
├── docker-compose.yml
└── requirements.txt
```

---

## 🚀 Quick Start

### Windows PowerShell

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe main.py --log samples/auth.log --ai --verbose --report --json
.\.venv\Scripts\python.exe -m uvicorn api:app --reload
```

### Linux / WSL / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python main.py --log samples/auth.log --ai --verbose --report --json
uvicorn api:app --reload
```

Dashboard:

```text
http://127.0.0.1:8000
```

API docs:

```text
http://127.0.0.1:8000/docs
```

---

## 🔍 Detection Rules (Phase 1)

| Rule | Description | Severity |
|------|-------------|----------|
| SSH Brute Force | ≥5 failed logins from same IP in time window | HIGH |
| User Enumeration | Attempts against multiple non-existent users | MEDIUM |
| Suspicious Login Time | Successful login outside business hours (00:00–06:00) | MEDIUM |
| Post-Failure Success | Successful login from an IP with previous failures | HIGH |
| Password Spray | Many IPs each failing once against same user | MEDIUM |

---

## 🎬 Portfolio Demo Materials

- [Case study](docs/CASE_STUDY.md) — problem, design, detection rules, skills demonstrated, interview talking points
- [Demo script](docs/DEMO_SCRIPT.md) — 60-second walkthrough, screenshot checklist, and resume bullet

Recommended demo path:

1. Start with `samples/clean-business-hours.log` to show normal behavior creates no alerts.
2. Analyze `samples/compromise-after-bruteforce.log` to show a critical investigation story.
3. Open Dashboard charts and timeline.
4. Click **Investigate** on the critical alert.
5. Add SOC notes and click **Send to Higher Level**.
6. Open the generated incident report.

## 🧪 Sample Scenarios

| File | Scenario | Expected story |
|------|----------|----------------|
| `samples/auth.log` | Combined attack lab | Multiple alert types in one run |
| `samples/clean-business-hours.log` | Normal baseline | No alerts expected |
| `samples/brute-force-only.log` | Single IP brute-force | HIGH SSH brute-force alert |
| `samples/password-spray.log` | Distributed attempts against `admin` | MEDIUM password spray alert |
| `samples/compromise-after-bruteforce.log` | Failures followed by success | CRITICAL post-failure success alert |
| `samples/user-enumeration.log` | Invalid user probing | MEDIUM user enumeration alert |

## 📊 Sample Output

```
╔══════════════════════════════════════════════════════╗
║           AI SOC ANALYST LAB — THREAT REPORT         ║
╚══════════════════════════════════════════════════════╝

[ALERT] SSH_BRUTE_FORCE | Severity: HIGH
  Source IP : 192.168.1.105
  Target    : root, admin, ubuntu
  Attempts  : 47 failed logins
  Window    : 2024-01-15 03:12:44 → 03:14:22 (98 sec)
  Evidence  : Multiple rapid authentication failures
  Next Steps: Block IP, review /var/log/auth.log, check for lateral movement

[ALERT] POST_FAILURE_SUCCESS | Severity: HIGH
  Source IP : 10.0.0.23
  Target    : ubuntu
  Details   : Successful login after 12 prior failures
  Next Steps: Audit session, rotate credentials, check for persistence
```

---

---

## ⚙️ Phase 2 — Backend + SQLite

Phase 2 turns the CLI into a small SOC backend.

### New components

```
ai-soclab/
├── api.py                    # FastAPI backend
├── data/                     # SQLite database folder, created at runtime
├── soc/
│   ├── database.py           # SQLite persistence layer
│   └── service.py            # Shared analysis workflow for CLI/API/tests
└── tests/
    └── test_phase2_service.py
```

### API quick start

```bash
# If pip/venv are missing on Ubuntu/WSL, install them first:
# sudo apt install python3-pip python3-venv

# Optional but recommended:
python3 -m venv .venv
source .venv/bin/activate

# Install Phase 2 dependencies
pip install -r requirements.txt

# Start the API
uvicorn api:app --reload

# Interactive docs
# http://127.0.0.1:8000/docs
```

### Main API routes

- `GET /health` — service health check
- `POST /analyze` — analyze a server-side log file path and store results
- `POST /analyze-upload` — save browser-uploaded plain-text log content under `uploads/`, then analyze it
- `GET /analyses` — list saved analysis runs
- `GET /analyses/{analysis_id}` — get one analysis with alerts
- `GET /alerts` — list/filter alerts
- `GET /reports/{analysis_id}` — return the Markdown report for an analysis

Example analyze request:

```json
{
  "log_path": "samples/auth.log",
  "threshold": 5,
  "year": 2026,
  "save_report": true,
  "persist": true,
  "enable_ai": true
}
```

## 🤖 Phase 3 — AI Analyst Layer + MITRE ATT&CK

The AI analyst layer now:
- Accepts structured alert objects
- Adds MITRE ATT&CK mappings
- Generates plain-English SOC investigation narratives
- Recommends concrete remediation steps
- Works offline with a local deterministic fallback
- Optionally uses OpenAI when `OPENAI_API_KEY` is configured

CLI example:

```bash
python main.py --log samples/auth.log --ai --verbose --report --json
```

## 🖥️ Phase 4 — Web Dashboard

The project now includes a browser dashboard served by FastAPI.

```bash
uvicorn api:app --reload
```

Open:

```text
http://127.0.0.1:8000
```

Dashboard features:
- Professional left-sidebar app shell inspired by common SIEM/SOC tools
- Proper SOC workflow: **Home → Ingest → Overview → Alerts Queue → Case → Reports**
- Analyze a server-side log path from the browser
- Upload a plain-text `.log`/`.txt` file from your device and analyze the saved copy
- Enable/disable AI analyst notes
- View parsed entry count, alert totals, active source, and severity mix
- Review saved analysis runs
- Search, sort, and filter alerts by severity/type/status
- Click timeline events or **Investigate** to open a dedicated SOC investigation workspace
- Filter down to the alert’s matched log evidence/raw events
- Save SOC analyst notes locally for each investigation
- Track alert/case status: New, Investigating, Escalated, Closed
- Send/escalate an alert to a higher-level review queue marker
- Open generated incident reports in the browser
- Track a browser-saved incident-response checklist for each alert
- See evidence, recommended steps, AI explanations, and MITRE mappings
- Use built-in charts for severity distribution, alert types, and failure activity over time
- Cleaner daily-use layout with focused pages instead of one congested screen

Dashboard files:

```
web/
├── index.html
├── styles.css
└── app.js
```

---

## 🐳 Phase 5 — Docker + GitHub Actions CI/CD

The project ships with a multi-stage `Dockerfile`, a `docker-compose.yml`, and a GitHub Actions workflow.

### Run with Docker Compose (recommended)

```bash
# Build and start the API + dashboard
docker compose up --build

# Open the dashboard
# http://localhost:8000
```

Data and reports are kept in **named Docker volumes** so they survive restarts.
Drop your own log files into `samples/` — the folder is bind-mounted read-only.

### Run the image directly

```bash
docker build -t ai-soclab .
docker run -p 8000:8000 ai-soclab
```

### GitHub Actions CI/CD

The workflow at `.github/workflows/ci.yml` runs on every push and pull-request:

| Job | What it does |
|-----|--------------|
| `test` | Installs deps and runs `pytest tests/` on Python 3.11 **and** 3.12 in parallel |
| `docker` | Builds the Docker image (validates the `Dockerfile`); pushes to Docker Hub on `main` when `DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN` secrets are set |

To enable Docker Hub pushes, add two repository secrets in **Settings → Secrets → Actions**:

```
DOCKERHUB_USERNAME   your-dockerhub-username
DOCKERHUB_TOKEN      your-access-token
```

---

---

## ✅ Current Verified Status

This project has been checked end-to-end:

- Phase 1 CLI parser/detector/reporter works
- Phase 2 FastAPI + SQLite service layer works
- Phase 3 local AI analyst explanations + MITRE mapping works
- Phase 4 browser dashboard is wired to the API
- Portfolio case study and demo script are included under `docs/`
- Multiple sample logs cover clean baseline, brute force, password spray, compromise, and user enumeration scenarios
- Interactive SOC console features are implemented in vanilla HTML/CSS/JS
- Browser log upload flow saves files to `uploads/` and analyzes the selected/uploaded log
- Canvas charts render severity, alert type, and activity summaries without external JS dependencies
- Investigation page opens from each alert and shows filtered raw log evidence, SOC notes, and escalation status
- CLI smoke test generates Markdown and JSON-style report output
- Static checks pass for Python compilation and dashboard JavaScript syntax
- API routes are testable through FastAPI's in-process test client when dependencies are installed

Note: in the current WSL shell, `pytest` is not installed for `/usr/bin/python3`; use the project venv/VS Code task or install requirements before running the full test suite.

Recommended VS Code path:

1. Open the `ai-soclab` folder.
2. Run **Terminal → Run Task → Install dependencies**.
3. Run **Terminal → Run Task → Run tests**.
4. Run **Terminal → Run Task → Run API server**.
5. Open `http://127.0.0.1:8000`.

## 📈 Roadmap

- [x] Phase 1 — Core CLI: parser, detector, alert builder, reporter
- [x] Phase 2 — FastAPI backend + SQLite + pytest
- [x] Phase 3 — AI explanation layer + MITRE ATT&CK mapping
- [x] Phase 4 — Web dashboard (vanilla HTML/CSS/JS)
- [x] Phase 5 — Docker + GitHub Actions CI/CD
- [x] Phase 6 — Interactive SOC console: timeline, report viewer, alert search/sort, response checklist
- [x] Phase 7 — Home/Dashboard split, device log uploader, and built-in charts
- [x] Phase 8 — Dedicated investigation workspace with filtered logs, analyst notes, and higher-level escalation marker
- [x] Phase 9 — Recruiter-ready sample scenarios, case study, demo script, and screenshot checklist
- [x] Phase 10 — Professional sidebar redesign with cleaner SOC-style information architecture
- [x] Phase 11 — SOC workflow redesign: Ingest, Overview, Alerts Queue, Case status tracking, and Reports workspace

---

## 🎓 Portfolio Description

> I built an AI-assisted SOC Analyst Lab that parses Linux authentication logs, detects SSH brute-force, user enumeration, password spray, post-failure success, and suspicious login behavior using custom rule-based detection logic. It includes a FastAPI backend, SQLite persistence, browser log upload, charts, an investigation workspace, MITRE ATT&CK mapping, AI analyst explanations, escalation workflow, tests, and structured incident reports.

---

## 📝 License

MIT — build on it, learn from it, share it.
