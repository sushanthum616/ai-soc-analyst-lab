# AI SOC Analyst Lab — Portfolio Case Study

## 1. Problem

Security teams review authentication logs every day to identify patterns such as brute-force attempts, password spraying, suspicious off-hours logins, and successful logins after repeated failures. Raw logs are noisy, and junior analysts need a repeatable way to move from evidence → alert → investigation → escalation.

## 2. Goal

Build a mini SOC analyst lab that demonstrates practical detection engineering instead of relying only on AI prompts.

The project should:

- Parse Linux `auth.log` style SSH logs
- Detect multiple real-world authentication attack patterns
- Generate evidence-backed alerts
- Explain findings with an AI analyst layer
- Map alerts to MITRE ATT&CK techniques
- Provide a dashboard for upload, triage, investigation, and escalation
- Include tests and sample scenarios so the behavior is verifiable

## 3. What I Built

AI SOC Analyst Lab is a Python/FastAPI security lab with a browser dashboard.

Core capabilities:

- CLI log analyzer
- FastAPI backend
- SQLite persistence
- Browser dashboard
- Device log upload
- Alert search/filter/sort
- Canvas charts for severity, alert types, and activity over time
- Investigation workspace with filtered log evidence
- SOC notes saved in the browser
- Higher-level escalation marker
- Markdown/JSON-style incident reporting
- Local AI fallback for analyst summaries and MITRE mapping

## 4. Detection Rules

| Detection | What it catches | Why it matters |
| --- | --- | --- |
| SSH Brute Force | Many failed logins from one IP | Common initial access attempt |
| User Enumeration | Many invalid users from one IP | Attacker is discovering valid accounts |
| Password Spray | Many IPs target the same username | Low-and-slow credential attack |
| Post-Failure Success | Successful login after failures | Possible credential compromise |
| Suspicious Login Time | Successful login during off-hours | Potential unusual access pattern |

## 5. Sample Scenarios

The lab includes several logs in `samples/`:

- `auth.log` — combined scenario with multiple attack patterns
- `clean-business-hours.log` — normal baseline with no expected alerts
- `brute-force-only.log` — single IP brute-force attack
- `password-spray.log` — distributed spray against `admin`
- `compromise-after-bruteforce.log` — failures followed by successful login
- `user-enumeration.log` — invalid user probing

## 6. SOC Workflow Demonstrated

1. Analyst opens the Home page.
2. Analyst selects a server-side sample log or uploads a local `.log`/`.txt` file.
3. Dashboard displays parsed entries, alert counts, severity mix, charts, timeline, and alert cards.
4. Analyst clicks **Investigate** on an alert.
5. Investigation page filters down to the relevant evidence/raw log lines.
6. Analyst reviews AI/MITRE context and recommended steps.
7. Analyst writes SOC notes.
8. Analyst clicks **Send to Higher Level** to mark the alert as escalated.
9. Analyst opens the generated incident report.

## 7. Responsible AI Design

AI is used as an assistant layer, not the source of truth.

The detection logic is rule-based and deterministic. AI explanations are added after the alert exists, which means the project demonstrates security fundamentals first and uses AI to improve readability, triage, and learning.

## 8. Skills Demonstrated

- Python application structure
- Log parsing and normalization
- Detection engineering
- FastAPI API design
- SQLite persistence
- Browser UI with vanilla HTML/CSS/JS
- Local file upload handling
- Incident response workflow design
- MITRE ATT&CK awareness
- Testing with pytest
- Docker/GitHub Actions readiness
- Clear technical documentation

## 9. Interview Talking Points

If asked about this project, I would say:

> I built a mini SOC Analyst Lab that parses Linux SSH authentication logs and detects brute-force, user enumeration, password spraying, post-failure success, and suspicious off-hours login patterns. The detection engine is rule-based, and AI is only used afterward to explain alerts and map them to MITRE ATT&CK. I also built a FastAPI backend, SQLite persistence, a browser dashboard, file upload, charts, investigation workflow, and escalation marker. The project includes tests and multiple sample attack scenarios.

## 10. Future Improvements

- Add Windows Event Log support
- Add firewall/blocklist simulation
- Export escalated incidents as tickets
- Add authentication for the dashboard
- Add Sigma-rule style detection definitions
- Add real SIEM integrations such as Splunk/Elastic mock exports
