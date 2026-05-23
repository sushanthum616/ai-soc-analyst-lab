# AI SOC Analyst Lab — Demo Script

Use this for a README video, LinkedIn post, class presentation, or interview walkthrough.

## 60-Second Demo

1. **Open the app**
   - Start API: `uvicorn api:app --reload`
   - Open: `http://127.0.0.1:8000`

2. **Show Home**
   - Point out the lab workflow.
   - Mention that the app can analyze a built-in sample path or an uploaded log file.

3. **Run a high-impact sample**
   - In server-side log path, enter:
     ```text
     samples/compromise-after-bruteforce.log
     ```
   - Keep AI enabled.
   - Click **Analyze Path**.

4. **Show Dashboard**
   - Explain parsed entries and alert count.
   - Show charts: severity, alert type, activity over time.
   - Show attack timeline.
   - Show alert cards with evidence, AI notes, MITRE mapping, and recommended steps.

5. **Investigate**
   - Click **Investigate** on the critical post-failure success alert.
   - Show the filtered log evidence.
   - Explain why this matters: failed guesses followed by a successful login can indicate account compromise.

6. **SOC Notes + Escalation**
   - Add a short note:
     ```text
     Possible compromised ubuntu account. Recommend credential reset, session review, and firewall block for source IP.
     ```
   - Click **Save Notes**.
   - Click **Send to Higher Level**.
   - Show escalation status updated.

7. **Open Report**
   - Go back to Dashboard.
   - Click **Open Report**.
   - Explain that the lab generates incident-style reports for review.

## 2-Minute Explanation

> This project is an AI-assisted SOC Analyst Lab. The important part is that the detections are not AI guesses — they are rule-based detections over parsed Linux authentication logs. AI is used after detection to explain the alert in plain English and map it to MITRE ATT&CK. The dashboard supports log upload, charts, timeline review, investigation, SOC notes, and escalation. I built it to practice detection engineering, backend development, and analyst workflow design.

## Recommended Demo Order

Use these samples in this order:

1. `samples/clean-business-hours.log` — prove the detector can stay quiet on normal behavior.
2. `samples/brute-force-only.log` — show clear brute-force detection.
3. `samples/password-spray.log` — show distributed low-and-slow attack detection.
4. `samples/compromise-after-bruteforce.log` — show the strongest investigation story.
5. `samples/auth.log` — show the full combined scenario.

## Screenshot Checklist

Capture these screenshots for GitHub/portfolio:

- Home page with upload section
- Dashboard after analyzing `compromise-after-bruteforce.log`
- Severity/type/activity charts
- Critical alert card expanded
- Investigation page with filtered evidence
- Escalation status after clicking **Send to Higher Level**
- Generated incident report modal

## Short Resume Bullet

- Built an AI-assisted SOC Analyst Lab using Python, FastAPI, SQLite, and vanilla JS to parse Linux auth logs, detect SSH attack patterns, map findings to MITRE ATT&CK, and provide a dashboard for investigation and escalation.
