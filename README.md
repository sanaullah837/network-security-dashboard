# AI-Powered Network Security Monitoring Dashboard

A Flask web app that analyzes network log files, detects suspicious activity and shows security alerts with severity levels.

**Live demo:** https://network-security-dashboard-sand.vercel.app

## Features
- Upload CSV or TXT log files (up to 4 MB)
- Alerts categorized as Low, Medium or High
- Alert history with source IP and timestamps (PKT)
- Investigation steps for every alert
- "Explain with AI" button powered by Gemini

## Screenshots
![Dashboard](screenshots/dashboard.png)
![AI explanation](screenshots/ai_explanation.png)

## Technologies
Python, Flask, SQL (Neon PostgreSQL), HTML, CSS, Gemini API

## Log format
`timestamp, source_ip, destination_ip, destination_port, event_type, status, username`

Example:

`2026-12-29 09:05:01,203.0.113.45,10.0.0.5,22,LOGIN,FAILED,admin`

Other log sources can be supported later by converting them to this format in `log_parser.py`.

## Detection logic
| Alert | Condition | Severity |
|---|---|---|
| Repeated failed logins | 3 or more failures from one IP within 5 minutes | 3-4 Low, 5-9 Medium, 10+ High |
| Successful login after failures | A successful login after 5 or more failures within 5 minutes | High |
| Port scan | One IP contacts 5 or more different ports within 1 minute | 5-9 Medium, 10+ High |
| Host sweep | One IP contacts 5 or more different computers within 1 minute | 5-9 Medium, 10+ High |

- All thresholds and time windows can be changed in `config.py`.
- Identical log lines are counted only once.
- An alert that is already in the history is not saved again.
- Each uploaded file is analyzed separately.
- Detection is rule based and works without AI. Legitimate users or tools can sometimes trigger an alert.

## AI explanation
When the button is clicked, the alert type, source IP, severity and evidence are sent to Gemini. The explanation is saved in the database, so it is requested only once per alert.

## Project structure

- `app.py`: web routes and database queries
- `log_parser.py`: reads and validates log files
- `detector.py`: detection rules
- `config.py`: thresholds
- `recommendations.py`: investigation steps
- `ai_explainer.py`: Gemini explanation
- `db.py`: database connection
- `schema.sql`: database tables

## Database

- `uploads`: uploaded files
- `log_entries`: parsed log rows
- `alerts`: detected threats, recommendations and AI explanations

## Run locally

1. `python -m venv venv`
2. `venv\Scripts\activate`
3. `pip install -r requirements.txt`
4. Create a `.env` file with `DATABASE_URL` and `GEMINI_API_KEY`
5. Run `schema.sql` once on a new database
6. `python app.py` and open `http://127.0.0.1:5000`

## Test data
The `sample_logs` folder contains synthetic logs only. No external network is scanned.
