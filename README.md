# Safebot

A cyber forensics and resilience testing tool built with Python, FastAPI, SQLite, and a plain HTML/JS dashboard.

It has two main parts:
- **Forensics (`safebot/forensics/`)**: Parses raw logs (ISO, JSON, syslog, Linux `auth.log`), hashes evidence with SHA-256, builds a `networkx` attack graph mapped to MITRE ATT&CK techniques, updates hypotheses when contradicting logs arrive, and generates Markdown reports with evidence citations.
- **Resilience (`safebot/resilience/`)**: Simulates an 8-service local microservice lab, injects faults (latency, timeouts, crashes), updates a Beta-Binomial Bayesian model to rank fragile dependencies, and checks whether circuit breakers improve error rates and recovery time.
- **Closed Loop (`safebot/closed_loop/`)**: Packages fault-injection telemetry into a forensics case and scores how accurately the forensics pipeline identifies the root cause.
- **Safety (`safebot/core/`)**: Restricts fault injection to a local allow-list, provides a kill switch, and writes actions to a SHA-256 hash-chained audit log. Works offline by default, with optional Gemini, Groq, or Ollama support.

## Setup

```bash
pip install -r requirements.txt
python run.py
```

Open http://localhost:8000 for the dashboard or http://localhost:8000/docs for the API docs.

## Running Demos & Tests

```bash
python demo.py all          # run the 3 CLI walkthroughs
python eval_scenarios.py    # run all 5 attack scenarios
python -m pytest            # run the test suite
```

## Layout

```text
safebot/
├── api/          # FastAPI route modules
├── closed_loop/  # Telemetry packager and accuracy evaluator
├── core/         # Allow-list, kill switch, audit log, LLM client
├── db/           # SQLAlchemy models and SQLite setup
├── forensics/    # Log parser, timeline, attack graph, hypotheses, sandbox, reports
├── resilience/   # Mock lab, fault injector, cascade metrics, Bayesian planner, fixes
├── scenarios/    # 5 sample attack scenarios and answer keys
└── tests/        # Pytest suite
web/              # Frontend dashboard (HTML, CSS, JS)
```
