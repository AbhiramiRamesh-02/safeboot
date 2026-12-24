"""One-command runner for Safebot Platform."""

import sys
import uvicorn
from safebot.db.session import init_db, SessionLocal
from safebot.scenarios.loader import load_scenario
from safebot.db.models import Case

def main():
    print("=" * 68)
    print("  SAFEBOT: Autonomous Cyber Forensics & Chaos Engineering Platform")
    print("  Version: 0.1.0 (Draft) | Placement Bootcamp")
    print("=" * 68)

    # Initialize database
    print("[*] Initializing database schema...")
    init_db()

    # Seed baseline scenario if empty
    db = SessionLocal()
    try:
        if db.query(Case).count() == 0:
            print("[*] Seeding default synthetic attack scenarios...")
            load_scenario(db, "scenario_1")
            load_scenario(db, "scenario_2")
            load_scenario(db, "scenario_3")
            load_scenario(db, "scenario_4")
            load_scenario(db, "scenario_5")
            print("[+] Scenarios seeded successfully.")
    finally:
        db.close()

    print("[+] Starting Safebot Server on http://localhost:8000")
    print("    - Web Dashboard:     http://localhost:8000")
    print("    - OpenAPI REST Docs: http://localhost:8000/docs")
    print("=" * 68)

    uvicorn.run("safebot.api.server:app", host="0.0.0.0", port=8000, reload=False)

if __name__ == "__main__":
    main()

