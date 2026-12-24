"""Read-only check of default local accounts. Never display secret values."""

from pathlib import Path
from sqlalchemy.orm import Session
from argon2.exceptions import VerificationError
import os
from app.store import db, get, ph

if db.url.drivername != "sqlite" or db.url.database != "traceshield.db":
    raise SystemExit("The local launcher requires the default SQLite database.")
if Path("traceshield.db").exists() and Path("traceshield.db").stat().st_size:
    from sqlalchemy import inspect

    if inspect(db).has_table("records"):
        with Session(db) as session:
            for name in ("l1", "l2", "manager", "admin"):
                user = get(session, "user", name)
                if not user or not user.data["active"]:
                    print(f"{name} unavailable. Ask your local administrator.")
                    continue
                try:
                    ph.verify(
                        user.data["password"],
                        os.environ["TS_" + name.upper() + "_PASSWORD"],
                    )
                except VerificationError:
                    print(
                        f"WARNING: {name} has a different password from .env. Use its existing password or restore the matching .env backup. No account was changed."
                    )
                else:
                    print(f"{name} matches .env.")
    db.dispose()
