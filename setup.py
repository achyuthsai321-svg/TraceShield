"""Generate local secrets on first run. Execute from project root."""

import secrets, os, pathlib, sys, subprocess

p = pathlib.Path(".env")
if not p.exists():
    with open(os.open(p, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600), "w") as f:
        for key in [
            "TS_L1_PASSWORD",
            "TS_L2_PASSWORD",
            "TS_MANAGER_PASSWORD",
            "TS_ADMIN_PASSWORD",
            "POSTGRES_PASSWORD",
            "TS_DB_PASSWORD",
        ]:
            print(key + "=" + secrets.token_urlsafe(24), file=f)
print("Sign in as l1 with TS_L1_PASSWORD from .env. Keep .env private.", flush=True)
if "--docker" in sys.argv:
    subprocess.run(["docker", "compose", "up", "--build"], check=True)
if "--local" in sys.argv:
    for line in p.read_text().splitlines():
        if "=" in line:
            os.environ.setdefault(*line.split("=", 1))
    subprocess.run(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1"],
        cwd="backend",
        check=True,
    )
