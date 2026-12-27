"""Generate local secrets on first run. Execute from project root."""

import secrets, os, pathlib, sys, subprocess

os.chdir(pathlib.Path(__file__).resolve().parent)
p = pathlib.Path(".env")
if not p.exists():
    if "--local" in sys.argv and pathlib.Path("backend/traceshield.db").exists():
        raise SystemExit(
            "Existing database without .env. Restore the matching .env or use a separate fresh folder."
        )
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
if not any(line.startswith("TS_MFA_KEY=") for line in p.read_text().splitlines()):
    import base64

    with p.open("a") as f:
        print(
            "\nTS_MFA_KEY="
            + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
            file=f,
        )
print("Sign in as l1 with TS_L1_PASSWORD from .env. Keep .env private.", flush=True)
if "--docker" in sys.argv:
    subprocess.run(["docker", "compose", "up", "--build"], check=True)
if "--local" in sys.argv:
    if os.getenv("DATABASE_URL"):
        raise SystemExit(
            "Local mode uses SQLite. Open a terminal without DATABASE_URL or use Compose for PostgreSQL."
        )
    config = dict(
        line.strip().split("=", 1)
        for line in p.read_text(encoding="utf-8-sig").splitlines()
        if "=" in line and not line.lstrip().startswith("#")
    )
    os.environ["TS_MFA_KEY"] = config["TS_MFA_KEY"]
    for role in ("ADMIN", "L1", "L2", "MANAGER"):
        key = f"TS_{role}_PASSWORD"
        if not 14 <= len(config.get(key, "")) <= 256:
            raise SystemExit(
                f"Check {key} in .env (14 to 256 characters). Never copy blank example values."
            )
        os.environ[key] = config[key]
    subprocess.run([sys.executable, "check_local.py"], cwd="backend", check=True)
    print(
        "Open http://127.0.0.1:8000 when startup completes. Username is lowercase L followed by digit 1.",
        flush=True,
    )
    subprocess.run(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1"],
        cwd="backend",
        check=True,
    )
