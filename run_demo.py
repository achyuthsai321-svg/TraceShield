"""One-command local installation for Windows, WSL2 and Linux."""

from pathlib import Path
import os, sys, shutil, subprocess, venv

os.chdir(Path(__file__).resolve().parent)
npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
if not npm:
    raise SystemExit("Install Node.js 24 with npm and reopen your terminal.")
if sys.version_info[:2] != (3, 12):
    print("Tested with Python 3.12. Other versions may need different wheels.")
python = Path(".venv") / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
if not python.exists():
    venv.create(".venv", with_pip=True)
subprocess.run(
    [python, "-m", "pip", "install", "-r", "backend/requirements.txt"], check=True
)
for args in [["ci"], ["run", "build"]]:
    subprocess.run([npm, *args], cwd="frontend", check=True)
subprocess.run([python, "setup.py", "--local"], check=True)
