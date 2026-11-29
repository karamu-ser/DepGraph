"""Démarre l'API et Streamlit ensemble, ouvre le navigateur et nettoie les processus."""

import os
import signal
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

import requests


ROOT = Path(__file__).resolve().parent.parent
PID_FILE = ROOT / ".services.pid"
API_URL = "http://localhost:8000"
UI_URL = "http://localhost:8501"


def load_env() -> None:
    """Charge .env si présent et conserve NEO4J_PASSWORD hors des fichiers sources."""
    env_path = ROOT / ".env"
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


def wait_for_url(url: str, timeout: int = 30) -> bool:
    """Attend jusqu'à timeout qu'une URL HTTP réponde ; retourne False sinon."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            response = requests.get(url, timeout=1)
            if response.status_code < 500:
                return True
        except requests.RequestException:
            pass
        time.sleep(0.5)
    return False


def python_command() -> str:
    """Sélectionne le Python du .venv s'il existe, sinon l'interpréteur courant."""
    venv_python = ROOT / ".venv" / "bin" / "python"
    return str(venv_python) if venv_python.exists() else sys.executable


def terminate(processes: list[subprocess.Popen]) -> None:
    """Arrête proprement tous les processus enfants démarrés par ce script."""
    for process in processes:
        if process.poll() is None:
            process.terminate()
    for process in processes:
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()


def main() -> int:
    """Contrôle le démarrage, les contrôles de disponibilité et l'arrêt au Ctrl+C."""
    load_env()
    if not os.getenv("NEO4J_PASSWORD"):
        print("Erreur : NEO4J_PASSWORD n'est pas définie.")
        print("Définissez-la dans le terminal ou dans .env, à partir de .env.exemple.")
        return 2

    python = python_command()
    processes: list[subprocess.Popen] = []

    def stop(_signum=None, _frame=None) -> None:
        terminate(processes)
        PID_FILE.unlink(missing_ok=True)
        raise SystemExit(0)

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    api = subprocess.Popen(
        [python, "-m", "uvicorn", "api.main:app", "--host", "127.0.0.1", "--port", "8000"],
        cwd=ROOT,
    )
    ui = subprocess.Popen(
        [python, "-m", "streamlit", "run", "ui/app.py", "--server.headless", "true"],
        cwd=ROOT,
    )
    processes.extend([api, ui])
    PID_FILE.write_text(f"{api.pid}\n{ui.pid}\n", encoding="utf-8")

    if not wait_for_url(f"{API_URL}/health"):
        print("Erreur : l'API ne répond pas. Vérifiez Neo4j sur bolt://localhost:7687.")
        stop()
        return 3
    if not wait_for_url(UI_URL):
        print("Erreur : l'interface Streamlit ne répond pas.")
        stop()
        return 4

    print(f"DepGraph lancé : {UI_URL}")
    webbrowser.open(UI_URL)

    try:
        while api.poll() is None and ui.poll() is None:
            time.sleep(0.5)
    finally:
        terminate(processes)
        PID_FILE.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
