"""Unified launcher for IntraSocial REST API and Streamlit LAN interface."""

from __future__ import annotations

import argparse
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent
SRC_DIR = ROOT_DIR / "src"
VENV_PYTHON = (
    ROOT_DIR / ".venv" / "Scripts" / "python.exe"
    if os.name == "nt"
    else ROOT_DIR / ".venv" / "bin" / "python"
)


def _ensure_venv_python() -> None:
    """Re-execute with the project's .venv interpreter if invoked with global Python."""
    if os.environ.get("INTRASOCIAL_VENV_REEXEC") == "1":
        return
    if not VENV_PYTHON.exists():
        print(
            "Error: Virtual environment '.venv' was not found. "
            "Create it with 'python -m venv .venv' and install requirements.txt.",
            file=sys.stderr,
        )
        raise SystemExit(1)
    if Path(sys.executable).resolve() != VENV_PYTHON.resolve():
        env = os.environ.copy()
        env["INTRASOCIAL_VENV_REEXEC"] = "1"
        try:
            result = subprocess.run([str(VENV_PYTHON), str(__file__), *sys.argv[1:]], env=env)
            raise SystemExit(result.returncode)
        except KeyboardInterrupt:
            raise SystemExit(0)


_ensure_venv_python()

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from intrasocial.config import get_lan_ip, get_settings  # noqa: E402

_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _is_port_available(host: str, port: int) -> bool:
    bind_host = "127.0.0.1" if host == "0.0.0.0" else host
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((bind_host, port)) != 0


def _wait_for_http_ok(
    url: str,
    proc: subprocess.Popen[Any],
    timeout_seconds: float = 25.0,
) -> bool:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with _NO_PROXY_OPENER.open(url, timeout=1.5) as resp:
                if resp.status == 200:
                    return True
        except (urllib.error.URLError, TimeoutError, OSError):
            pass
        time.sleep(0.35)
    return False


def _terminate_tree(proc: subprocess.Popen[Any]) -> None:
    if proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    else:
        proc.terminate()


def _parse_args() -> argparse.Namespace:
    settings = get_settings()
    parser = argparse.ArgumentParser(description="Launch IntraSocial REST API and Streamlit UI.")
    parser.add_argument("--api-port", type=int, default=settings.api_port)
    parser.add_argument("--ui-port", type=int, default=settings.ui_port)
    return parser.parse_args()


def main() -> int:
    settings = get_settings()
    args = _parse_args()
    api_port = args.api_port
    ui_port = args.ui_port
    lan_ip = get_lan_ip()

    for label, port in (("REST API", api_port), ("Streamlit UI", ui_port)):
        if not _is_port_available("127.0.0.1", port):
            print(
                f"Error: Port {port} required for {label} is already in use. "
                f"Stop the existing process or pass --api-port / --ui-port.",
                file=sys.stderr,
            )
            return 1

    env = os.environ.copy()
    existing_pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{SRC_DIR}{os.pathsep}{existing_pythonpath}" if existing_pythonpath else str(SRC_DIR)
    )
    env["INTRASOCIAL_API_PORT"] = str(api_port)
    env["INTRASOCIAL_UI_PORT"] = str(ui_port)
    env["INTRASOCIAL_API_URL"] = f"http://127.0.0.1:{api_port}"

    api_cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "intrasocial.api.app:app",
        "--host",
        settings.api_host,
        "--port",
        str(api_port),
    ]
    ui_cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(SRC_DIR / "intrasocial" / "ui" / "streamlit_app.py"),
        "--server.address",
        settings.ui_host,
        "--server.port",
        str(ui_port),
        "--server.headless",
        "true",
        "--browser.gatherUsageStats",
        "false",
    ]

    print("Starting IntraSocial REST API...")
    api_proc = subprocess.Popen(api_cmd, cwd=str(ROOT_DIR), env=env)
    if not _wait_for_http_ok(
        f"http://127.0.0.1:{api_port}/api/v1/health", api_proc, timeout_seconds=25.0
    ):
        print(
            f"Error: REST API failed to start on port {api_port}.",
            file=sys.stderr,
        )
        _terminate_tree(api_proc)
        return 1

    print("Starting IntraSocial Streamlit Web UI...")
    ui_proc = subprocess.Popen(
        ui_cmd, cwd=str(ROOT_DIR), env=env, stdin=subprocess.DEVNULL
    )
    if not _wait_for_http_ok(
        f"http://127.0.0.1:{ui_port}/_stcore/health", ui_proc, timeout_seconds=25.0
    ):
        print(
            f"Error: Streamlit UI failed to start on port {ui_port}.",
            file=sys.stderr,
        )
        _terminate_tree(ui_proc)
        _terminate_tree(api_proc)
        return 1

    print("")
    print("IntraSocial is running:")
    print(f"  Local Web UI   : http://localhost:{ui_port}")
    print(f"  LAN Web UI     : http://{lan_ip}:{ui_port}")
    print(f"  REST API Docs  : http://{lan_ip}:{api_port}/docs")
    print("Press Ctrl+C to stop both services.")

    def _shutdown(*_: object) -> None:
        _terminate_tree(ui_proc)
        _terminate_tree(api_proc)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    try:
        while True:
            if api_proc.poll() is not None:
                print("REST API process exited.")
                _shutdown()
                return api_proc.returncode or 1
            if ui_proc.poll() is not None:
                print("Streamlit UI process exited.")
                _shutdown()
                return ui_proc.returncode or 1
            time.sleep(0.5)
    except KeyboardInterrupt:
        _shutdown()
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
