"""Application configuration and LAN network helpers."""

from __future__ import annotations

import os
import secrets
import socket
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = Path(os.environ.get("INTRASOCIAL_DATA_DIR", BASE_DIR / "data"))


def _load_or_create_secret(secret_file: Path) -> str:
    """Return a persistent signing secret without hardcoding credentials."""
    env_secret = os.environ.get("INTRASOCIAL_TOKEN_SECRET", "").strip()
    if env_secret:
        return env_secret
    secret_file.parent.mkdir(parents=True, exist_ok=True)
    if secret_file.exists():
        stored = secret_file.read_text(encoding="utf-8").strip()
        if stored:
            return stored
    generated = secrets.token_urlsafe(48)
    secret_file.write_text(generated, encoding="utf-8")
    return generated


def get_lan_ip() -> str:
    """Detect the primary LAN IPv4 address for local network sharing."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("10.255.255.255", 1))
            ip_addr = sock.getsockname()[0]
            if ip_addr and not ip_addr.startswith("127."):
                return ip_addr
    except OSError:
        pass
    try:
        hostname_ip = socket.gethostbyname(socket.gethostname())
        if hostname_ip:
            return hostname_ip
    except OSError:
        pass
    return "127.0.0.1"


@dataclass(frozen=True)
class Settings:
    """Runtime settings for the REST API and Streamlit UI."""

    db_path: Path
    token_secret: str
    token_ttl_seconds: int
    api_host: str
    api_port: int
    ui_host: str
    ui_port: int
    api_base_url: str
    default_page_size: int
    max_page_size: int


def get_settings() -> Settings:
    """Build settings from environment variables with sensible defaults."""
    data_dir = Path(os.environ.get("INTRASOCIAL_DATA_DIR", DATA_DIR))
    db_path = Path(os.environ.get("INTRASOCIAL_DB_PATH", data_dir / "intrasocial.db"))
    secret_file = data_dir / ".token_secret"
    api_host = os.environ.get("INTRASOCIAL_API_HOST", "0.0.0.0")
    api_port = int(os.environ.get("INTRASOCIAL_API_PORT", "8000"))
    ui_host = os.environ.get("INTRASOCIAL_UI_HOST", "0.0.0.0")
    ui_port = int(os.environ.get("INTRASOCIAL_UI_PORT", "8501"))
    api_base_url = os.environ.get(
        "INTRASOCIAL_API_URL", f"http://127.0.0.1:{api_port}"
    ).rstrip("/")
    return Settings(
        db_path=db_path,
        token_secret=_load_or_create_secret(secret_file),
        token_ttl_seconds=int(os.environ.get("INTRASOCIAL_TOKEN_TTL_SECONDS", "43200")),
        api_host=api_host,
        api_port=api_port,
        ui_host=ui_host,
        ui_port=ui_port,
        api_base_url=api_base_url,
        default_page_size=int(os.environ.get("INTRASOCIAL_PAGE_SIZE", "10")),
        max_page_size=50,
    )
