"""Paths, settings and on-disk secrets.

Everything lives in one directory (``CLAUDIFY_HOME`` or the platform's user
data dir). Secret files are created with owner-only permissions.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
from dataclasses import asdict, dataclass, field
from pathlib import Path

from platformdirs import user_data_dir

DEFAULT_PEER_PORT = 7878
DEFAULT_LOCAL_PORT = 7879


def home() -> Path:
    path = Path(os.environ.get("CLAUDIFY_HOME") or user_data_dir("claudify", appauthor=False))
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass
    return path


def write_secret(path: Path, data: bytes) -> None:
    """Write a file readable only by the current user (best effort on Windows)."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


@dataclass
class Settings:
    name: str = field(default_factory=lambda: os.environ.get("USER") or os.environ.get("USERNAME") or socket.gethostname())
    peer_host: str = "0.0.0.0"
    peer_port: int = DEFAULT_PEER_PORT
    local_port: int = DEFAULT_LOCAL_PORT
    advertise_host: str | None = None  # address put in invite codes; auto-detected when None
    discovery: bool = True  # mDNS advertisement / browsing on the LAN
    invite_ttl_seconds: int = 600

    @classmethod
    def load(cls) -> "Settings":
        path = home() / "config.json"
        if path.exists():
            data = json.loads(path.read_text())
            known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
            return cls(**known)
        settings = cls()
        settings.save()
        return settings

    def save(self) -> None:
        (home() / "config.json").write_text(json.dumps(asdict(self), indent=2))


def local_token() -> str:
    """Bearer token protecting the daemon's localhost control API."""
    path = home() / "local_token"
    if not path.exists():
        write_secret(path, secrets.token_urlsafe(32).encode())
    return path.read_text().strip()


def lan_ip() -> str:
    """Best guess at this machine's LAN address (no packets are sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()
