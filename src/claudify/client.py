"""Small synchronous client for the daemon's localhost API (stdlib only)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from .config import Settings, home, local_token


class DaemonUnavailable(Exception):
    pass


class DaemonError(Exception):
    pass


class Client:
    def __init__(self, settings: Settings | None = None):
        self.settings = settings or Settings.load()
        self.base = f"http://127.0.0.1:{self.settings.local_port}/local"
        self.token = local_token()

    def _call(self, method: str, path: str, body: dict | None = None, timeout: float = 15) -> dict:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method, headers={
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
        })
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            try:
                message = json.loads(exc.read()).get("error", str(exc))
            except ValueError:
                message = str(exc)
            raise DaemonError(message) from None
        except (urllib.error.URLError, ConnectionError, TimeoutError) as exc:
            raise DaemonUnavailable(str(exc)) from None

    def status(self) -> dict:
        return self._call("GET", "/status", timeout=2)

    def invite(self) -> dict:
        return self._call("POST", "/pair/invite", {})

    def join(self, code: str) -> dict:
        return self._call("POST", "/pair/join", {"code": code}, timeout=30)

    def peers(self) -> dict:
        return self._call("GET", "/peers")

    def remove_peer(self, peer: str) -> dict:
        return self._call("POST", "/peers/remove", {"peer": peer})

    def send(self, peer: str, kind: str, subject: str, body: str, refs: list[str] | None = None) -> dict:
        return self._call("POST", "/send", {"peer": peer, "kind": kind, "subject": subject, "body": body,
                                            "refs": refs or []})

    def reply(self, thread_id: str, body: str, kind: str = "answer", refs: list[str] | None = None) -> dict:
        return self._call("POST", "/reply", {"thread_id": thread_id, "body": body, "kind": kind, "refs": refs or []})

    def resolve(self, thread_id: str, note: str | None = None) -> dict:
        return self._call("POST", "/resolve", {"thread_id": thread_id, "note": note})

    def inbox(self, unread_only: bool = True) -> list[dict]:
        q = urllib.parse.urlencode({"unread_only": "1" if unread_only else "0"})
        return self._call("GET", f"/inbox?{q}")["messages"]

    def mark_read(self, ids: list[str]) -> None:
        self._call("POST", "/read", {"ids": ids})

    def thread(self, thread_id: str) -> dict:
        return self._call("GET", f"/thread/{urllib.parse.quote(thread_id, safe='')}")

    def notify(self) -> dict:
        return self._call("GET", "/notify", timeout=2)

    def shutdown(self) -> None:
        self._call("POST", "/shutdown", {})

    def ensure_daemon(self, wait: float = 8.0) -> None:
        """Start the daemon in the background if it is not running."""
        try:
            self.status()
            return
        except DaemonUnavailable:
            pass
        log = open(home() / "daemon.log", "ab")
        kwargs: dict = {"stdin": subprocess.DEVNULL, "stdout": log, "stderr": log, "env": os.environ.copy()}
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True
        subprocess.Popen([sys.executable, "-m", "claudify", "daemon"], **kwargs)
        deadline = time.time() + wait
        while time.time() < deadline:
            try:
                self.status()
                return
            except DaemonUnavailable:
                time.sleep(0.2)
        raise DaemonUnavailable(f"daemon did not start; see {home() / 'daemon.log'}")
