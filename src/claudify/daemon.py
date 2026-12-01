"""The claudify daemon.

Two HTTP listeners:

* **peer API** (``0.0.0.0:7878`` by default) – pairing and authenticated,
  encrypted message delivery between daemons.
* **local API** (``127.0.0.1:7879``) – used by the MCP server, CLI and hook;
  requires the bearer token stored in the claudify home directory.
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import secrets
import socket
import time
from dataclasses import dataclass, field

from aiohttp import ClientError, ClientSession, ClientTimeout, web

from .config import Settings, home, lan_ip, local_token
from .crypto import (
    Identity,
    SecurityError,
    check_mac,
    fingerprint,
    new_invite_secret,
    pair_mac,
    pair_transcript,
    verify_key,
)
from .store import CONTROL_KINDS, KINDS, Store, wire_payload

log = logging.getLogger("claudify")

INVITE_MAX_HELLOS = 5
CHALLENGE_TTL = 60
MAX_CHALLENGES_PER_PEER = 16
MAX_SUBJECT = 300
MAX_BODY = 100_000
MAX_REFS = 50
MAX_REF_LEN = 1_000
SERVICE_TYPE = "_claudify._tcp.local."


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass
class Invite:
    secret: str
    expires: float
    hellos: int = 0
    pending: dict = field(default_factory=dict)  # joiner_id -> handshake state


def parse_invite_code(code: str) -> tuple[str, int, str, str]:
    """``cfy1/<host>:<port>/<invite id>/<secret>`` -> (host, port, id, secret)."""
    parts = code.strip().split("/")
    if len(parts) != 4 or parts[0] != "cfy1":
        raise ApiError(400, "malformed invite code")
    host, _, port = parts[1].rpartition(":")
    if not host or not port.isdigit():
        raise ApiError(400, "malformed invite code address")
    return host.strip("[]"), int(port), parts[2], parts[3]


def validate_message(payload: dict) -> dict:
    """Strictly validate a message received from a peer."""
    if not isinstance(payload, dict):
        raise SecurityError("payload must be an object")
    for key in ("id", "thread_id", "kind", "subject", "body"):
        if not isinstance(payload.get(key), str):
            raise SecurityError(f"missing/invalid {key}")
    if payload["kind"] not in KINDS + CONTROL_KINDS:
        raise SecurityError("unknown kind")
    for key in ("id", "thread_id"):
        if not (len(payload[key]) == 32 and all(c in "0123456789abcdef" for c in payload[key])):
            raise SecurityError(f"bad {key}")
    irt = payload.get("in_reply_to")
    if irt is not None and not (isinstance(irt, str) and len(irt) == 32):
        raise SecurityError("bad in_reply_to")
    if len(payload["subject"]) > MAX_SUBJECT or len(payload["body"]) > MAX_BODY:
        raise SecurityError("message too large")
    refs = payload.get("refs", [])
    if not isinstance(refs, list) or len(refs) > MAX_REFS or any(
        not isinstance(r, str) or len(r) > MAX_REF_LEN for r in refs
    ):
        raise SecurityError("bad refs")
    # Use the receive time: the sender's clock is not trusted for ordering.
    payload["created_at"] = time.time()
    return payload


class Daemon:
    def __init__(self, settings: Settings | None = None):
        self.settings = settings or Settings.load()
        self.identity = Identity.load_or_create()
        self.store = Store(home() / "claudify.db")
        self.token = local_token()
        self.invites: dict[str, Invite] = {}
        self.challenges: dict[str, tuple[str, float]] = {}  # challenge -> (peer_id, expires)
        self.discovered: dict[str, dict] = {}  # peer_id -> {name, host, port}
        self.outbox_wakeup = asyncio.Event()
        self.http: ClientSession | None = None
        self._runners: list[web.AppRunner] = []
        self._tasks: list[asyncio.Task] = []
        self._zeroconf = None

    # ============================================================ lifecycle
    async def start(self) -> None:
        self.http = ClientSession(timeout=ClientTimeout(total=10))
        peer_app = web.Application(client_max_size=256 * 1024, middlewares=[self._errors])
        peer_app.add_routes([
            web.post("/v1/pair/hello", self.pair_hello),
            web.post("/v1/pair/confirm", self.pair_confirm),
            web.post("/v1/challenge", self.challenge),
            web.post("/v1/deliver", self.deliver),
        ])
        local_app = web.Application(client_max_size=1024 * 1024, middlewares=[self._errors, self._local_auth])
        local_app.add_routes([
            web.get("/local/status", self.l_status),
            web.post("/local/pair/invite", self.l_invite),
            web.post("/local/pair/join", self.l_join),
            web.get("/local/peers", self.l_peers),
            web.post("/local/peers/remove", self.l_remove_peer),
            web.post("/local/send", self.l_send),
            web.post("/local/reply", self.l_reply),
            web.post("/local/resolve", self.l_resolve),
            web.get("/local/inbox", self.l_inbox),
            web.post("/local/read", self.l_read),
            web.get("/local/thread/{thread_id}", self.l_thread),
            web.get("/local/notify", self.l_notify),
            web.post("/local/shutdown", self.l_shutdown),
        ])
        self.stopped = asyncio.Event()
        for app, host, port in (
            (local_app, "127.0.0.1", self.settings.local_port),
            (peer_app, self.settings.peer_host, self.settings.peer_port),
        ):
            runner = web.AppRunner(app, access_log=None)
            await runner.setup()
            await web.TCPSite(runner, host, port).start()
            self._runners.append(runner)
        self._tasks.append(asyncio.create_task(self._outbox_loop()))
        if self.settings.discovery:
            await self._start_discovery()
        log.info("claudify %s (%s) peer port %s, local port %s", self.settings.name,
                 self.identity.fingerprint, self.settings.peer_port, self.settings.local_port)

    async def stop(self) -> None:
        for task in self._tasks:
            task.cancel()
        if self._zeroconf is not None:
            try:
                await self._zeroconf.async_close()
            except Exception:  # noqa: BLE001
                pass
        for runner in self._runners:
            await runner.cleanup()
        if self.http:
            await self.http.close()

    async def run_forever(self) -> None:
        await self.start()
        try:
            await self.stopped.wait()
        finally:
            await self.stop()

    # ========================================================= middlewares
    @web.middleware
    async def _errors(self, request: web.Request, handler):
        try:
            return await handler(request)
        except ApiError as exc:
            return web.json_response({"error": exc.message}, status=exc.status)
        except SecurityError as exc:
            log.warning("rejected request from %s: %s", request.remote, exc)
            return web.json_response({"error": "forbidden"}, status=403)
        except (KeyError, TypeError, ValueError) as exc:
            return web.json_response({"error": f"bad request: {exc}"}, status=400)

    @web.middleware
    async def _local_auth(self, request: web.Request, handler):
        host = (request.host or "").rsplit(":", 1)[0]
        if host not in ("127.0.0.1", "localhost"):  # blocks DNS-rebinding style access
            raise ApiError(403, "forbidden host")
        auth = request.headers.get("Authorization", "")
        if not hmac.compare_digest(auth.encode(), f"Bearer {self.token}".encode()):
            raise ApiError(401, "unauthorized")
        return await handler(request)

    # ============================================================ pairing
    async def pair_hello(self, request: web.Request) -> web.Response:
        data = await request.json()
        invite = self._live_invite(data["invite_id"])
        invite.hellos += 1
        if invite.hellos > INVITE_MAX_HELLOS:
            self.invites.pop(data["invite_id"], None)
            raise SecurityError("too many pairing attempts; invite burned")
        joiner_id = data["joiner_id"]
        verify_key(joiner_id)
        if joiner_id == self.identity.peer_id:
            raise SecurityError("cannot pair with self")
        joiner_name = str(data["joiner_name"])[:64]
        joiner_port = int(data["joiner_port"])
        joiner_nonce = str(data["joiner_nonce"])
        if len(joiner_nonce) != 32:
            raise SecurityError("bad nonce")
        inviter_nonce = secrets.token_hex(16)
        transcript = pair_transcript(data["invite_id"], self.identity.peer_id, joiner_id, inviter_nonce,
                                     joiner_nonce, self.settings.name, joiner_name)
        invite.pending[joiner_id] = {"transcript": transcript, "name": joiner_name, "port": joiner_port}
        return web.json_response({
            "inviter_id": self.identity.peer_id,
            "inviter_name": self.settings.name,
            "inviter_nonce": inviter_nonce,
            "mac": pair_mac(invite.secret, "inviter", transcript),
        })

    async def pair_confirm(self, request: web.Request) -> web.Response:
        data = await request.json()
        invite_id = data["invite_id"]
        invite = self._live_invite(invite_id)
        state = invite.pending.get(data["joiner_id"])
        if state is None:
            raise SecurityError("no pending handshake")
        if not check_mac(pair_mac(invite.secret, "joiner", state["transcript"]), str(data["mac"])):
            self.invites.pop(invite_id, None)  # wrong secret: burn the invite immediately
            raise SecurityError("pairing proof failed; invite burned")
        self.invites.pop(invite_id, None)  # single use
        self.store.add_peer(data["joiner_id"], state["name"], request.remote, state["port"])
        log.info("paired with %s (%s)", state["name"], fingerprint(data["joiner_id"]))
        return web.json_response({"ok": True})

    def _live_invite(self, invite_id: str) -> Invite:
        invite = self.invites.get(invite_id)
        if invite is None or invite.expires < time.time():
            self.invites.pop(invite_id, None)
            raise SecurityError("unknown or expired invite")
        return invite

    # =========================================================== delivery
    async def challenge(self, request: web.Request) -> web.Response:
        data = await request.json()
        peer_id = data["from"]
        if not isinstance(peer_id, str) or self.store.peer(peer_id) is None:
            raise SecurityError("unknown peer")
        now = time.time()
        self.challenges = {c: v for c, v in self.challenges.items() if v[1] > now}
        if sum(1 for p, _ in self.challenges.values() if p == peer_id) >= MAX_CHALLENGES_PER_PEER:
            raise ApiError(429, "too many outstanding challenges")
        challenge = secrets.token_hex(32)
        self.challenges[challenge] = (peer_id, now + CHALLENGE_TTL)
        return web.json_response({"challenge": challenge})

    async def deliver(self, request: web.Request) -> web.Response:
        envelope = await request.json()
        sender = envelope["from"]
        if self.store.peer(sender) is None:
            raise SecurityError("unknown peer")
        issued = self.challenges.pop(str(envelope.get("challenge")), None)  # single use
        if issued is None or issued[0] != sender or issued[1] < time.time():
            raise SecurityError("invalid or expired challenge")
        inner = self.identity.open(envelope, envelope["challenge"])
        msg = validate_message(inner["msg"])
        existing = self.store.message(msg["id"])
        if existing is not None and existing["peer_id"] != sender:
            raise SecurityError("message id collision")
        if self.store.thread(msg["thread_id"]) is not None and not self.store.thread_owner(msg["thread_id"], sender):
            raise SecurityError("peer tried to write into another peer's thread")
        if msg["kind"] in CONTROL_KINDS and self.store.thread(msg["thread_id"]) is None:
            raise SecurityError("control message for unknown thread")
        if self.store.add_incoming(sender, msg):
            log.info("received %s from %s: %s", msg["kind"], self.store.peer(sender)["name"], msg["subject"])
        reply_port = inner.get("reply_port")
        self.store.touch_peer(sender, request.remote, int(reply_port) if isinstance(reply_port, int) else None)
        self.store.retry_now(sender)  # they are online: flush anything we owe them
        self.outbox_wakeup.set()
        return web.json_response({"receipt": self.identity.sign_receipt(sender, envelope["challenge"], msg["id"])})

    async def _outbox_loop(self) -> None:
        while True:
            try:
                for msg in self.store.due_outbox():
                    await self._try_deliver(msg)
            except Exception:  # noqa: BLE001 - keep the loop alive
                log.exception("outbox error")
            self.outbox_wakeup.clear()
            try:
                await asyncio.wait_for(self.outbox_wakeup.wait(), timeout=2)
            except asyncio.TimeoutError:
                pass

    async def _try_deliver(self, msg: dict) -> None:
        peer = self.store.peer(msg["peer_id"])
        if peer is None:
            return
        addresses = [(peer["host"], peer["port"])]
        hint = self.discovered.get(peer["id"])
        if hint and (hint["host"], hint["port"]) not in addresses:
            addresses.append((hint["host"], hint["port"]))
        for host, port in addresses:
            if not host or not port:
                continue
            try:
                await self._deliver_to(peer["id"], host, port, msg)
            except (ClientError, asyncio.TimeoutError, OSError, SecurityError) as exc:
                log.debug("delivery of %s to %s:%s failed: %s", msg["id"], host, port, exc)
                continue
            self.store.mark_delivered(msg["id"])
            self.store.touch_peer(peer["id"], host, port)
            return
        self.store.mark_retry(msg["id"])

    async def _deliver_to(self, peer_id: str, host: str, port: int, msg: dict) -> None:
        base = f"http://{_fmt_host(host)}:{port}"
        async with self.http.post(f"{base}/v1/challenge", json={"from": self.identity.peer_id}) as resp:
            if resp.status != 200:
                raise SecurityError(f"challenge refused ({resp.status})")
            challenge = (await resp.json())["challenge"]
        envelope = self.identity.seal(peer_id, challenge, {"msg": wire_payload(msg), "reply_port": self.settings.peer_port})
        async with self.http.post(f"{base}/v1/deliver", json=envelope) as resp:
            if resp.status != 200:
                raise SecurityError(f"delivery refused ({resp.status})")
            receipt = (await resp.json())["receipt"]
        self.identity.verify_receipt(peer_id, challenge, msg["id"], receipt)

    # ========================================================== local API
    async def l_status(self, request: web.Request) -> web.Response:
        return web.json_response({
            "name": self.settings.name,
            "peer_id": self.identity.peer_id,
            "fingerprint": self.identity.fingerprint,
            "peer_port": self.settings.peer_port,
            "unread": self.store.unread_count(),
        })

    async def l_invite(self, request: web.Request) -> web.Response:
        invite_id, secret = new_invite_secret()
        ttl = self.settings.invite_ttl_seconds
        self.invites[invite_id] = Invite(secret=secret, expires=time.time() + ttl)
        host = self.settings.advertise_host or lan_ip()
        return web.json_response({
            "code": f"cfy1/{_fmt_host(host)}:{self.settings.peer_port}/{invite_id}/{secret}",
            "expires_in": ttl,
            "fingerprint": self.identity.fingerprint,
        })

    async def l_join(self, request: web.Request) -> web.Response:
        host, port, invite_id, secret = parse_invite_code((await request.json())["code"])
        base = f"http://{_fmt_host(host)}:{port}"
        joiner_nonce = secrets.token_hex(16)
        try:
            async with self.http.post(f"{base}/v1/pair/hello", json={
                "invite_id": invite_id, "joiner_id": self.identity.peer_id, "joiner_name": self.settings.name,
                "joiner_nonce": joiner_nonce, "joiner_port": self.settings.peer_port,
            }) as resp:
                if resp.status != 200:
                    raise ApiError(400, "invite rejected (expired, already used or wrong code)")
                hello = await resp.json()
            inviter_id = hello["inviter_id"]
            verify_key(inviter_id)
            inviter_name = str(hello["inviter_name"])[:64]
            transcript = pair_transcript(invite_id, inviter_id, self.identity.peer_id, hello["inviter_nonce"],
                                         joiner_nonce, inviter_name, self.settings.name)
            if not check_mac(pair_mac(secret, "inviter", transcript), str(hello["mac"])):
                raise ApiError(400, "the other side could not prove it knows the invite secret; NOT paired")
            async with self.http.post(f"{base}/v1/pair/confirm", json={
                "invite_id": invite_id, "joiner_id": self.identity.peer_id,
                "mac": pair_mac(secret, "joiner", transcript),
            }) as resp:
                if resp.status != 200:
                    raise ApiError(400, "pairing confirmation rejected")
        except (ClientError, asyncio.TimeoutError, OSError) as exc:
            raise ApiError(502, f"could not reach {host}:{port}: {exc}") from exc
        self.store.add_peer(inviter_id, inviter_name, host, port)
        return web.json_response({"name": inviter_name, "fingerprint": fingerprint(inviter_id)})

    async def l_peers(self, request: web.Request) -> web.Response:
        peers = []
        for p in self.store.peers():
            peers.append({**p, "fingerprint": fingerprint(p["id"]), "online_hint": p["id"] in self.discovered})
        unpaired = [
            {"name": d["name"], "fingerprint": fingerprint(pid), "address": f"{d['host']}:{d['port']}"}
            for pid, d in self.discovered.items() if self.store.peer(pid) is None
        ]
        return web.json_response({"peers": peers, "discovered_unpaired": unpaired})

    async def l_remove_peer(self, request: web.Request) -> web.Response:
        peer = self._peer_or_404((await request.json())["peer"])
        self.store.remove_peer(peer["id"])
        return web.json_response({"removed": peer["name"]})

    async def l_send(self, request: web.Request) -> web.Response:
        data = await request.json()
        peer = self._peer_or_404(data["peer"])
        kind = data["kind"]
        if kind not in KINDS:
            raise ApiError(400, f"kind must be one of {', '.join(KINDS)}")
        msg = self._queue(peer["id"], kind, data["subject"], data["body"], data.get("refs") or [], None, None)
        return web.json_response(msg)

    async def l_reply(self, request: web.Request) -> web.Response:
        data = await request.json()
        thread = self.store.thread(data["thread_id"])
        if thread is None:
            raise ApiError(404, "unknown thread")
        last = thread["messages"][-1]
        kind = data.get("kind") or "answer"
        if kind not in KINDS:
            raise ApiError(400, f"kind must be one of {', '.join(KINDS)}")
        subject = data.get("subject") or _re(thread["messages"][0]["subject"])
        msg = self._queue(last["peer_id"], kind, subject, data["body"], data.get("refs") or [],
                          thread["thread_id"], last["id"])
        return web.json_response(msg)

    async def l_resolve(self, request: web.Request) -> web.Response:
        data = await request.json()
        thread = self.store.thread(data["thread_id"])
        if thread is None:
            raise ApiError(404, "unknown thread")
        last = thread["messages"][-1]
        self._queue(last["peer_id"], "resolve", _re(thread["messages"][0]["subject"]),
                    data.get("note") or "Resolved.", [], thread["thread_id"], last["id"])
        self.store.set_thread_status(thread["thread_id"], "resolved")
        return web.json_response({"thread_id": thread["thread_id"], "status": "resolved"})

    async def l_inbox(self, request: web.Request) -> web.Response:
        unread_only = request.query.get("unread_only", "1") == "1"
        return web.json_response({"messages": self._with_names(self.store.inbox(unread_only))})

    async def l_read(self, request: web.Request) -> web.Response:
        self.store.mark_read(list((await request.json())["ids"]))
        return web.json_response({"ok": True})

    async def l_thread(self, request: web.Request) -> web.Response:
        thread = self.store.thread(request.match_info["thread_id"])
        if thread is None:
            raise ApiError(404, "unknown thread")
        thread["messages"] = self._with_names(thread["messages"])
        self.store.mark_read([m["id"] for m in thread["messages"] if m["direction"] == "in"])
        return web.json_response(thread)

    async def l_notify(self, request: web.Request) -> web.Response:
        return web.json_response({
            "new": self._with_names(self.store.take_unnotified()),
            "unread": self.store.unread_count(),
        })

    async def l_shutdown(self, request: web.Request) -> web.Response:
        self.stopped.set()
        return web.json_response({"ok": True})

    # ============================================================ helpers
    def _queue(self, peer_id, kind, subject, body, refs, thread_id, in_reply_to) -> dict:
        if not isinstance(subject, str) or not isinstance(body, str):
            raise ApiError(400, "subject and body must be strings")
        if len(subject) > MAX_SUBJECT or len(body) > MAX_BODY:
            raise ApiError(400, "subject or body too long")
        if len(refs) > MAX_REFS or any(not isinstance(r, str) or len(r) > MAX_REF_LEN for r in refs):
            raise ApiError(400, "invalid refs")
        msg = self.store.add_outgoing(peer_id, kind, subject, body, refs, thread_id, in_reply_to)
        self.outbox_wakeup.set()
        return msg

    def _peer_or_404(self, ref: str) -> dict:
        peer = self.store.find_peer(ref)
        if peer is None:
            raise ApiError(404, f"no unique paired peer matching {ref!r}")
        return peer

    def _with_names(self, messages: list[dict]) -> list[dict]:
        names = {p["id"]: p["name"] for p in self.store.peers()}
        return [{**m, "peer": names.get(m["peer_id"], "?")} for m in messages]

    # ========================================================== discovery
    async def _start_discovery(self) -> None:
        try:
            from zeroconf import IPVersion, ServiceStateChange
            from zeroconf.asyncio import AsyncServiceBrowser, AsyncServiceInfo, AsyncZeroconf
        except ImportError:
            return
        try:
            self._zeroconf = AsyncZeroconf(ip_version=IPVersion.V4Only)
            ip = self.settings.advertise_host or lan_ip()
            info = AsyncServiceInfo(
                SERVICE_TYPE,
                f"{self.settings.name}-{self.identity.peer_id[:8]}.{SERVICE_TYPE}",
                addresses=[socket.inet_aton(ip)],
                port=self.settings.peer_port,
                properties={"id": self.identity.peer_id, "name": self.settings.name},
            )
            await self._zeroconf.async_register_service(info)

            def on_change(zeroconf, service_type, name, state_change):
                if state_change is ServiceStateChange.Added or state_change is ServiceStateChange.Updated:
                    self._tasks.append(asyncio.ensure_future(self._resolve(service_type, name)))

            self._browser = AsyncServiceBrowser(self._zeroconf.zeroconf, SERVICE_TYPE, handlers=[on_change])
            self._AsyncServiceInfo = AsyncServiceInfo
        except Exception as exc:  # noqa: BLE001 - discovery is best effort
            log.warning("LAN discovery disabled: %s", exc)

    async def _resolve(self, service_type: str, name: str) -> None:
        info = self._AsyncServiceInfo(service_type, name)
        if not await info.async_request(self._zeroconf.zeroconf, 3000):
            return
        props = {k.decode(): (v or b"").decode() for k, v in info.properties.items()}
        peer_id = props.get("id", "")
        addrs = info.parsed_addresses()
        if peer_id == self.identity.peer_id or not addrs:
            return
        try:
            verify_key(peer_id)
        except SecurityError:
            return
        # Only an address *hint*: deliveries are still encrypted to the paired key and need a signed receipt.
        self.discovered[peer_id] = {"name": props.get("name", "?")[:64], "host": addrs[0], "port": info.port}
        if self.store.peer(peer_id):
            self.store.retry_now(peer_id)
            self.outbox_wakeup.set()


def _fmt_host(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def _re(subject: str) -> str:
    return subject if subject.lower().startswith("re:") else f"Re: {subject}"
