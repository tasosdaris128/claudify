"""End-to-end: two real daemons (separate homes/ports) pair and exchange messages."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from contextlib import contextmanager

import pytest

from claudify.client import Client, DaemonError


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Peer:
    def __init__(self, tmp_path, name: str):
        self.home = tmp_path / name
        self.home.mkdir()
        self.peer_port, self.local_port = free_port(), free_port()
        (self.home / "config.json").write_text(json.dumps({
            "name": name, "peer_host": "127.0.0.1", "peer_port": self.peer_port,
            "local_port": self.local_port, "advertise_host": "127.0.0.1", "discovery": False,
        }))
        self.proc = None
        self.client = None

    @contextmanager
    def env(self):
        old = os.environ.get("CLAUDIFY_HOME")
        os.environ["CLAUDIFY_HOME"] = str(self.home)
        try:
            yield
        finally:
            if old is None:
                os.environ.pop("CLAUDIFY_HOME", None)
            else:
                os.environ["CLAUDIFY_HOME"] = old

    def start(self):
        env = {**os.environ, "CLAUDIFY_HOME": str(self.home)}
        self.proc = subprocess.Popen([sys.executable, "-m", "claudify", "daemon", "-v"], env=env,
                                     stdout=open(self.home / "log", "ab"), stderr=subprocess.STDOUT)
        with self.env():
            self.client = Client()
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                self.client.status()
                return self
            except Exception:  # noqa: BLE001
                time.sleep(0.1)
        raise RuntimeError((self.home / "log").read_text())

    def stop(self):
        if self.proc:
            self.proc.terminate()
            self.proc.wait(5)
            self.proc = None


def wait_for(fn, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        result = fn()
        if result:
            return result
        time.sleep(0.1)
    raise AssertionError("timed out")


def post(url, body, headers=None):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


@pytest.fixture
def peers(tmp_path):
    alice, bob = Peer(tmp_path, "alice").start(), Peer(tmp_path, "bob").start()
    yield alice, bob
    alice.stop()
    bob.stop()


def pair(alice, bob):
    code = alice.client.invite()["code"]
    bob.client.join(code)
    return code


def test_pair_and_converse(peers):
    alice, bob = peers
    code = pair(alice, bob)
    assert [p["name"] for p in alice.client.peers()["peers"]] == ["bob"]
    assert [p["name"] for p in bob.client.peers()["peers"]] == ["alice"]

    # invite codes are single-use
    with pytest.raises(DaemonError):
        bob.client.join(code)

    m = bob.client.send("alice", "question", "Shape of GET /orders?", "Is `total` in cents?", ["api/orders.py"])
    inbox = wait_for(lambda: alice.client.inbox())
    assert inbox[0]["subject"] == "Shape of GET /orders?" and inbox[0]["peer"] == "bob"
    assert inbox[0]["refs"] == ["api/orders.py"]
    assert alice.client.notify()["new"][0]["kind"] == "question"
    assert alice.client.notify()["new"] == []  # announced only once

    alice.client.reply(m["thread_id"], "Yes, integer cents.")
    answer = wait_for(lambda: bob.client.inbox())
    assert answer[0]["kind"] == "answer" and answer[0]["thread_id"] == m["thread_id"]

    bob.client.resolve(m["thread_id"])
    wait_for(lambda: alice.client.thread(m["thread_id"])["status"] == "resolved")
    assert bob.client.thread(m["thread_id"])["status"] == "resolved"


def test_offline_queue(peers):
    alice, bob = peers
    pair(alice, bob)
    bob.stop()
    h = alice.client.send("bob", "handoff", "Orders API done", "See PR #12")
    alice.client.send("bob", "note", "ping", "x")
    time.sleep(1)
    assert alice.client.thread(h["thread_id"])["messages"][0]["delivery"] == "pending"
    bob.start()
    # Bob coming online and sending anything triggers Alice to flush her outbox to him.
    bob.client.send("alice", "note", "back", "online")
    msgs = wait_for(lambda: len(bob.client.inbox()) >= 2 and bob.client.inbox(), timeout=15)
    assert {m["subject"] for m in msgs} >= {"Orders API done", "ping"}


def test_wrong_secret_burns_invite(peers):
    alice, bob = peers
    code = alice.client.invite()["code"]
    forged = code.rsplit("/", 1)[0] + "/" + "A" * 22
    with pytest.raises(DaemonError, match="could not prove"):
        bob.client.join(forged)  # joiner detects the mismatch and sends nothing
    assert alice.client.peers()["peers"] == [] and bob.client.peers()["peers"] == []

    # An attacker guessing the secret sends a bad proof -> the invite is burned for good.
    _, _, invite_id, _ = code.split("/")
    base = f"http://127.0.0.1:{alice.peer_port}"
    attacker = "22" * 32
    status, _ = post(f"{base}/v1/pair/hello", {"invite_id": invite_id, "joiner_id": attacker,
                                                "joiner_name": "mallory", "joiner_nonce": "0" * 32, "joiner_port": 1})
    assert status == 200
    status, _ = post(f"{base}/v1/pair/confirm", {"invite_id": invite_id, "joiner_id": attacker, "mac": "00" * 32})
    assert status == 403
    with pytest.raises(DaemonError):
        bob.client.join(code)  # even the right secret no longer works
    assert alice.client.peers()["peers"] == []


def test_unpaired_and_replayed_delivery_rejected(peers, tmp_path):
    alice, bob = peers
    pair(alice, bob)
    base = f"http://127.0.0.1:{alice.peer_port}"
    # unknown key cannot even get a challenge
    status, _ = post(f"{base}/v1/challenge", {"from": "11" * 32})
    assert status == 403

    # build a valid envelope as bob, deliver it, then replay it
    from claudify.crypto import Identity
    from nacl.signing import SigningKey
    bob_identity = Identity(SigningKey((bob.home / "identity.key").read_bytes()))
    _, ch = post(f"{base}/v1/challenge", {"from": bob_identity.peer_id})
    msg = {"id": "a" * 32, "thread_id": "a" * 32, "in_reply_to": None, "kind": "note",
           "subject": "hi", "body": "x", "refs": [], "created_at": 0}
    alice_id = alice.client.status()["peer_id"]
    env = bob_identity.seal(alice_id, ch["challenge"], {"msg": msg, "reply_port": bob.peer_port})
    assert post(f"{base}/v1/deliver", env)[0] == 200
    assert post(f"{base}/v1/deliver", env)[0] == 403  # replay: challenge already used

    # tampered ciphertext with a fresh challenge
    _, ch = post(f"{base}/v1/challenge", {"from": bob_identity.peer_id})
    env = bob_identity.seal(alice_id, ch["challenge"], {"msg": {**msg, "id": "b" * 32}, "reply_port": 1})
    env["ciphertext"] = env["ciphertext"][:-4] + ("AAAA" if not env["ciphertext"].endswith("AAAA") else "BBBB")
    assert post(f"{base}/v1/deliver", env)[0] == 403


def test_local_api_requires_token(peers):
    alice, _ = peers
    url = f"http://127.0.0.1:{alice.local_port}/local/status"
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(url, timeout=5)
    assert e.value.code == 401
    req = urllib.request.Request(url, headers={"Authorization": "Bearer wrong"})
    with pytest.raises(urllib.error.HTTPError):
        urllib.request.urlopen(req, timeout=5)
