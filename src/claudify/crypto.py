"""Identity keys, pairing proofs and message envelopes.

Security model
--------------
* Every daemon has a long-term Ed25519 identity key. Its public half (hex) is
  the peer id; a short SHA-256 fingerprint is shown to humans.
* Pairing uses a single-use, short-lived invite secret (~130 bits) shared out
  of band. Both sides prove knowledge of it with HMAC over a transcript that
  binds both public keys and both nonces, so a man in the middle cannot swap
  keys and a passive observer cannot brute-force the secret.
* After pairing, every delivery is bound to a fresh server-issued challenge
  (prevents replay without relying on clocks), signed with the sender's
  Ed25519 key and encrypted with NaCl Box (X25519 + XSalsa20-Poly1305)
  derived from the two identity keys.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass

from nacl.encoding import RawEncoder
from nacl.exceptions import BadSignatureError, CryptoError
from nacl.public import Box
from nacl.signing import SigningKey, VerifyKey

from .config import home, write_secret

PAIR_DOMAIN = b"claudify-pair-v1"
DELIVER_DOMAIN = b"claudify-deliver-v1"


class SecurityError(Exception):
    """Raised for any failed authentication / integrity check."""


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(data: str) -> bytes:
    try:
        return base64.b64decode(data, validate=True)
    except (ValueError, TypeError) as exc:
        raise SecurityError("bad base64") from exc


def fingerprint(peer_id: str) -> str:
    digest = hashlib.sha256(bytes.fromhex(peer_id)).hexdigest()[:16]
    return ":".join(digest[i : i + 4] for i in range(0, 16, 4))


@dataclass
class Identity:
    signing_key: SigningKey

    @classmethod
    def load_or_create(cls) -> "Identity":
        path = home() / "identity.key"
        if path.exists():
            return cls(SigningKey(path.read_bytes()))
        key = SigningKey.generate()
        write_secret(path, bytes(key))
        return cls(key)

    @property
    def peer_id(self) -> str:
        return self.signing_key.verify_key.encode().hex()

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.peer_id)

    def _box(self, peer_id: str) -> Box:
        peer_vk = verify_key(peer_id)
        return Box(self.signing_key.to_curve25519_private_key(), peer_vk.to_curve25519_public_key())

    def seal(self, peer_id: str, challenge: str, payload: dict) -> dict:
        """Encrypt + sign a payload for ``peer_id``, bound to its challenge."""
        ciphertext = self._box(peer_id).encrypt(json.dumps(payload).encode())
        to_sign = DELIVER_DOMAIN + bytes.fromhex(peer_id) + challenge.encode() + ciphertext
        signature = self.signing_key.sign(to_sign, encoder=RawEncoder).signature
        return {
            "from": self.peer_id,
            "challenge": challenge,
            "ciphertext": b64e(ciphertext),
            "signature": b64e(signature),
        }

    def open(self, envelope: dict, expected_challenge: str) -> dict:
        """Verify + decrypt an envelope addressed to us."""
        sender = envelope["from"]
        if not hmac.compare_digest(envelope["challenge"], expected_challenge):
            raise SecurityError("challenge mismatch")
        ciphertext = b64d(envelope["ciphertext"])
        signed = DELIVER_DOMAIN + bytes.fromhex(self.peer_id) + expected_challenge.encode() + ciphertext
        try:
            verify_key(sender).verify(signed, b64d(envelope["signature"]))
            plaintext = self._box(sender).decrypt(ciphertext)
        except (BadSignatureError, CryptoError) as exc:
            raise SecurityError("bad signature or ciphertext") from exc
        return json.loads(plaintext)

    def sign_receipt(self, sender_id: str, challenge: str, msg_id: str) -> str:
        """Prove to the sender that *we* (not whoever answered on that address) stored the message."""
        data = DELIVER_DOMAIN + b"receipt" + bytes.fromhex(sender_id) + challenge.encode() + msg_id.encode()
        return b64e(self.signing_key.sign(data, encoder=RawEncoder).signature)

    def verify_receipt(self, peer_id: str, challenge: str, msg_id: str, receipt: str) -> None:
        data = DELIVER_DOMAIN + b"receipt" + bytes.fromhex(self.peer_id) + challenge.encode() + msg_id.encode()
        try:
            verify_key(peer_id).verify(data, b64d(receipt))
        except BadSignatureError as exc:
            raise SecurityError("bad delivery receipt") from exc


def verify_key(peer_id: str) -> VerifyKey:
    try:
        raw = bytes.fromhex(peer_id)
    except ValueError as exc:
        raise SecurityError("bad peer id") from exc
    if len(raw) != 32:
        raise SecurityError("bad peer id length")
    return VerifyKey(raw)


# ---------------------------------------------------------------- pairing ---

def new_invite_secret() -> tuple[str, str]:
    """Return (invite_id, secret). The id is public; the secret never travels."""
    return secrets.token_hex(4), secrets.token_urlsafe(16)


def pair_transcript(invite_id: str, inviter_id: str, joiner_id: str, inviter_nonce: str, joiner_nonce: str,
                    inviter_name: str, joiner_name: str) -> bytes:
    fields = [invite_id, inviter_id, joiner_id, inviter_nonce, joiner_nonce, inviter_name, joiner_name]
    return PAIR_DOMAIN + b"\x00".join(f.encode() for f in fields)


def pair_mac(secret: str, role: str, transcript: bytes) -> str:
    return hmac.new(secret.encode(), role.encode() + b"\x00" + transcript, hashlib.sha256).hexdigest()


def check_mac(expected: str, given: str) -> bool:
    return hmac.compare_digest(expected, given)
