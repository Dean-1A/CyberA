from __future__ import annotations

import base64
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class CredentialCipher:
    """版本前缀及 Key 身份作为 AAD，防止数据库密文跨身份替换。主密钥版本固定 v1。"""

    KEY_ID = "v1"

    def __init__(self, master_key: str):
        try:
            raw = base64.b64decode(master_key, validate=True)
            if len(raw) != 32:
                raise ValueError
        except ValueError:
            raise ValueError("registry master key must encode 32 bytes") from None
        self._cipher = AESGCM(raw)
        self.key_id = self.KEY_ID

    def encrypt(self, identity: str, secret: str) -> bytes:
        nonce = os.urandom(12)
        return (
            b"\x01"
            + nonce
            + self._cipher.encrypt(nonce, secret.encode(), self._aad(identity))
        )

    def decrypt(self, identity: str, ciphertext: bytes, key_id: str = KEY_ID) -> str:
        try:
            if key_id != self.key_id or ciphertext[:1] != b"\x01":
                raise ValueError
            return self._cipher.decrypt(
                ciphertext[1:13], ciphertext[13:], self._aad(identity)
            ).decode()
        except Exception:
            raise ValueError("registry credential authentication failed") from None

    def _aad(self, identity: str) -> bytes:
        return ("llm-key:v1:" + self.key_id + ":" + identity).encode()

    @staticmethod
    def fingerprint(secret: str) -> str:
        return hashlib.sha256(secret.encode()).hexdigest()
