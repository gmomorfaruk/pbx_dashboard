from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass

from cryptography.fernet import Fernet, InvalidToken


class SecurityConfigurationError(RuntimeError):
    pass


@dataclass
class Security:
    session_secret: str
    secret_key: str
    admin_username: str
    admin_password: str

    def verify_admin(self, username: str, password: str) -> bool:
        return hmac.compare_digest(username, self.admin_username) and hmac.compare_digest(password, self.admin_password)

    def issue_session(self, username: str, ttl_seconds: int = 8 * 60 * 60) -> str:
        if not self.session_secret:
            raise SecurityConfigurationError("PBIX_SESSION_SECRET must be configured")
        expires = int(time.time()) + ttl_seconds
        payload = f"{username}:{expires}".encode()
        signature = hmac.new(self.session_secret.encode(), payload, hashlib.sha256).hexdigest().encode()
        return base64.urlsafe_b64encode(payload + b":" + signature).decode().rstrip("=")

    def verify_session(self, value: str | None) -> bool:
        if not value or not self.session_secret:
            return False
        try:
            raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
            username, expiry, signature = raw.rsplit(b":", 2)
            payload = username + b":" + expiry
            expected = hmac.new(self.session_secret.encode(), payload, hashlib.sha256).hexdigest().encode()
            return (
                hmac.compare_digest(signature, expected)
                and hmac.compare_digest(username, self.admin_username.encode())
                and int(expiry) > int(time.time())
            )
        except (ValueError, TypeError):
            return False

    def encrypt_secret(self, value: str) -> str:
        if not self.secret_key:
            raise SecurityConfigurationError("PBIX_SECRET_KEY must be configured before storing SIP credentials")
        try:
            return Fernet(self.secret_key.encode()).encrypt(value.encode()).decode()
        except (ValueError, TypeError) as exc:
            raise SecurityConfigurationError("PBIX_SECRET_KEY must be a valid Fernet key") from exc

    def decrypt_secret(self, value: str) -> str:
        if not self.secret_key:
            raise SecurityConfigurationError("PBIX_SECRET_KEY must be configured before compiling SIP credentials")
        try:
            return Fernet(self.secret_key.encode()).decrypt(value.encode()).decode()
        except (InvalidToken, ValueError, TypeError) as exc:
            raise SecurityConfigurationError("Stored SIP credential cannot be decrypted; check PBIX_SECRET_KEY") from exc


def new_sip_password() -> str:
    return secrets.token_urlsafe(24)


def new_api_key() -> str:
    return "pbix_" + secrets.token_urlsafe(32)


def hash_api_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()
