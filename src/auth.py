"""Password hashing and signed session helpers for the activities app."""

import base64
import hashlib
import hmac
import json
import secrets
import time

PASSWORD_HASH_ITERATIONS = 600_000
SESSION_TTL_SECONDS = 8 * 60 * 60
_PASSWORD_HASH_SCHEME = "pbkdf2_sha256"


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _b64decode(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def hash_password(password: str) -> str:
    """Return a salted PBKDF2-SHA256 password hash suitable for configuration."""
    if not password:
        raise ValueError("Password must not be empty")

    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_HASH_ITERATIONS
    )
    return "$".join(
        (
            _PASSWORD_HASH_SCHEME,
            str(PASSWORD_HASH_ITERATIONS),
            _b64encode(salt),
            _b64encode(digest),
        )
    )


def _parse_password_hash(encoded: str) -> tuple[int, bytes, bytes]:
    try:
        scheme, iterations_text, salt_text, digest_text = encoded.split("$")
        iterations = int(iterations_text)
        salt = _b64decode(salt_text)
        digest = _b64decode(digest_text)
    except (AttributeError, ValueError) as error:
        raise ValueError("Invalid password hash format") from error

    if (
        scheme != _PASSWORD_HASH_SCHEME
        or not 100_000 <= iterations <= 2_000_000
        or len(salt) < 16
        or len(digest) != hashlib.sha256().digest_size
    ):
        raise ValueError("Invalid password hash parameters")
    return iterations, salt, digest


def validate_password_hash(encoded: str) -> None:
    """Raise ValueError when a configured password hash is malformed."""
    _parse_password_hash(encoded)


def verify_password(password: str, encoded: str) -> bool:
    try:
        iterations, salt, expected_digest = _parse_password_hash(encoded)
    except ValueError:
        return False

    actual_digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    )
    return hmac.compare_digest(actual_digest, expected_digest)


def create_session(username: str, secret: bytes) -> tuple[str, str]:
    """Create a signed admin session token and its CSRF token."""
    csrf_token = secrets.token_urlsafe(32)
    payload = {
        "sub": username,
        "role": "admin",
        "exp": int(time.time()) + SESSION_TTL_SECONDS,
        "csrf": csrf_token,
    }
    encoded_payload = _b64encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    signature = hmac.new(
        secret, encoded_payload.encode("ascii"), hashlib.sha256
    ).digest()
    return f"{encoded_payload}.{_b64encode(signature)}", csrf_token


def read_session(token: str, secret: bytes) -> dict[str, object] | None:
    """Validate a signed session token and return its claims when valid."""
    try:
        encoded_payload, encoded_signature = token.split(".")
        signature = _b64decode(encoded_signature)
        expected_signature = hmac.new(
            secret, encoded_payload.encode("ascii"), hashlib.sha256
        ).digest()
        if not hmac.compare_digest(signature, expected_signature):
            return None

        payload = json.loads(_b64decode(encoded_payload))
        if (
            not isinstance(payload, dict)
            or payload.get("role") != "admin"
            or not isinstance(payload.get("sub"), str)
            or not isinstance(payload.get("csrf"), str)
            or not isinstance(payload.get("exp"), int)
            or payload["exp"] <= int(time.time())
        ):
            return None
        return payload
    except (AttributeError, UnicodeDecodeError, ValueError, json.JSONDecodeError):
        return None


if __name__ == "__main__":
    from getpass import getpass

    password = getpass("Admin password: ")
    if password != getpass("Confirm admin password: "):
        raise SystemExit("Passwords do not match")
    print(hash_password(password))
