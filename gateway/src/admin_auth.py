"""Plan C Dual-Factor Admin Authentication: Independent Passphrase + Interactive TTY Second Confirmation (F06).

Security invariants:
1. Passphrase is NEVER stored in plaintext in source code, Git, config, CLI argv, or audit logs.
2. Only a salted PBKDF2-HMAC-SHA256 verifier hash is stored in gateway/config/admin_auth.json.
3. BRAIN_ADMIN_PASSPHRASE is accepted only as a process-level ephemeral environment variable (or TTY getpass).
4. Non-interactive (non-TTY) calls are ALWAYS rejected for admin-privileged operations.
5. Every admin operation requires an interactive TTY one-time challenge confirmation.
6. All failed and successful attempts are audited without leaking passphrase hints; consecutive failures trigger lockout.
"""

from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import os
import secrets
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, Mapping, Optional, TextIO

from security import (
    TZ_SHANGHAI,
    AccessDeniedError,
    AuditLogger,
    ValidationError,
    atomic_write_utf8,
    file_lock,
    now_iso,
)

PBKDF2_ITERATIONS = 200_000
MAX_CONSECUTIVE_FAILURES = 5
LOCKOUT_SECONDS = 60
GENERIC_AUTH_ERROR = "管理员认证失败。"


@dataclass(frozen=True)
class AdminAuthReceipt:
    authenticated: bool
    method: str
    verified_at: str
    challenge_id: str
    action: str
    resource: str


def hash_passphrase(passphrase: str, *, salt_hex: Optional[str] = None, iterations: int = PBKDF2_ITERATIONS) -> str:
    if not isinstance(passphrase, str) or len(passphrase) < 8:
        raise ValidationError("管理员口令长度至少为 8 个字符。")
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_passphrase(passphrase: str, stored_verifier: str) -> bool:
    if not isinstance(passphrase, str) or not isinstance(stored_verifier, str):
        return False
    parts = stored_verifier.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected = bytes.fromhex(parts[3])
    except ValueError:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual, expected)


class AdminAuthenticator:
    """Enforces Plan C dual-factor admin verification (Passphrase + Interactive TTY Challenge)."""

    def __init__(
        self,
        root_dir: Path,
        audit: AuditLogger,
        *,
        max_failures: int = MAX_CONSECUTIVE_FAILURES,
        lockout_seconds: int = LOCKOUT_SECONDS,
    ) -> None:
        self.root_dir = Path(root_dir).resolve()
        self.verifier_file = self.root_dir / "gateway" / "config" / "admin_auth.json"
        self.state_file = self.root_dir / "audit" / "admin_auth_state.json"
        self.state_lock = self.root_dir / "audit" / "admin_auth_state.lock"
        self.audit = audit
        self.max_failures = max_failures
        self.lockout_seconds = lockout_seconds

    def configure_verifier(self, passphrase: str) -> Dict[str, Any]:
        """Store ONLY the salted PBKDF2 verifier hash (never plaintext)."""
        verifier = hash_passphrase(passphrase)
        payload = {
            "schema_version": "1.1.0",
            "algorithm": "pbkdf2_sha256",
            "configured_at": now_iso(),
            "verifier": verifier,
        }
        atomic_write_utf8(self.verifier_file, json.dumps(payload, ensure_ascii=False, indent=2))
        return {"configured": True, "verifier_file": self.verifier_file.name, "algorithm": "pbkdf2_sha256"}

    def _load_verifier(self) -> Optional[str]:
        if not self.verifier_file.is_file():
            return None
        try:
            data = json.loads(self.verifier_file.read_text(encoding="utf-8"))
            val = data.get("verifier")
            return val if isinstance(val, str) and val.startswith("pbkdf2_sha256$") else None
        except Exception:
            return None

    def _load_state(self) -> Dict[str, Any]:
        if not self.state_file.is_file():
            return {"consecutive_failures": 0, "locked_until": None}
        try:
            return json.loads(self.state_file.read_text(encoding="utf-8"))
        except Exception:
            return {"consecutive_failures": 0, "locked_until": None}

    def _save_state(self, state: Dict[str, Any]) -> None:
        atomic_write_utf8(self.state_file, json.dumps(state, ensure_ascii=False, indent=2))

    def _record_failure(self, action: str, resource: str, internal_reason: str) -> None:
        with file_lock(self.state_lock, timeout_sec=5.0):
            state = self._load_state()
            fails = int(state.get("consecutive_failures", 0)) + 1
            state["consecutive_failures"] = fails
            state["last_failed_at"] = now_iso()
            if fails >= self.max_failures:
                locked_until = (datetime.now(TZ_SHANGHAI) + timedelta(seconds=self.lockout_seconds)).isoformat(timespec="seconds")
                state["locked_until"] = locked_until
            self._save_state(state)
        self.audit.record(
            caller="admin",
            action=f"admin.auth:{action}",
            resource=resource,
            sensitivity="L2",
            result="DENY",
            reason=internal_reason,
            auth_context={"consecutive_failures": fails},
        )

    def _reset_failures(self) -> None:
        with file_lock(self.state_lock, timeout_sec=5.0):
            self._save_state({"consecutive_failures": 0, "locked_until": None, "last_success_at": now_iso()})

    def _is_locked_out(self) -> bool:
        with file_lock(self.state_lock, timeout_sec=5.0):
            state = self._load_state()
            lu = state.get("locked_until")
            if not lu:
                return False
            try:
                until_dt = datetime.fromisoformat(lu)
            except ValueError:
                return True
            if datetime.now(TZ_SHANGHAI) < until_dt:
                return True
            # Lockout window expired -> reset
            state["consecutive_failures"] = 0
            state["locked_until"] = None
            self._save_state(state)
            return False

    def authenticate(
        self,
        action: str,
        resource: str,
        *,
        stdin_stream: Optional[TextIO] = None,
        prompt_stream: Optional[TextIO] = None,
        getpass_fn: Optional[Callable[[str], str]] = None,
        env: Optional[Mapping[str, str]] = None,
    ) -> AdminAuthReceipt:
        """Perform Plan C Dual-Factor Admin Authentication (Fail-Closed on every check)."""
        if self._is_locked_out():
            self.audit.record(
                caller="admin",
                action=f"admin.auth:{action}",
                resource=resource,
                sensitivity="L2",
                result="DENY",
                reason="admin_auth_locked_out",
            )
            raise AccessDeniedError(GENERIC_AUTH_ERROR)

        stored_verifier = self._load_verifier()
        if not stored_verifier:
            self._record_failure(action, resource, "verifier_not_configured")
            raise AccessDeniedError(GENERIC_AUTH_ERROR)

        # 1. Mandatory interactive TTY check (non-interactive processes ALWAYS fail-closed)
        in_stream = stdin_stream if stdin_stream is not None else sys.stdin
        out_stream = prompt_stream if prompt_stream is not None else sys.stderr
        is_tty = bool(callable(getattr(in_stream, "isatty", None)) and in_stream.isatty())
        if not is_tty:
            self._record_failure(action, resource, "non_tty_rejected")
            raise AccessDeniedError(GENERIC_AUTH_ERROR)

        # 2. Independent Passphrase check (process-level BRAIN_ADMIN_PASSPHRASE or interactive getpass)
        env_map = env if env is not None else os.environ
        passphrase = env_map.get("BRAIN_ADMIN_PASSPHRASE", "")
        if not passphrase:
            gp = getpass_fn if getpass_fn is not None else getpass.getpass
            try:
                passphrase = gp("请输入 Personal AI Brain 管理员口令: ")
            except Exception:
                self._record_failure(action, resource, "passphrase_input_error")
                raise AccessDeniedError(GENERIC_AUTH_ERROR)

        if not passphrase or not verify_passphrase(passphrase, stored_verifier):
            self._record_failure(action, resource, "passphrase_verification_failed")
            raise AccessDeniedError(GENERIC_AUTH_ERROR)

        # 3. Interactive TTY one-time second confirmation challenge
        challenge_code = f"CONFIRM-{secrets.token_hex(3).upper()}"
        try:
            out_stream.write(
                f"\n[管理员二次确认] 拟执行操作: {action} | 目标: {resource}\n"
                f"请在交互终端准确输入确认码 {challenge_code} 以继续（其他任意输入均取消）: "
            )
            out_stream.flush()
            user_input = in_stream.readline()
        except Exception:
            self._record_failure(action, resource, "tty_confirmation_io_error")
            raise AccessDeniedError(GENERIC_AUTH_ERROR)

        if not isinstance(user_input, str) or not hmac.compare_digest(user_input.strip(), challenge_code):
            self._record_failure(action, resource, "tty_confirmation_mismatch")
            raise AccessDeniedError(GENERIC_AUTH_ERROR)

        self._reset_failures()
        ts = now_iso()
        self.audit.record(
            caller="admin",
            action=f"admin.auth:{action}",
            resource=resource,
            sensitivity="L2",
            result="ALLOW",
            reason="dual_factor_verified",
            auth_context={"method": "passphrase+tty_challenge", "challenge_id": challenge_code},
        )
        return AdminAuthReceipt(
            authenticated=True,
            method="passphrase+tty_challenge",
            verified_at=ts,
            challenge_id=challenge_code,
            action=action,
            resource=resource,
        )
