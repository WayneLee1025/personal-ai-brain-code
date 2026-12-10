"""V1.1 Hardened security primitives: path containment, FileLock, L3/PII detection, Fail-Closed metadata, hash-chained audit."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

TZ_SHANGHAI = timezone(timedelta(hours=8))
SENSITIVITY_RANK = {"L0": 0, "L1": 1, "L2": 2, "L3": 3}

# Structured system IDs that must NEVER be mistaken for bank cards (F12)
_SYSTEM_ID_SCRUB_RE = re.compile(
    r"\b(?:prop-\d{8}-\d{6}-[0-9a-f]{6}|l2g_[0-9a-f]{16,64}|auth-[0-9a-f]{8,32})\b",
    re.IGNORECASE,
)

# L3 secret / credential detection patterns (zero tolerance in memory & logs)
_L3_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    (
        "openai_or_api_key",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_\-]{16,}|sk-proj-[A-Za-z0-9_\-]{16,}|AIza[0-9A-Za-z\-_]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})\b"
        ),
    ),
    ("private_key_block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]{16,}=*")),
    (
        "password_assignment",
        re.compile(
            r"(?i)(?:password|passwd|pwd|passphrase|api[_-]?key|access[_-]?token|refresh[_-]?token|secret[_-]?key|银行卡密码|取款密码|支付密码|登录密码)\s*[:=：]\s*['\"]?[A-Za-z0-9!@#$%^&*_\-+=]{6,}"
        ),
    ),
    ("cvv_assignment", re.compile(r"(?i)(?:cvv|cvc|安全码)\s*[:=：]\s*\d{3,4}\b")),
]

# Tightened bank-card candidate matcher (F12): standard IIN prefix [3-6], continuous 16-19 digits or 4-digit groups
_CARD_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:[3-6]\d{15,18}|[3-6]\d{3}(?:[ -]\d{4}){3}(?:[ -]\d{1,3})?)(?![A-Za-z0-9_-])"
)

# PII precheck patterns (F15)
_CN_ID_CARD_RE = re.compile(r"(?<![A-Za-z0-9_-])([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])(?![A-Za-z0-9_-])")
_CN_PHONE_RE = re.compile(r"(?<![A-Za-z0-9_-])(1[3-9]\d{9})(?![A-Za-z0-9_-])")
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9._%+-])")
_URL_TRAVERSAL_RE = re.compile(r"(?i)%(?:2e|2f|5c|00|252e|252f|255c)")


class GatewayError(Exception):
    """Base error for Memory Gateway."""

    code: str = "GATEWAY_ERROR"

    def __init__(self, message: str, code: Optional[str] = None) -> None:
        super().__init__(message)
        if code:
            self.code = code


class AccessDeniedError(GatewayError):
    code = "ACCESS_DENIED"


class PathViolationError(GatewayError):
    code = "PATH_VIOLATION"


class ValidationError(GatewayError):
    code = "VALIDATION_ERROR"


class SecretViolationError(GatewayError):
    code = "L3_SECRET_PROHIBITED"


class ConflictError(GatewayError):
    code = "VERSION_CONFLICT"


class AuditFailureError(GatewayError):
    code = "AUDIT_WRITE_FAILED"


def now_iso() -> str:
    return datetime.now(TZ_SHANGHAI).isoformat(timespec="seconds")


def today_str() -> str:
    return datetime.now(TZ_SHANGHAI).strftime("%Y-%m-%d")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def _luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not (16 <= len(digits) <= 19):
        return False
    total = 0
    rev = digits[::-1]
    for idx, ch in enumerate(rev):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _cn_id_checksum_valid(id18: str) -> bool:
    if len(id18) != 18 or not id18[:17].isdigit():
        return False
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    check_chars = "10X98765432"
    total = sum(int(id18[i]) * weights[i] for i in range(17))
    return check_chars[total % 11] == id18[17].upper()


def detect_l3_secrets(text: str) -> List[str]:
    """Return list of L3 violation categories found in text (never returning the secret itself)."""
    findings: List[str] = []
    for name, pattern in _L3_PATTERNS:
        if pattern.search(text):
            findings.append(name)
    scrubbed = _SYSTEM_ID_SCRUB_RE.sub(" ", text)
    for match in _CARD_CANDIDATE_RE.finditer(scrubbed):
        digits = re.sub(r"[ -]", "", match.group(0))
        if _luhn_valid(digits):
            findings.append("bank_card_number_luhn")
            break
    return sorted(set(findings))


def detect_pii_warnings(text: str) -> List[str]:
    """Structured PII precheck (F15): returns categorized PII classes without false-positiving on system IDs."""
    scrubbed = _SYSTEM_ID_SCRUB_RE.sub(" ", text)
    warnings: List[str] = []
    for m in _CN_ID_CARD_RE.finditer(scrubbed):
        if _cn_id_checksum_valid(m.group(1)):
            warnings.append("pii_id_card")
            break
    if _CN_PHONE_RE.search(scrubbed):
        warnings.append("pii_phone")
    if _EMAIL_RE.search(scrubbed):
        warnings.append("pii_email")
    return sorted(set(warnings))


def sanitize_log_text(text: str) -> str:
    """Ensure no accidental L3 secrets or passphrases appear in audit messages."""
    redacted = text
    for name, pattern in _L3_PATTERNS:
        redacted = pattern.sub(f"[REDACTED:{name}]", redacted)
    scrubbed_matches = list(_CARD_CANDIDATE_RE.finditer(redacted))
    for match in scrubbed_matches:
        digits = re.sub(r"[ -]", "", match.group(0))
        if _luhn_valid(digits):
            redacted = redacted.replace(match.group(0), "[REDACTED:card]")
    return redacted


def is_protected_subpath(rel_path: str, protected_prefix: str) -> bool:
    """Case-insensitive subpath guard for Windows NTFS semantics (F08)."""
    norm = rel_path.replace("\\", "/").lstrip("/").casefold()
    pref = protected_prefix.replace("\\", "/").lstrip("/").rstrip("/").casefold()
    return norm == pref or norm.startswith(pref + "/")


def normalize_rel_path(rel_path: str) -> str:
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise PathViolationError("路径不能为空。")
    if "\x00" in rel_path:
        raise PathViolationError("路径包含非法空字符。")
    if _URL_TRAVERSAL_RE.search(rel_path):
        raise PathViolationError("路径包含非法编码穿越序列，已拒绝。")
    cleaned = rel_path.strip().replace("\\", "/")
    if "*" in cleaned or "?" in cleaned:
        raise PathViolationError("禁止使用通配符或批量导出路径。")
    if cleaned.startswith("/") or cleaned.startswith("//") or re.match(r"^[A-Za-z]:", cleaned):
        raise PathViolationError("仅允许使用 brain/ 根目录内的相对路径，禁止绝对路径或 UNC 路径。")
    parts = [p for p in cleaned.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise PathViolationError("检测到路径穿越片段（.. 或 .），已拒绝。")
    return "/".join(parts)


def _check_no_reparse_escape(brain_root: Path, norm_rel: str) -> None:
    """Inspect every intermediate segment for symlinks or Windows NTFS junctions (F08)."""
    cur = brain_root
    for part in norm_rel.split("/"):
        cur = cur / part
        if cur.exists() or cur.is_symlink():
            if cur.is_symlink():
                raise PathViolationError("检测到符号链接，禁止跨越链接访问。")
            is_junc = getattr(os.path, "isjunction", None)
            if callable(is_junc) and is_junc(cur):
                raise PathViolationError("检测到 NTFS 目录联接点（Junction），已阻断访问。")


def resolve_brain_path(brain_root: Path, rel_path: str, must_exist: bool = True, require_md: bool = True) -> Tuple[Path, str]:
    """Strictly resolve rel_path inside brain_root without traversal, symlink/junction escape, or case bypass (F08)."""
    norm = normalize_rel_path(rel_path)
    if require_md and not norm.casefold().endswith(".md"):
        raise PathViolationError("仅允许访问 Markdown (.md) 记忆文件。")
    root_resolved = brain_root.resolve()
    _check_no_reparse_escape(root_resolved, norm)
    candidate = (root_resolved / norm).resolve()
    try:
        canonical_rel = candidate.relative_to(root_resolved).as_posix()
    except ValueError as exc:
        raise PathViolationError("解析后的路径超出 brain/ 授权根目录，已阻断。") from exc
    if must_exist and not candidate.is_file():
        raise FileNotFoundError(f"记忆文件不存在：{canonical_rel}")
    return candidate, canonical_rel


@dataclass
class ParsedDoc:
    rel_path: str
    abs_path: Path
    frontmatter: Dict[str, Any]
    body: str
    raw_text: str
    sha256: str

    @property
    def sensitivity(self) -> str:
        # F07: Fail-Closed! Missing, empty, or invalid sensitivity defaults strictly to L2.
        raw_val = self.frontmatter.get("sensitivity")
        if raw_val is None or not str(raw_val).strip():
            return "L2"
        val = str(raw_val).strip().upper()
        return val if val in SENSITIVITY_RANK else "L2"

    @property
    def version(self) -> int:
        try:
            return int(self.frontmatter.get("version", 1))
        except (TypeError, ValueError):
            return 1


_FM_RE = re.compile(r"\A---\r?\n(.*?)\r?\n---\r?\n?", re.DOTALL)
_SECTION_MARKER_RE = re.compile(
    r"<!--\s*(?:sensitivity:\s*(L[0-3])|/sensitivity)\s*-->",
    re.IGNORECASE,
)
_PRIVATE_REFERENCE_RE = re.compile(
    r"(?<![\w.-])(?:brain[\\/])?private[\\/]+[^\s<>\"'{}\[\]\x60|,;:，；。)]",
    re.IGNORECASE,
)
_MARKDOWN_BLOCK_START_RE = re.compile(r"^\s*(?:#{1,6}|[-+*]|\d+[.)])[ \t]+")
_FACT_ID_RE = re.compile(r"^\s*\|?\s*(F-\d+)\s*\|", re.IGNORECASE)


def parse_frontmatter(raw_text: str) -> Tuple[Dict[str, Any], str]:
    match = _FM_RE.match(raw_text)
    if not match:
        return {}, raw_text
    fm_block = match.group(1)
    body = raw_text[match.end() :]
    data: Dict[str, Any] = {}
    for line in fm_block.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        key, val = stripped.split(":", 1)
        key = key.strip()
        val = val.strip()
        if val.startswith("[") and val.endswith("]"):
            items = [x.strip().strip("'\"") for x in val[1:-1].split(",") if x.strip()]
            data[key] = items
        elif val.isdigit():
            data[key] = int(val)
        elif val.lower() in ("true", "false"):
            data[key] = val.lower() == "true"
        else:
            data[key] = val.strip("'\"")
    return data, body


def serialize_frontmatter(fm: Dict[str, Any], body: str) -> str:
    lines = ["---"]
    ordered_keys = [
        "id",
        "title",
        "sensitivity",
        "created_at",
        "updated_at",
        "confirmed_at",
        "review_due",
        "status",
        "version",
        "owner",
        "source",
    ]
    seen = set()
    for k in ordered_keys:
        if k in fm:
            lines.append(_fmt_fm_kv(k, fm[k]))
            seen.add(k)
    for k, v in fm.items():
        if k not in seen:
            lines.append(_fmt_fm_kv(k, v))
    lines.append("---")
    body_clean = body if body.startswith("\n") else "\n" + body
    return "\n".join(lines) + body_clean


def _fmt_fm_kv(key: str, val: Any) -> str:
    if isinstance(val, list):
        return f"{key}: [{', '.join(str(x) for x in val)}]"
    if isinstance(val, bool):
        return f"{key}: {'true' if val else 'false'}"
    return f"{key}: {val}"


def load_markdown_doc(brain_root: Path, rel_path: str) -> ParsedDoc:
    abs_path, norm = resolve_brain_path(brain_root, rel_path, must_exist=True, require_md=True)
    raw_bytes = abs_path.read_bytes()
    raw_text = raw_bytes.decode("utf-8")
    fm, body = parse_frontmatter(raw_text)
    return ParsedDoc(
        rel_path=norm,
        abs_path=abs_path,
        frontmatter=fm,
        body=body,
        raw_text=raw_text,
        sha256=sha256_bytes(raw_bytes),
    )


def filter_sections_by_level(text: str, max_allowed_level: str) -> str:
    allowed_rank = SENSITIVITY_RANK.get(max_allowed_level, 0)
    visible: List[str] = []
    levels: List[int] = []
    start = 0

    for marker in _SECTION_MARKER_RE.finditer(text):
        if max(levels, default=0) <= allowed_rank:
            visible.append(text[start:marker.start()])
        if marker.group(1):
            levels.append(SENSITIVITY_RANK[marker.group(1).upper()])
        elif levels:
            levels.pop()
        start = marker.end()
    if max(levels, default=0) <= allowed_rank:
        visible.append(text[start:])
    return "".join(visible)


def project_read_text(
    text: str,
    max_allowed_level: str,
    *,
    hide_private_references: bool,
    restricted_fact_ids: frozenset[str] = frozenset(),
) -> str:
    """Project readable Markdown before it is returned, searched or clipped."""
    body = filter_sections_by_level(text, max_allowed_level)
    if not hide_private_references:
        return body

    visible: List[str] = []
    paragraph: List[str] = []

    def flush_paragraph() -> None:
        block = "".join(paragraph)
        if not _PRIVATE_REFERENCE_RE.search(block):
            visible.extend(paragraph)
        paragraph.clear()

    for line in body.splitlines(keepends=True):
        fact_id = _FACT_ID_RE.match(line)
        if fact_id and fact_id.group(1).upper() in restricted_fact_ids:
            flush_paragraph()
            continue
        if line.lstrip().startswith("|"):
            flush_paragraph()
            if not _PRIVATE_REFERENCE_RE.search(line):
                visible.append(line)
            continue
        if not line.strip():
            flush_paragraph()
            visible.append(line)
            continue
        if _MARKDOWN_BLOCK_START_RE.match(line):
            flush_paragraph()
        paragraph.append(line)
    flush_paragraph()
    return "".join(visible)


def atomic_write_utf8(path: Path, text: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    data = text.encode("utf-8")
    try:
        tmp_path.write_bytes(data)
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise
    return sha256_bytes(data)


@contextmanager
def file_lock(lock_path: Path, timeout_sec: float = 10.0, stale_sec: float = 120.0) -> Iterator[None]:
    """Cross-thread and cross-process atomic lockfile context manager (F04)."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + timeout_sec
    fd: Optional[int] = None
    while True:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_RDWR)
            os.write(fd, f"{os.getpid()}|{time.time()}".encode("ascii"))
            break
        except FileExistsError:
            # Check for stale crashed lock
            try:
                age = time.time() - lock_path.stat().st_mtime
                if age > stale_sec:
                    lock_path.unlink(missing_ok=True)
                    continue
            except OSError:
                pass
            if time.monotonic() >= deadline:
                raise ConflictError(f"获取互斥锁超时（{lock_path.name}），请稍后重试。")
            time.sleep(0.01)
    try:
        yield
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            lock_path.unlink(missing_ok=True)
        except OSError:
            pass


class AuditLogger:
    """Append-only, hash-chained JSONL audit logger with zero secret/L2 leakage (F11)."""

    def __init__(self, audit_file: Path) -> None:
        self.audit_file = audit_file
        self.lock_path = audit_file.with_suffix(".lock")
        self.audit_file.parent.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _compute_entry_hash(entry_without_hash: Dict[str, Any]) -> str:
        canonical = json.dumps(entry_without_hash, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return sha256_text(canonical)

    def _read_last_chain_state(self) -> Tuple[int, str]:
        if not self.audit_file.is_file():
            return 0, "GENESIS"
        raw = self.audit_file.read_text(encoding="utf-8").splitlines()
        for line in reversed(raw):
            if line.strip():
                last = json.loads(line)
                return int(last.get("seq", 0)), str(last.get("entry_hash", "GENESIS"))
        return 0, "GENESIS"

    def record(
        self,
        *,
        caller: str,
        action: str,
        resource: str,
        result: str,
        sensitivity: str = "N/A",
        reason: str = "",
        auth_context: Optional[Dict[str, Any]] = None,
        before_sha256: Optional[str] = None,
        after_sha256: Optional[str] = None,
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        with file_lock(self.lock_path, timeout_sec=10.0):
            try:
                last_seq, prev_hash = self._read_last_chain_state()
                entry: Dict[str, Any] = {
                    "seq": last_seq + 1,
                    "prev_hash": prev_hash,
                    "timestamp": now_iso(),
                    "request_id": uuid.uuid4().hex[:12],
                    "caller": sanitize_log_text(str(caller)),
                    "action": action,
                    "resource": sanitize_log_text(str(resource)),
                    "sensitivity": sensitivity,
                    "result": result,
                    "reason": sanitize_log_text(str(reason)),
                }
                if auth_context:
                    safe_auth = {
                        k: sanitize_log_text(str(v)) if isinstance(v, str) else v
                        for k, v in auth_context.items()
                        if k.lower() not in ("token", "passphrase", "password", "secret", "key")
                    }
                    if safe_auth:
                        entry["auth_context"] = safe_auth
                if before_sha256 is not None:
                    entry["before_sha256"] = before_sha256
                if after_sha256 is not None:
                    entry["after_sha256"] = after_sha256
                if extra:
                    safe_extra = {}
                    for k, v in extra.items():
                        if k.lower() in ("content", "body", "raw_text", "secret", "token", "password", "passphrase"):
                            continue
                        safe_extra[k] = sanitize_log_text(str(v)) if isinstance(v, str) else v
                    if safe_extra:
                        entry["meta"] = safe_extra

                entry["entry_hash"] = self._compute_entry_hash(entry)
                with self.audit_file.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())
                return entry
            except OSError as exc:
                raise AuditFailureError(f"审计日志写入失败，已阻断操作：{exc.strerror or type(exc).__name__}") from exc

    @classmethod
    def verify_chain(cls, audit_file: Path) -> Dict[str, Any]:
        if not audit_file.is_file():
            return {"ok": True, "entry_count": 0, "errors": []}
        lines = [l for l in audit_file.read_text(encoding="utf-8").splitlines() if l.strip()]
        errors: List[str] = []
        expected_prev = "GENESIS"
        expected_seq = 1
        for idx, line in enumerate(lines, start=1):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"line_{idx}:invalid_json:{exc}")
                continue
            if obj.get("seq") != expected_seq:
                errors.append(f"line_{idx}:seq_mismatch:expected={expected_seq},actual={obj.get('seq')}")
            if obj.get("prev_hash") != expected_prev:
                errors.append(f"line_{idx}:prev_hash_mismatch")
            recorded_hash = obj.get("entry_hash")
            copy_obj = {k: v for k, v in obj.items() if k != "entry_hash"}
            recomputed = cls._compute_entry_hash(copy_obj)
            if not recorded_hash or recorded_hash != recomputed:
                errors.append(f"line_{idx}:entry_hash_tampered")
            expected_prev = str(recorded_hash or "")
            expected_seq = int(obj.get("seq", expected_seq)) + 1
        return {
            "ok": len(errors) == 0,
            "entry_count": len(lines),
            "errors": errors,
        }
