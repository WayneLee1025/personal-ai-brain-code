"""V1.1 Hardened Memory Gateway engine (fixes F01, F02, F03, F04, F07, F08, F11, F12, F13, F14, F15)."""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from admin_auth import AdminAuthReceipt
from security import (
    SENSITIVITY_RANK,
    TZ_SHANGHAI,
    AccessDeniedError,
    AuditLogger,
    ConflictError,
    ParsedDoc,
    PathViolationError,
    SecretViolationError,
    ValidationError,
    atomic_write_utf8,
    detect_l3_secrets,
    detect_pii_warnings,
    file_lock,
    is_protected_subpath,
    load_markdown_doc,
    normalize_rel_path,
    now_iso,
    project_read_text,
    resolve_brain_path,
    serialize_frontmatter,
    sha256_text,
    today_str,
)

UNIFORM_ACCESS_DENIED = "权限不足或目标记忆不可访问。"
DEFAULT_PROPOSAL_TTL_DAYS = 7


def compute_proposal_sha256(proposal: Dict[str, Any]) -> str:
    """Deterministic SHA-256 over immutable proposal specification fields (F03)."""
    canonical_fields = {
        "proposal_id": proposal.get("proposal_id"),
        "target_path": proposal.get("target_path"),
        "operation": proposal.get("operation"),
        "expected_version": proposal.get("expected_version"),
        "expected_sha256": proposal.get("expected_sha256"),
        "classification": proposal.get("classification"),
        "sensitivity": proposal.get("sensitivity"),
        "summary": proposal.get("summary"),
        "rationale": proposal.get("rationale"),
        "source": proposal.get("source"),
        "content": proposal.get("content"),
        "find_text": proposal.get("find_text"),
        "proposed_by": proposal.get("proposed_by"),
        "created_at": proposal.get("created_at"),
        "expires_at": proposal.get("expires_at"),
    }
    raw = json.dumps(canonical_fields, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return sha256_text(raw)


def _has_meaningful_body(text: str) -> bool:
    """Reject empty or heading-only content (F14)."""
    lines = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or (s.startswith("<!--") and s.endswith("-->")):
            continue
        lines.append(s)
    joined = "".join(lines).strip("-*` ")
    return len(joined) >= 2


class MemoryGateway:
    """Authoritative local Memory Gateway enforcing 4-tier permissions, task-bound L2 grants, locked approval writes, and hash-chained audit."""

    def __init__(self, root_dir: Path, policy_path: Optional[Path] = None, audit_dir: Optional[Path] = None) -> None:
        self.root_dir = Path(root_dir).resolve()
        self.brain_dir = self.root_dir / "brain"
        self.proposed_dir = self.brain_dir / "proposed"
        env_audit = os.environ.get("BRAIN_AUDIT_DIR", "").strip()
        if audit_dir is not None:
            self.audit_dir = Path(audit_dir).resolve()
        elif env_audit:
            self.audit_dir = Path(env_audit).resolve()
        else:
            self.audit_dir = self.root_dir / "audit"
        self.locks_dir = self.audit_dir / "locks"
        self.policy_path = (policy_path or (self.root_dir / "gateway" / "config" / "access_policy.json")).resolve()
        self.grants_file = self.audit_dir / "l2_grants.json"
        self.grants_lock = self.locks_dir / "l2_grants.lock"

        self.policy = json.loads(self.policy_path.read_text(encoding="utf-8"))
        projection = self.policy.get("read_projection", {})
        if not isinstance(projection, dict):
            raise ValidationError("read_projection 必须是对象。")
        fact_ids = projection.get("restricted_fact_ids", [])
        if not isinstance(fact_ids, list) or any(
            not isinstance(item, str) or not re.fullmatch(r"F-\d+", item, re.IGNORECASE)
            for item in fact_ids
        ):
            raise ValidationError("restricted_fact_ids 必须是 F-数字 格式的标识列表。")
        self.restricted_fact_ids = frozenset(item.upper() for item in fact_ids)
        self.finance_review_document = normalize_rel_path(
            projection.get("finance_review_document", "private/finance-review.md")
        )
        if not is_protected_subpath(self.finance_review_document, "private") or not self.finance_review_document.lower().endswith(".md"):
            raise ValidationError("finance_review_document 必须是 private/ 下的 Markdown 文件。")

        self.proposed_dir.mkdir(parents=True, exist_ok=True)
        self.audit_dir.mkdir(parents=True, exist_ok=True)
        self.locks_dir.mkdir(parents=True, exist_ok=True)

        self.audit = AuditLogger(self.audit_dir / "gateway.jsonl")

    # ------------------------------------------------------------------
    # Policy & L2 Grant helpers (F02)
    # ------------------------------------------------------------------
    def _get_caller_policy(self, caller: str) -> Dict[str, Any]:
        callers = self.policy.get("callers", {})
        if not isinstance(caller, str) or caller not in callers:
            self.audit.record(
                caller=str(caller),
                action="auth.check",
                resource="policy",
                result="DENY",
                reason="unknown_caller",
            )
            raise AccessDeniedError(UNIFORM_ACCESS_DENIED)
        return callers[caller]

    def _require_action(self, caller: str, action: str, resource: str = "") -> Dict[str, Any]:
        cpol = self._get_caller_policy(caller)
        if action not in cpol.get("allowed_actions", []):
            self.audit.record(
                caller=caller,
                action=action,
                resource=resource,
                result="DENY",
                reason="action_not_allowed",
            )
            raise AccessDeniedError(UNIFORM_ACCESS_DENIED)
        return cpol

    def _load_grants(self) -> Dict[str, Any]:
        if not self.grants_file.is_file():
            return {"grants": {}}
        try:
            return json.loads(self.grants_file.read_text(encoding="utf-8"))
        except Exception:
            return {"grants": {}}

    def _save_grants(self, data: Dict[str, Any]) -> None:
        atomic_write_utf8(self.grants_file, json.dumps(data, ensure_ascii=False, indent=2))

    def issue_l2_grant(
        self,
        caller: str,
        grantee: str,
        task_id: str,
        allowed_paths: List[str],
        ttl_minutes: int = 30,
        purpose: str = "task_scoped_l2_review",
        admin_receipt: Optional[AdminAuthReceipt] = None,
    ) -> Dict[str, Any]:
        """Admin-only: issue a task-bound, hashed, revocable L2 read grant (F02)."""
        self._require_action(caller, "memory.grant_l2", f"grantee:{grantee}")
        if not isinstance(task_id, str) or not task_id.strip():
            raise ValidationError("签发 L2 授权必须提供非空的 task_id。")
        if not isinstance(purpose, str) or not purpose.strip():
            raise ValidationError("签发 L2 授权必须说明 purpose。")
        if not allowed_paths:
            raise ValidationError("签发 L2 授权必须指定至少一个明确的资源路径。")

        gpol = self._get_caller_policy(grantee)
        if gpol.get("cloud_transport", False) or not gpol.get("allow_l2_with_grant", False):
            self.audit.record(
                caller=caller,
                action="memory.grant_l2",
                resource=f"grantee:{grantee}",
                sensitivity="L2",
                result="DENY",
                reason="cloud_or_l2_disallowed_caller",
            )
            raise AccessDeniedError(f"禁止向云端或非 L2 许可身份 {grantee} 签发 L2 授权。")

        norm_paths = [resolve_brain_path(self.brain_dir, p, must_exist=True, require_md=True)[1] for p in allowed_paths]
        raw_token = f"l2g_{secrets.token_hex(16)}"
        token_sha = sha256_text(raw_token)
        auth_id = f"auth-{secrets.token_hex(6)}"
        nonce = secrets.token_hex(8)
        expires_at = (datetime.now(TZ_SHANGHAI) + timedelta(minutes=max(1, min(int(ttl_minutes), 120)))).isoformat(timespec="seconds")

        stored_record = {
            "authorization_id": auth_id,
            "token_sha256": token_sha,
            "caller_id": grantee,
            "grantee": grantee,
            "task_id": task_id.strip(),
            "resource_id": norm_paths,
            "allowed_paths": norm_paths,
            "purpose": purpose.strip(),
            "nonce": nonce,
            "issued_by": caller,
            "issued_at": now_iso(),
            "expires_at": expires_at,
            "revoked": False,
            "completed": False,
        }

        with file_lock(self.grants_lock, timeout_sec=5.0):
            # F11: audit BEFORE saving grant state
            self.audit.record(
                caller=caller,
                action="memory.grant_l2",
                resource=",".join(norm_paths),
                sensitivity="L2",
                result="ALLOW",
                reason=f"issued:{auth_id}",
                auth_context={
                    "authorization_id": auth_id,
                    "grantee": grantee,
                    "task_id": task_id.strip(),
                    "purpose": purpose.strip(),
                    "admin_verified": bool(admin_receipt and admin_receipt.authenticated),
                },
            )
            store = self._load_grants()
            store.setdefault("grants", {})[auth_id] = stored_record
            self._save_grants(store)

        # Return raw token once to the administrator; NEVER persisted in plaintext!
        return dict(stored_record, token=raw_token)

    def revoke_l2_grant(
        self,
        caller: str,
        *,
        authorization_id: Optional[str] = None,
        token: Optional[str] = None,
        reason: str = "manual_revoke",
        admin_receipt: Optional[AdminAuthReceipt] = None,
    ) -> Dict[str, Any]:
        """Admin-only: actively revoke an L2 grant by authorization_id or token (F02)."""
        self._require_action(caller, "memory.revoke_l2", str(authorization_id or "by_token"))
        if not authorization_id and not token:
            raise ValidationError("撤销 L2 授权必须提供 authorization_id 或 token。")

        target_sha = sha256_text(token) if token else None
        with file_lock(self.grants_lock, timeout_sec=5.0):
            store = self._load_grants()
            grants = store.get("grants", {})
            matched_id: Optional[str] = None
            for gid, rec in grants.items():
                if authorization_id and gid == authorization_id:
                    matched_id = gid
                    break
                if target_sha and hmac.compare_digest(str(rec.get("token_sha256", "")), target_sha):
                    matched_id = gid
                    break
            if not matched_id:
                raise FileNotFoundError("未找到对应的 L2 授权记录。")

            rec = grants[matched_id]
            self.audit.record(
                caller=caller,
                action="memory.revoke_l2",
                resource=",".join(rec.get("allowed_paths", [])),
                sensitivity="L2",
                result="ALLOW",
                reason=f"revoked:{matched_id}:{reason}",
                auth_context={
                    "authorization_id": matched_id,
                    "grantee": rec.get("caller_id"),
                    "task_id": rec.get("task_id"),
                    "admin_verified": bool(admin_receipt and admin_receipt.authenticated),
                },
            )
            rec["revoked"] = True
            rec["revoked_at"] = now_iso()
            rec["revoke_reason"] = reason
            self._save_grants(store)
            return {
                "authorization_id": matched_id,
                "task_id": rec.get("task_id"),
                "revoked": True,
                "revoked_at": rec["revoked_at"],
            }

    def complete_l2_task(
        self,
        caller: str,
        task_id: str,
        admin_receipt: Optional[AdminAuthReceipt] = None,
    ) -> Dict[str, Any]:
        """Invalidate all L2 grants bound to a completed task_id (F02)."""
        self._require_action(caller, "memory.revoke_l2", f"task:{task_id}")
        if not isinstance(task_id, str) or not task_id.strip():
            raise ValidationError("task_id 不能为空。")
        tid = task_id.strip()
        with file_lock(self.grants_lock, timeout_sec=5.0):
            store = self._load_grants()
            grants = store.get("grants", {})
            invalidated: List[str] = []
            for gid, rec in grants.items():
                if rec.get("task_id") == tid and not rec.get("completed"):
                    rec["completed"] = True
                    rec["completed_at"] = now_iso()
                    invalidated.append(gid)
            self.audit.record(
                caller=caller,
                action="memory.complete_l2_task",
                resource=f"task:{tid}",
                sensitivity="L2",
                result="ALLOW",
                reason=f"invalidated_count={len(invalidated)}",
                auth_context={"task_id": tid, "admin_verified": bool(admin_receipt and admin_receipt.authenticated)},
            )
            self._save_grants(store)
            return {"task_id": tid, "invalidated_grants": invalidated, "count": len(invalidated)}

    def _validate_l2_grant(
        self,
        caller: str,
        rel_path: str,
        task_grant: Optional[str],
        task_id: Optional[str] = None,
    ) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """Verify hashed L2 token bound strictly to caller_id + task_id + resource_id + expiry + active state (F02)."""
        if not task_grant or not isinstance(task_grant, str):
            return False, None
        if not task_id or not isinstance(task_id, str) or not task_id.strip():
            return False, None
        cpol = self._get_caller_policy(caller)
        if cpol.get("cloud_transport", False) or not cpol.get("allow_l2_with_grant", False):
            return False, None

        token_sha = sha256_text(task_grant)
        store = self._load_grants()
        matched: Optional[Dict[str, Any]] = None
        for rec in store.get("grants", {}).values():
            stored_sha = str(rec.get("token_sha256", ""))
            if stored_sha and hmac.compare_digest(stored_sha, token_sha):
                matched = rec
                break
        if not matched:
            return False, None
        if matched.get("revoked") or matched.get("completed"):
            return False, None
        if matched.get("caller_id") != caller:
            return False, None
        if matched.get("task_id") != task_id.strip():
            return False, None
        allowed_fold = {p.casefold() for p in matched.get("allowed_paths", [])}
        if rel_path.casefold() not in allowed_fold:
            return False, None
        try:
            exp = datetime.fromisoformat(str(matched["expires_at"]))
        except (ValueError, KeyError):
            return False, None
        if datetime.now(TZ_SHANGHAI) > exp:
            return False, None
        return True, matched

    def _can_read_doc(
        self,
        caller: str,
        doc: ParsedDoc,
        *,
        task_grant: Optional[str] = None,
        task_id: Optional[str] = None,
    ) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        cpol = self._get_caller_policy(caller)
        lvl = doc.sensitivity
        if lvl == "L3":
            return False, "l3_prohibited", None
        if lvl == "L2":
            if cpol.get("cloud_transport", False):
                return False, "l2_cloud_transport_forbidden", None
            if cpol.get("direct_l2_read", False):
                return True, "admin_l2_allowed", None
            ok, grant_rec = self._validate_l2_grant(caller, doc.rel_path, task_grant, task_id=task_id)
            if ok:
                return True, "explicit_l2_task_grant", grant_rec
            return False, "l2_requires_valid_task_bound_grant", None
        caller_rank = SENSITIVITY_RANK.get(cpol.get("max_level", "L0"), 0)
        doc_rank = SENSITIVITY_RANK.get(lvl, 2)
        if doc_rank <= caller_rank:
            return True, "within_caller_level", None
        return False, f"level_{lvl}_exceeds_caller_max_{cpol.get('max_level')}", None

    def _list_brain_markdown_files(self) -> List[str]:
        rels: List[str] = []
        for p in sorted(self.brain_dir.rglob("*.md")):
            if p.is_file():
                rels.append(p.relative_to(self.brain_dir).as_posix())
        return rels

    def _readable_text(self, doc: ParsedDoc, caller_policy: Dict[str, Any], text: str) -> str:
        is_l2 = doc.sensitivity == "L2"
        restricted_ids = self.restricted_fact_ids if doc.rel_path.casefold() == "facts.md" else frozenset()
        return project_read_text(
            text,
            "L2" if is_l2 else caller_policy.get("max_level", "L0"),
            hide_private_references=not is_l2 and not caller_policy.get("direct_l2_read", False),
            restricted_fact_ids=restricted_ids,
        )

    def _readable_frontmatter(self, doc: ParsedDoc, caller_policy: Dict[str, Any]) -> Dict[str, Any]:
        fields: Dict[str, Any] = {}
        for name, value in doc.frontmatter.items():
            if self._readable_text(doc, caller_policy, name) != name:
                continue
            if isinstance(value, str):
                value = self._readable_text(doc, caller_policy, value)
            elif isinstance(value, list):
                value = [part for item in value if (part := self._readable_text(doc, caller_policy, item))]
            fields[name] = value
        return fields

    def list_authorized_docs(
        self,
        caller: str,
        *,
        task_grant: Optional[str] = None,
        task_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Silent read-only enumeration of authorized docs (eliminates spurious L2 DENY audit noise — F15)."""
        cpol = self._require_action(caller, "memory.get", "brain/*(list)")
        items: List[Dict[str, Any]] = []
        for rel in self._list_brain_markdown_files():
            doc = load_markdown_doc(self.brain_dir, rel)
            allowed, _, _ = self._can_read_doc(caller, doc, task_grant=task_grant, task_id=task_id)
            if not allowed:
                continue
            if detect_l3_secrets(doc.raw_text):
                continue
            items.append(
                {
                    "path": doc.rel_path,
                    "title": self._readable_frontmatter(doc, cpol).get("title") or doc.rel_path,
                    "sensitivity": doc.sensitivity,
                    "version": doc.version,
                }
            )
        self.audit.record(
            caller=caller,
            action="memory.list",
            resource="brain/*(authorized_only)",
            sensitivity=self._get_caller_policy(caller).get("max_level", "L0"),
            result="ALLOW",
            reason=f"visible_count={len(items)}",
        )
        return items

    # ------------------------------------------------------------------
    # 1. memory.get (F01 uniform denial + F02 task_id)
    # ------------------------------------------------------------------
    def memory_get(
        self,
        caller: str,
        path: str,
        task_grant: Optional[str] = None,
        task_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        cpol = self._require_action(caller, "memory.get", str(path))
        try:
            doc = load_markdown_doc(self.brain_dir, path)
        except PathViolationError:
            self.audit.record(caller=caller, action="memory.get", resource=str(path), result="DENY", reason="PathViolationError")
            raise
        except FileNotFoundError:
            self.audit.record(caller=caller, action="memory.get", resource=str(path), result="DENY", reason="not_found_or_denied")
            raise AccessDeniedError(UNIFORM_ACCESS_DENIED)

        allowed, reason, grant_rec = self._can_read_doc(caller, doc, task_grant=task_grant, task_id=task_id)
        if not allowed:
            self.audit.record(
                caller=caller,
                action="memory.get",
                resource=doc.rel_path,
                sensitivity=doc.sensitivity,
                result="DENY",
                reason=reason,
                auth_context={"task_id": task_id} if task_id else None,
            )
            # F01: uniform denial message that does NOT leak existence or sensitivity metadata
            raise AccessDeniedError(UNIFORM_ACCESS_DENIED)

        if detect_l3_secrets(doc.raw_text):
            self.audit.record(caller=caller, action="memory.get", resource=doc.rel_path, sensitivity="L3", result="DENY", reason="l3_detected_in_source")
            raise SecretViolationError("检测到疑似 L3 凭据特征，网关已阻断读取。")

        safe_body = self._readable_text(doc, cpol, doc.body)

        auth_ctx: Dict[str, Any] = {}
        if grant_rec:
            auth_ctx = {"authorization_id": grant_rec["authorization_id"], "task_id": grant_rec["task_id"]}

        self.audit.record(
            caller=caller,
            action="memory.get",
            resource=doc.rel_path,
            sensitivity=doc.sensitivity,
            result="ALLOW",
            reason=reason,
            auth_context=auth_ctx or None,
            extra={"version": doc.version, "sha256": doc.sha256[:12]},
        )
        return {
            "path": doc.rel_path,
            "sensitivity": doc.sensitivity,
            "version": doc.version,
            "sha256": doc.sha256,
            "frontmatter": self._readable_frontmatter(doc, cpol),
            "content": safe_body.strip(),
        }

    # ------------------------------------------------------------------
    # 2. memory.search (F02 task_id)
    # ------------------------------------------------------------------
    def memory_search(
        self,
        caller: str,
        query: str,
        max_results: int = 10,
        task_grant: Optional[str] = None,
        task_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        cpol = self._require_action(caller, "memory.search", f"query_len:{len(str(query))}")
        if not isinstance(query, str) or not query.strip():
            raise ValidationError("搜索关键词不能为空。")
        q = query.strip()
        try:
            req_max = int(max_results)
        except (TypeError, ValueError) as exc:
            raise ValidationError("max_results 必须为整数。") from exc
        cap = min(max(1, req_max), int(self.policy["limits"]["max_search_results"]))
        terms = [t.lower() for t in re.split(r"\s+", q) if t]

        hits: List[Dict[str, Any]] = []
        skipped_unauthorized = 0

        for rel in self._list_brain_markdown_files():
            doc = load_markdown_doc(self.brain_dir, rel)
            allowed, _, _ = self._can_read_doc(caller, doc, task_grant=task_grant, task_id=task_id)
            if not allowed:
                skipped_unauthorized += 1
                continue
            if detect_l3_secrets(doc.raw_text):
                skipped_unauthorized += 1
                continue
            body = self._readable_text(doc, cpol, doc.body)
            for idx, safe_line in enumerate(body.splitlines(), start=1):
                low = safe_line.lower()
                score = sum(1 for t in terms if t in low)
                if q.lower() in low:
                    score += 2
                if score > 0:
                    hits.append(
                        {
                            "path": doc.rel_path,
                            "sensitivity": doc.sensitivity,
                            "version": doc.version,
                            "line": idx,
                            "score": score,
                            "snippet": safe_line.strip()[:220],
                        }
                    )

        hits.sort(key=lambda x: (-x["score"], x["path"], x["line"]))
        hits = hits[:cap]

        self.audit.record(
            caller=caller,
            action="memory.search",
            resource="brain/*(authorized_only)",
            sensitivity=cpol.get("max_level", "L0"),
            result="ALLOW",
            reason=f"hits={len(hits)}",
            auth_context={"task_id": task_id} if task_id else None,
            extra={"skipped_unauthorized_files": skipped_unauthorized},
        )
        return {
            "query": q,
            "caller": caller,
            "total_hits": len(hits),
            "results": hits,
        }

    # ------------------------------------------------------------------
    # 3. memory.context (F02 task_id)
    # ------------------------------------------------------------------
    def memory_context(
        self,
        caller: str,
        task_description: str,
        task_type: str = "general",
        max_chars: int = 3200,
        task_grant: Optional[str] = None,
        task_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        cpol = self._require_action(caller, "memory.context", f"task_type:{task_type}")
        if not isinstance(task_description, str) or not task_description.strip():
            raise ValidationError("task_description 不能为空。")
        try:
            req_chars = int(max_chars)
        except (TypeError, ValueError) as exc:
            raise ValidationError("max_chars 必须为整数。") from exc

        hard_char_limit = int(self.policy["limits"]["max_context_chars"])
        hard_file_limit = int(self.policy["limits"]["max_context_files"])
        budget = min(max(400, req_chars), hard_char_limit)

        task_lower = task_description.lower()
        candidates: List[str] = ["AGENTS.md"]

        if task_type in ("writing", "general") or any(k in task_lower for k in ("沟通", "协作", "表达", "风格", "底线", "人格")):
            candidates.append("voice.md")
        if task_type in ("general", "product", "decision") or any(k in task_lower for k in ("兴趣", "学习", "动力", "偏好")):
            candidates.append("taste.md")
        if task_type in ("career", "product", "decision", "general") or any(k in task_lower for k in ("目标", "职业", "愿景", "收入", "储蓄", "资产", "能力", "ai", "商业")):
            candidates.extend(["me.md", "facts.md"])
        if task_type in ("decision", "career", "product") or any(k in task_lower for k in ("决策", "止损", "规划", "架构")):
            candidates.append("decisions.md")
        if task_type == "career" or any(k in task_lower for k in ("技能", "能力", "整合")):
            candidates.append("skills/README.md")
        if any(k in task_lower for k in ("项目", "knowledge os", "oneself", "workbench")):
            candidates.append("projects/README.md")
        if task_type == "finance_review" or any(k in task_lower for k in ("财务", "消费", "借贷", "信用卡", "网贷")):
            candidates.append(self.finance_review_document)

        deduped: List[str] = []
        for c in candidates:
            if c not in deduped and (self.brain_dir / c).is_file():
                deduped.append(c)

        included: List[Dict[str, Any]] = []
        excluded: List[Dict[str, str]] = []
        chunks: List[str] = []
        used_chars = 0
        unauthorized_skipped = 0

        # Wave A1: Check authorization FIRST; unauthorized files are silently omitted
        # and NEVER placed in excluded_files (prevents L2 existence/path/metadata leakage).
        authorized_docs: List[ParsedDoc] = []
        for rel in deduped:
            doc = load_markdown_doc(self.brain_dir, rel)
            allowed, _, _ = self._can_read_doc(caller, doc, task_grant=task_grant, task_id=task_id)
            if not allowed or detect_l3_secrets(doc.raw_text):
                unauthorized_skipped += 1
                continue
            authorized_docs.append(doc)

        for doc in authorized_docs:
            if len(included) >= hard_file_limit:
                excluded.append({"path": doc.rel_path, "reason": "max_context_files_budget"})
                continue
            body = self._readable_text(doc, cpol, doc.body).strip()
            header = f"### [{doc.rel_path} | {doc.sensitivity} | v{doc.version}]\n"
            remaining = budget - used_chars
            if remaining < len(header) + 120:
                excluded.append({"path": doc.rel_path, "reason": "char_budget_exhausted"})
                continue
            snippet = body[: max(0, remaining - len(header) - 20)]
            if len(snippet) < len(body):
                snippet = snippet.rstrip() + "\n...(已按最小上下文预算裁剪)"
            block = header + snippet + "\n"
            chunks.append(block)
            used_chars += len(block)
            included.append(
                {
                    "path": doc.rel_path,
                    "sensitivity": doc.sensitivity,
                    "version": doc.version,
                    "sha256": doc.sha256,
                    "chars": len(block),
                }
            )

        context_text = "\n".join(chunks).strip()
        self.audit.record(
            caller=caller,
            action="memory.context",
            resource=",".join(x["path"] for x in included) or "none",
            sensitivity=max((x["sensitivity"] for x in included), key=lambda s: SENSITIVITY_RANK[s], default="L0"),
            result="ALLOW",
            reason=f"included={len(included)},budget_excluded={len(excluded)}",
            auth_context={"task_id": task_id} if task_id else None,
            extra={"chars": len(context_text), "task_type": task_type, "unauthorized_skipped": unauthorized_skipped},
        )
        return {
            "caller": caller,
            "task_type": task_type,
            "max_chars": budget,
            "actual_chars": len(context_text),
            "included_files": included,
            "excluded_files": excluded,
            "context": context_text,
        }

    # ------------------------------------------------------------------
    # 4. memory.propose (F01 + F03 + F08 + F13 + F14 + F15)
    # ------------------------------------------------------------------
    def memory_propose(
        self,
        caller: str,
        target_path: str,
        operation: str,
        content: str,
        summary: str,
        rationale: str,
        classification: str = "unconfirmed_item",
        sensitivity: str = "L1",
        find_text: Optional[str] = None,
        source: Optional[str] = None,
        task_grant: Optional[str] = None,
        task_id: Optional[str] = None,
        ttl_days: int = DEFAULT_PROPOSAL_TTL_DAYS,
    ) -> Dict[str, Any]:
        self._require_action(caller, "memory.propose", str(target_path))

        if operation not in ("append_section", "replace_text"):
            raise ValidationError(f"不支持的更新操作类型：{operation}")
        if classification not in ("confirmed_fact", "user_goal", "inference", "unconfirmed_item"):
            raise ValidationError(f"非法信息分类：{classification}")
        sens = str(sensitivity).upper()
        if sens == "L3":
            self.audit.record(caller=caller, action="memory.propose", resource=str(target_path), sensitivity="L3", result="DENY", reason="l3_prohibited")
            raise SecretViolationError("L3 级凭据/密码永不得写入记忆库。")
        if sens not in ("L0", "L1", "L2"):
            raise ValidationError(f"非法权限级别：{sensitivity}")

        # F14: Reject empty or heading-only content & require traceable source
        if not isinstance(content, str) or not _has_meaningful_body(content):
            raise ValidationError("更新建议正文不能为空或仅包含标题/空白。")
        if not isinstance(summary, str) or not summary.strip():
            raise ValidationError("summary 不能为空。")
        if not isinstance(rationale, str) or not rationale.strip():
            raise ValidationError("rationale 不能为空。")
        resolved_source = (source or f"proposal:{caller}:{today_str()}").strip()
        if not resolved_source:
            raise ValidationError("source 不能为空，必须可追溯。")

        # L3 secret scan on proposal payload
        l3_hits = detect_l3_secrets(f"{summary}\n{rationale}\n{content}\n{find_text or ''}")
        if l3_hits:
            self.audit.record(
                caller=caller,
                action="memory.propose",
                resource=str(target_path),
                sensitivity="L3",
                result="DENY",
                reason=f"l3_secret_detected:{','.join(l3_hits)}",
            )
            raise SecretViolationError(f"更新建议包含禁止入库的 L3 敏感特征（{', '.join(l3_hits)}），已拦截。")

        # Strict path validation + F08 Windows case-insensitive proposed/ guard
        try:
            doc = load_markdown_doc(self.brain_dir, target_path)
        except PathViolationError:
            self.audit.record(caller=caller, action="memory.propose", resource=str(target_path), result="DENY", reason="PathViolationError")
            raise
        except FileNotFoundError:
            self.audit.record(caller=caller, action="memory.propose", resource=str(target_path), result="DENY", reason="not_found_or_denied")
            # F01: uniform error identical to unauthorized L2 target!
            raise AccessDeniedError(UNIFORM_ACCESS_DENIED)

        if is_protected_subpath(doc.rel_path, "proposed"):
            self.audit.record(caller=caller, action="memory.propose", resource=doc.rel_path, result="DENY", reason="protected_proposed_dir")
            raise PathViolationError("禁止以 proposed/ 目录作为核心记忆更新目标。")

        # F01 CRITICAL FIX: Enforce full target read authorization BEFORE inspecting body, find_text, version, or SHA-256!
        allowed, reason, _ = self._can_read_doc(caller, doc, task_grant=task_grant, task_id=task_id)
        if not allowed:
            self.audit.record(
                caller=caller,
                action="memory.propose",
                resource=doc.rel_path,
                sensitivity=doc.sensitivity,
                result="DENY",
                reason=reason,
                auth_context={"task_id": task_id} if task_id else None,
            )
            raise AccessDeniedError(UNIFORM_ACCESS_DENIED)

        # Prevent cloud callers from targeting L2 even indirectly
        cpol = self._get_caller_policy(caller)
        if (doc.sensitivity == "L2" or sens == "L2") and caller != "admin" and cpol.get("cloud_transport", False):
            self.audit.record(caller=caller, action="memory.propose", resource=doc.rel_path, sensitivity="L2", result="DENY", reason="cloud_caller_cannot_target_l2")
            raise AccessDeniedError(UNIFORM_ACCESS_DENIED)

        # F15: PII precheck classification
        pii_warnings = detect_pii_warnings(f"{summary}\n{content}")
        effective_sens = max(sens, doc.sensitivity, key=lambda s: SENSITIVITY_RANK[s])
        if pii_warnings and effective_sens == "L0":
            raise ValidationError(f"检测到个人敏感身份信息（{', '.join(pii_warnings)}），禁止归类为 L0，请提升敏感级别至 L1/L2 或脱敏后提交。")

        if operation == "replace_text":
            if not find_text or find_text not in doc.body:
                raise ValidationError("replace_text 操作要求提供在目标正文中精确存在的 find_text。")

        # Precheck warnings: duplicate, pending conflict, and PII tags
        warnings: List[str] = list(pii_warnings)
        norm_content = re.sub(r"\s+", " ", content.strip())
        if norm_content in re.sub(r"\s+", " ", doc.body):
            warnings.append("duplicate_in_target_file")
        for existing in self._load_all_proposals():
            if existing.get("status") == "pending" and existing.get("target_path").casefold() == doc.rel_path.casefold():
                ex_norm = re.sub(r"\s+", " ", str(existing.get("content", "")).strip())
                if ex_norm == norm_content:
                    warnings.append(f"duplicate_pending_proposal:{existing['proposal_id']}")
                elif operation == "replace_text" and existing.get("find_text") == find_text:
                    warnings.append(f"conflict_pending_replace:{existing['proposal_id']}")

        now_dt = datetime.now(TZ_SHANGHAI)
        created_at = now_dt.isoformat(timespec="seconds")
        expires_at = (now_dt + timedelta(days=max(1, min(int(ttl_days), 30)))).isoformat(timespec="seconds")
        proposal_id = f"prop-{now_dt.strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}"

        proposal: Dict[str, Any] = {
            "proposal_id": proposal_id,
            "target_path": doc.rel_path,
            "operation": operation,
            "expected_version": doc.version,
            "expected_sha256": doc.sha256,
            "classification": classification,
            "sensitivity": effective_sens,
            "summary": summary.strip(),
            "rationale": rationale.strip(),
            "source": resolved_source,
            "content": content.strip(),
            "find_text": find_text,
            "proposed_by": caller,
            "requires_fact_verification": classification == "confirmed_fact" and caller != "admin",
            "created_at": created_at,
            "expires_at": expires_at,
            "status": "pending",
            "precheck_warnings": warnings,
            "review": None,
        }
        proposal["proposal_sha256"] = compute_proposal_sha256(proposal)

        prop_file = self.proposed_dir / f"{proposal_id}.proposal.json"
        atomic_write_utf8(prop_file, json.dumps(proposal, ensure_ascii=False, indent=2))

        self.audit.record(
            caller=caller,
            action="memory.propose",
            resource=doc.rel_path,
            sensitivity=effective_sens,
            result="ALLOW",
            reason=f"proposal_created:{proposal_id}",
            extra={"operation": operation, "proposal_sha256": proposal["proposal_sha256"][:12], "warnings": warnings},
        )
        # F13: Return ONLY relative path (never expose absolute host filesystem path!)
        return {
            "proposal_id": proposal_id,
            "proposal_rel_path": f"proposed/{proposal_id}.proposal.json",
            "proposal_sha256": proposal["proposal_sha256"],
            "target_path": doc.rel_path,
            "status": "pending",
            "expires_at": expires_at,
            "expected_version": doc.version,
            "expected_sha256": doc.sha256,
            "requires_fact_verification": proposal["requires_fact_verification"],
            "precheck_warnings": warnings,
        }

    # ------------------------------------------------------------------
    # 5. memory.review (F03 displays proposal_sha256 & integrity check)
    # ------------------------------------------------------------------
    def _load_all_proposals(self) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        for p in sorted(self.proposed_dir.glob("*.proposal.json")):
            try:
                items.append(json.loads(p.read_text(encoding="utf-8")))
            except Exception:
                continue
        return items

    def memory_review(self, caller: str, status_filter: str = "pending") -> Dict[str, Any]:
        cpol = self._require_action(caller, "memory.review", f"status:{status_filter}")
        max_rank = SENSITIVITY_RANK.get(cpol.get("max_level", "L0"), 0)
        visible: List[Dict[str, Any]] = []
        for item in self._load_all_proposals():
            if status_filter != "all" and item.get("status") != status_filter:
                continue
            item_rank = SENSITIVITY_RANK.get(str(item.get("sensitivity", "L2")), 2)
            if item_rank > max_rank and not cpol.get("direct_l2_read", False):
                continue
            recomputed = compute_proposal_sha256(item)
            enriched = dict(item)
            enriched["integrity_ok"] = bool(
                item.get("proposal_sha256") and hmac.compare_digest(str(item["proposal_sha256"]), recomputed)
            )
            enriched["recomputed_proposal_sha256"] = recomputed
            visible.append(enriched)

        self.audit.record(
            caller=caller,
            action="memory.review",
            resource="brain/proposed/*",
            sensitivity=cpol.get("max_level", "L0"),
            result="ALLOW",
            reason=f"count={len(visible)}",
        )
        return {
            "caller": caller,
            "status_filter": status_filter,
            "count": len(visible),
            "proposals": visible,
        }

    # ------------------------------------------------------------------
    # 6. memory.approve (F03 + F04 + F11)
    # ------------------------------------------------------------------
    def memory_approve(
        self,
        caller: str,
        proposal_id: str,
        decision: str,
        note: str = "",
        reviewer: str = "user",
        confirm_fact: bool = True,
        expected_proposal_sha256: Optional[str] = None,
        admin_receipt: Optional[AdminAuthReceipt] = None,
    ) -> Dict[str, Any]:
        self._require_action(caller, "memory.approve", f"proposal:{proposal_id}")
        if decision not in ("approve", "reject"):
            raise ValidationError("decision 仅支持 approve 或 reject。")

        if not isinstance(proposal_id, str) or not re.match(r"^[A-Za-z0-9_\-]+$", proposal_id):
            raise PathViolationError("非法 proposal_id 格式。")
        prop_file = (self.proposed_dir / f"{proposal_id}.proposal.json").resolve()
        prop_file.relative_to(self.proposed_dir.resolve())

        # F04: Per-proposal lock (no unnecessary global lock across different proposals!)
        prop_lock = self.locks_dir / f"proposal_{proposal_id}.lock"
        with file_lock(prop_lock, timeout_sec=10.0):
            if not prop_file.is_file():
                raise FileNotFoundError(f"未找到更新建议：{proposal_id}")

            proposal = json.loads(prop_file.read_text(encoding="utf-8"))
            if proposal.get("status") != "pending":
                raise ConflictError(f"更新建议当前状态为 {proposal.get('status')}，不可重复审批。")

            # F03: Verify proposal content integrity SHA-256!
            stored_prop_sha = str(proposal.get("proposal_sha256", ""))
            recomputed_prop_sha = compute_proposal_sha256(proposal)
            if not stored_prop_sha or not hmac.compare_digest(stored_prop_sha, recomputed_prop_sha):
                proposal["status"] = "invalidated"
                proposal["review"] = {
                    "decision": decision,
                    "reviewer": reviewer,
                    "note": "提案内容哈希校验失败（疑似审阅后被篡改），已自动作废。",
                    "reviewed_at": now_iso(),
                    "proposal_sha256": recomputed_prop_sha,
                    "applied_sha256": None,
                    "new_version": None,
                }
                self.audit.record(
                    caller=caller,
                    action="memory.approve",
                    resource=str(proposal.get("target_path", proposal_id)),
                    sensitivity=str(proposal.get("sensitivity", "L2")),
                    result="DENY",
                    reason=f"proposal_tampered:{proposal_id}",
                )
                atomic_write_utf8(prop_file, json.dumps(proposal, ensure_ascii=False, indent=2))
                raise ValidationError("提案内容哈希校验失败，疑似已被篡改，已自动作废并拒绝审批。")

            if expected_proposal_sha256 is not None:
                if not hmac.compare_digest(str(expected_proposal_sha256).strip(), recomputed_prop_sha):
                    self.audit.record(
                        caller=caller,
                        action="memory.approve",
                        resource=str(proposal.get("target_path", proposal_id)),
                        sensitivity=str(proposal.get("sensitivity", "L2")),
                        result="DENY",
                        reason=f"expected_proposal_sha256_mismatch:{proposal_id}",
                    )
                    raise ValidationError("审批传入的 proposal_sha256 与当前提案内容不一致，拒绝审批。")

            # F03: Verify proposal expiration!
            exp_str = proposal.get("expires_at")
            if not exp_str:
                raise ValidationError("提案缺少 expires_at 有效期字段，拒绝审批。")
            try:
                exp_dt = datetime.fromisoformat(str(exp_str))
            except ValueError as exc:
                raise ValidationError("提案 expires_at 格式非法，拒绝审批。") from exc
            if datetime.now(TZ_SHANGHAI) > exp_dt:
                proposal["status"] = "expired"
                proposal["review"] = {
                    "decision": decision,
                    "reviewer": reviewer,
                    "note": "提案已超过有效期，自动失效。",
                    "reviewed_at": now_iso(),
                    "proposal_sha256": recomputed_prop_sha,
                    "applied_sha256": None,
                    "new_version": None,
                }
                self.audit.record(
                    caller=caller,
                    action="memory.approve",
                    resource=str(proposal.get("target_path", proposal_id)),
                    sensitivity=str(proposal.get("sensitivity", "L2")),
                    result="DENY",
                    reason=f"proposal_expired:{proposal_id}",
                )
                atomic_write_utf8(prop_file, json.dumps(proposal, ensure_ascii=False, indent=2))
                raise ValidationError(f"提案 {proposal_id} 已过期（expires_at={exp_str}），禁止审批。")

            auth_ctx = {
                "proposal_id": proposal_id,
                "proposal_sha256": recomputed_prop_sha,
                "reviewer": reviewer,
                "admin_verified": bool(admin_receipt and admin_receipt.authenticated),
            }

            if decision == "reject":
                # F11: audit BEFORE updating proposal status
                self.audit.record(
                    caller=caller,
                    action="memory.approve",
                    resource=proposal["target_path"],
                    sensitivity=proposal["sensitivity"],
                    result="ALLOW",
                    reason=f"rejected:{proposal_id}",
                    auth_context=auth_ctx,
                )
                proposal["status"] = "rejected"
                proposal["review"] = {
                    "decision": "reject",
                    "reviewer": reviewer,
                    "note": note,
                    "reviewed_at": now_iso(),
                    "proposal_sha256": recomputed_prop_sha,
                    "applied_sha256": None,
                    "new_version": None,
                }
                atomic_write_utf8(prop_file, json.dumps(proposal, ensure_ascii=False, indent=2))
                return {
                    "proposal_id": proposal_id,
                    "proposal_sha256": recomputed_prop_sha,
                    "decision": "reject",
                    "status": "rejected",
                    "target_path": proposal["target_path"],
                    "core_file_modified": False,
                }

            # decision == "approve"
            if proposal.get("requires_fact_verification") and not confirm_fact:
                raise ValidationError("该提案被标记为已确认事实，审批时必须显式确认事实无误（confirm_fact=True）。")

            if not _has_meaningful_body(str(proposal.get("content", ""))):
                raise ValidationError("提案正文为空或仅包含标题，拒绝写入。")

            l3_hits = detect_l3_secrets(proposal.get("content", ""))
            if l3_hits:
                raise SecretViolationError(f"审批复检发现 L3 敏感特征（{', '.join(l3_hits)}），已拒绝写入。")

            # F04: Acquire per-target lock to serialize concurrent writes to the same memory file
            target_lock_key = sha256_text(str(proposal["target_path"]).casefold())[:16]
            target_lock = self.locks_dir / f"target_{target_lock_key}.lock"
            with file_lock(target_lock, timeout_sec=10.0):
                doc = load_markdown_doc(self.brain_dir, proposal["target_path"])

                if doc.version != proposal["expected_version"] or doc.sha256 != proposal["expected_sha256"]:
                    self.audit.record(
                        caller=caller,
                        action="memory.approve",
                        resource=doc.rel_path,
                        sensitivity=doc.sensitivity,
                        result="DENY",
                        reason=f"version_conflict:{proposal_id}",
                        auth_context=auth_ctx,
                        before_sha256=doc.sha256,
                    )
                    proposal["status"] = "conflict"
                    proposal["review"] = {
                        "decision": "approve",
                        "reviewer": reviewer,
                        "note": f"版本冲突：期望 v{proposal['expected_version']}({proposal['expected_sha256'][:10]})，实际 v{doc.version}({doc.sha256[:10]})",
                        "reviewed_at": now_iso(),
                        "proposal_sha256": recomputed_prop_sha,
                        "applied_sha256": None,
                        "new_version": None,
                    }
                    atomic_write_utf8(prop_file, json.dumps(proposal, ensure_ascii=False, indent=2))
                    raise ConflictError(
                        f"检测到并发修改或版本冲突：目标文件 {doc.rel_path} 当前为 v{doc.version}，提案基线为 v{proposal['expected_version']}，已阻止静默覆盖。"
                    )

                new_body = doc.body
                op = proposal["operation"]
                if op == "append_section":
                    tag_map = {
                        "confirmed_fact": "已确认事实",
                        "user_goal": "用户目标",
                        "inference": "个人推断",
                        "unconfirmed_item": "待确认事项",
                    }
                    tag = tag_map.get(proposal["classification"], "待确认事项")
                    src_note = proposal.get("source", f"proposal:{proposal.get('proposed_by')}")
                    addition = (
                        f"\n\n<!-- approved_proposal: {proposal_id} | {tag} | source={src_note} | {today_str()} -->\n"
                        f"{proposal['content'].strip()}\n"
                    )
                    new_body = new_body.rstrip() + addition
                elif op == "replace_text":
                    ft = proposal.get("find_text") or ""
                    if ft not in new_body:
                        raise ConflictError("目标文本在正文中已不存在，拒绝静默覆盖。")
                    new_body = new_body.replace(ft, proposal["content"], 1)

                new_fm = dict(doc.frontmatter)
                new_version = doc.version + 1
                new_fm["version"] = new_version
                new_fm["updated_at"] = today_str()
                if not new_fm.get("source"):
                    new_fm["source"] = proposal.get("source", "user-approved")
                if proposal["classification"] == "confirmed_fact":
                    new_fm["confirmed_at"] = today_str()

                rendered = serialize_frontmatter(new_fm, new_body)
                if detect_l3_secrets(rendered):
                    raise SecretViolationError("合并后的文档包含 L3 特征，已回滚阻断。")

                rendered_sha = sha256_text(rendered)

                # F11 CRITICAL ORDERING: Write PRE_COMMIT audit log BEFORE touching core memory file!
                # If audit log is unwritable or fails, this raises AuditFailureError and core file remains 100% untouched.
                self.audit.record(
                    caller=caller,
                    action="memory.approve.pre_commit",
                    resource=doc.rel_path,
                    sensitivity=doc.sensitivity,
                    result="ALLOW",
                    reason=f"pre_commit:{proposal_id}",
                    auth_context=auth_ctx,
                    before_sha256=doc.sha256,
                    after_sha256=rendered_sha,
                    extra={"new_version": new_version},
                )

                new_sha = atomic_write_utf8(doc.abs_path, rendered)

                proposal["status"] = "approved"
                proposal["review"] = {
                    "decision": "approve",
                    "reviewer": reviewer,
                    "note": note,
                    "reviewed_at": now_iso(),
                    "proposal_sha256": recomputed_prop_sha,
                    "applied_sha256": new_sha,
                    "new_version": new_version,
                }
                atomic_write_utf8(prop_file, json.dumps(proposal, ensure_ascii=False, indent=2))

                self.audit.record(
                    caller=caller,
                    action="memory.approve",
                    resource=doc.rel_path,
                    sensitivity=doc.sensitivity,
                    result="ALLOW",
                    reason=f"approved_and_applied:{proposal_id}",
                    auth_context=auth_ctx,
                    before_sha256=doc.sha256,
                    after_sha256=new_sha,
                    extra={"new_version": new_version},
                )
                return {
                    "proposal_id": proposal_id,
                    "proposal_sha256": recomputed_prop_sha,
                    "decision": "approve",
                    "status": "approved",
                    "target_path": doc.rel_path,
                    "core_file_modified": True,
                    "new_version": new_version,
                    "applied_sha256": new_sha,
                }

    # ------------------------------------------------------------------
    # Controlled ChatGPT context pack (strictly L0/L1, zero L2/L3)
    # ------------------------------------------------------------------
    def generate_chatgpt_context_pack(
        self,
        task_description: str,
        task_type: str = "general",
        max_chars: int = 2400,
    ) -> Dict[str, Any]:
        ctx = self.memory_context(
            caller="chatgpt",
            task_description=task_description,
            task_type=task_type,
            max_chars=max_chars,
            task_grant=None,
            task_id=None,
        )
        prompt_block = (
            "【Personal AI Brain V1.1 受控上下文片段｜仅含授权 L0/L1，不含 L2/L3】\n"
            "规则：请严格区分已确认事实、用户目标、个人推断与待确认事项；不要擅自推断未确认口径；如需更新记忆请输出结构化更新建议供本机审批。\n\n"
            + ctx["context"]
        )
        return {
            "caller": "chatgpt",
            "cloud_safe": True,
            "contains_l2": False,
            "included_files": ctx["included_files"],
            "excluded_files": ctx["excluded_files"],
            "prompt_block": prompt_block,
        }
