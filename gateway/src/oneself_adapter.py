"""V1.1 Hardened ONESELF / Multi-Model Workbench isolated Memory Gateway adapter (fixes F02 & F05).

Security invariants:
1. Empty or invalid allowed_levels ALWAYS fails closed (AccessDeniedError).
2. L2 contexts are NEVER cached and ALWAYS validated live against task-bound grants.
3. L0/L1 cache keys bind caller_id, task_id, allowed_levels, task_type, and request_key,
   AND verify live disk SHA-256 of every evidence_ref before serving cached entries so
   v1 -> v2 updates immediately invalidate stale caches.
4. Different tasks cannot share sensitive cache entries.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from engine import MemoryGateway
from security import AccessDeniedError, ValidationError, now_iso, resolve_brain_path, sha256_file


VALID_LEVELS = frozenset({"L0", "L1", "L2"})


@dataclass
class TaskAuthorizationScope:
    task_id: str
    role: str
    allowed_levels: List[str]
    allow_propose: bool = False
    task_grant: Optional[str] = None
    max_chars: int = 3200


class OneselfMemoryAdapter:
    """Hardened bridge for ONESELF / Multi-Model Workbench tasks."""

    def __init__(self, brain_root: Path, caller: str = "oneself") -> None:
        self.brain_root = Path(brain_root).resolve()
        self.gateway = MemoryGateway(self.brain_root)
        self.caller = caller
        self._idempotency_cache: Dict[str, Dict[str, Any]] = {}

    @staticmethod
    def _fingerprint(payload: Dict[str, Any]) -> str:
        canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _evidence_still_fresh(self, evidence_refs: List[Dict[str, Any]]) -> bool:
        """Verify every cached evidence file still has the exact same SHA-256 on disk (F05)."""
        for ref in evidence_refs:
            try:
                abs_p, _ = resolve_brain_path(self.gateway.brain_dir, ref["path"], must_exist=True, require_md=True)
                if sha256_file(abs_p) != ref["sha256"]:
                    return False
            except Exception:
                return False
        return True

    def build_task_context(
        self,
        *,
        request_key: str,
        scope: TaskAuthorizationScope,
        objective: str,
        task_type: str = "general",
    ) -> Dict[str, Any]:
        """Fetch minimal, scope-bound context with fail-closed level checks, live L2 validation, and version-aware cache."""
        if not request_key or not scope.task_id:
            raise ValidationError("ONESELF 调用必须提供非空的 request_key 与 task_id。")

        # F05: Strict fail-closed validation on allowed_levels (empty or unknown level -> DENY!)
        if not scope.allowed_levels or not isinstance(scope.allowed_levels, list):
            raise AccessDeniedError("allowed_levels 不能为空，已按 Fail-Closed 拒绝访问。")
        levels = {str(lvl).strip().upper() for lvl in scope.allowed_levels}
        if not levels or not levels.issubset(VALID_LEVELS):
            raise AccessDeniedError("allowed_levels 包含非法权限级别，已拒绝访问。")

        sorted_levels = sorted(levels)
        effective_caller = "readonly_l0" if levels == {"L0"} else self.caller
        l2_requested = "L2" in levels
        grant = scope.task_grant if l2_requested else None

        req_payload = {
            "caller_id": effective_caller,
            "task_id": scope.task_id,
            "role": scope.role,
            "allowed_levels": sorted_levels,
            "objective": objective,
            "task_type": task_type,
            "max_chars": scope.max_chars,
            "l2_grant_present": bool(grant),
        }
        fp = self._fingerprint(req_payload)
        ns_key = f"{effective_caller}:{scope.task_id}:{','.join(sorted_levels)}:{request_key}"

        # F05: NEVER serve L2 contexts from cache (always enforce live grant + revocation checks!)
        if not l2_requested and ns_key in self._idempotency_cache:
            cached = self._idempotency_cache[ns_key]
            if cached["request_fingerprint"] != fp:
                raise ValidationError("REQUEST_KEY_CONFLICT: 相同 request_key 对应不同请求指纹。")
            # Verify underlying memory files have not changed on disk (v1 -> v2 invalidates cache!)
            if self._evidence_still_fresh(cached["evidence_refs"]):
                return dict(cached, reused=True)
            # Stale cache invalidated automatically
            del self._idempotency_cache[ns_key]

        ctx = self.gateway.memory_context(
            caller=effective_caller,
            task_description=objective,
            task_type=task_type,
            max_chars=scope.max_chars,
            task_grant=grant,
            task_id=scope.task_id,
        )

        # Defense in depth: ensure no file above declared allowed_levels is ever returned
        for f in ctx["included_files"]:
            if f["sensitivity"] not in levels:
                raise AccessDeniedError(f"检测到越级敏感文件 {f['sensitivity']}，已阻断返回。")

        evidence_refs = [
            {
                "evidence_id": f"brain:{f['path']}@v{f['version']}",
                "path": f["path"],
                "sensitivity": f["sensitivity"],
                "version": f["version"],
                "sha256": f["sha256"],
            }
            for f in ctx["included_files"]
        ]

        contains_l2 = any(e["sensitivity"] == "L2" for e in evidence_refs)

        envelope = {
            "adapter": "oneself-memory-adapter/1.1",
            "timestamp": now_iso(),
            "task_id": scope.task_id,
            "role": scope.role,
            "request_key": request_key,
            "request_fingerprint": fp,
            "reused": False,
            "authorization_scope": {
                "effective_caller": effective_caller,
                "allowed_levels": sorted_levels,
                "allow_propose": scope.allow_propose,
                "l2_grant_supplied": bool(grant),
            },
            "evidence_refs": evidence_refs,
            "excluded_files": ctx["excluded_files"],
            "actual_chars": ctx["actual_chars"],
            "context": ctx["context"],
        }
        # Only cache non-L2 contexts
        if not l2_requested and not contains_l2:
            self._idempotency_cache[ns_key] = envelope
        return envelope

    def submit_task_proposal(
        self,
        *,
        scope: TaskAuthorizationScope,
        target_path: str,
        operation: str,
        content: str,
        summary: str,
        rationale: str,
        classification: str = "unconfirmed_item",
        sensitivity: str = "L1",
        find_text: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not scope.allow_propose:
            raise AccessDeniedError(f"任务 {scope.task_id} 的授权范围未开启 allow_propose，拒绝提交更新建议。")
        if not scope.allowed_levels:
            raise AccessDeniedError("allowed_levels 不能为空。")
        levels = {str(lvl).strip().upper() for lvl in scope.allowed_levels}
        if not levels.issubset(VALID_LEVELS):
            raise AccessDeniedError("allowed_levels 包含非法权限级别。")
        return self.gateway.memory_propose(
            caller=self.caller,
            target_path=target_path,
            operation=operation,
            content=content,
            summary=f"[{scope.task_id}] {summary}",
            rationale=rationale,
            classification=classification,
            sensitivity=sensitivity,
            find_text=find_text,
            source=f"oneself:{scope.task_id}:{scope.role}",
            task_grant=scope.task_grant if "L2" in levels else None,
            task_id=scope.task_id,
        )
