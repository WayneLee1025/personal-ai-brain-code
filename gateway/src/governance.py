"""V1.1 Hardened memory governance: source required, empty/heading-only body detection, audit hash-chain check (fixes F11 & F14)."""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Optional

from security import AuditLogger, detect_l3_secrets, load_markdown_doc, now_iso, today_str

_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_REF_RE = re.compile(r"`(brain/[A-Za-z0-9_\-./]+\.md)`")
_UNCONFIRMED_RE = re.compile(r"\|\s*(U-\d+)\s*\|\s*([^|]+)\|")
_NUMERIC_CLAIM_RE = re.compile(
    r"^[ \t]*(?:[-*][ \t]+)?\[metric:([a-z][a-z0-9_]{0,39})\][ \t]+"
    r"(-?\d+(?:\.\d+)?(?:%|[a-z]+)?)[ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)


def _meaningful_body_len(body: str) -> int:
    parts = []
    for line in body.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or (s.startswith("<!--") and s.endswith("-->")):
            continue
        parts.append(s)
    return len("".join(parts))


class MemoryGovernance:
    """Read-only governance analyzer for metadata, source traceability, body truncation, audit hash-chain, duplicates, conflicts, and expiry."""

    def __init__(self, root_dir: Path) -> None:
        self.root_dir = Path(root_dir).resolve()
        self.brain_dir = self.root_dir / "brain"
        self.proposed_dir = self.brain_dir / "proposed"
        self.audit_file = self.root_dir / "audit" / "gateway.jsonl"

    def run_audit(self, as_of: Optional[str] = None) -> Dict[str, Any]:
        ref_date = date.fromisoformat(as_of or today_str())
        md_files = sorted(self.brain_dir.rglob("*.md"))

        metadata_issues: List[Dict[str, Any]] = []
        reference_issues: List[Dict[str, Any]] = []
        l3_findings: List[Dict[str, Any]] = []
        stale_items: List[Dict[str, Any]] = []
        unconfirmed_items: List[Dict[str, str]] = []
        bullet_index: Dict[str, List[str]] = {}
        numeric_claims: Dict[str, List[Dict[str, Any]]] = {}

        # F14: `source` is now strictly mandatory!
        required_fm_keys = (
            "id",
            "title",
            "sensitivity",
            "created_at",
            "updated_at",
            "confirmed_at",
            "review_due",
            "version",
            "status",
            "source",
        )

        for fpath in md_files:
            rel = fpath.relative_to(self.brain_dir).as_posix()
            try:
                raw_bytes = fpath.read_bytes()
                raw_text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                metadata_issues.append({"path": rel, "issue": f"non_utf8:{exc}"})
                continue

            doc = load_markdown_doc(self.brain_dir, rel)
            fm = doc.frontmatter

            for key in required_fm_keys:
                if key not in fm or not str(fm.get(key, "")).strip():
                    metadata_issues.append({"path": rel, "issue": f"missing_frontmatter:{key}"})
            for dkey in ("created_at", "updated_at", "confirmed_at", "review_due"):
                val = str(fm.get(dkey, ""))
                if val and not _DATE_RE.match(val):
                    metadata_issues.append({"path": rel, "issue": f"invalid_date:{dkey}={val}"})

            # F14: Detect empty or heading-only truncated memory files!
            if _meaningful_body_len(doc.body) < 10:
                metadata_issues.append({"path": rel, "issue": "empty_or_truncated_body"})

            due_str = str(fm.get("review_due", ""))
            if _DATE_RE.match(due_str):
                due_date = date.fromisoformat(due_str)
                days_left = (due_date - ref_date).days
                if days_left <= 0:
                    stale_items.append({"path": rel, "review_due": due_str, "status": "expired", "days_delta": days_left})
                elif days_left <= 14:
                    stale_items.append({"path": rel, "review_due": due_str, "status": "expiring_soon", "days_delta": days_left})

            hits = detect_l3_secrets(raw_text)
            if hits:
                l3_findings.append({"path": rel, "categories": hits})

            for ref in _REF_RE.findall(doc.body):
                target = self.root_dir / ref
                if not target.is_file():
                    reference_issues.append({"source": rel, "broken_ref": ref})

            for uid, desc in _UNCONFIRMED_RE.findall(doc.body):
                unconfirmed_items.append({"id": uid, "path": rel, "topic": desc.strip()})

            if not rel.endswith("README.md"):
                for line in doc.body.splitlines():
                    s = line.strip()
                    if s.startswith("- "):
                        norm = re.sub(r"[`*（）()：:，,。.\s]+", "", s[2:])
                        if len(norm) >= 12:
                            bullet_index.setdefault(norm, []).append(f"{rel}: {s[2:][:80]}")

            for metric, value in _NUMERIC_CLAIM_RE.findall(doc.body):
                numeric_claims.setdefault(metric.casefold(), []).append({"path": rel, "value": value.casefold()})

        duplicates = [
            {"fingerprint": fp[:40], "occurrences": occs}
            for fp, occs in bullet_index.items()
            if len(occs) > 1
        ]

        conflicts: List[Dict[str, Any]] = []
        for metric, entries in numeric_claims.items():
            unique_vals = sorted({e["value"] for e in entries})
            if len(unique_vals) > 1:
                conflicts.append({"type": "numeric_value_conflict", "metric": metric, "values": unique_vals, "entries": entries})

        pending_props: List[Dict[str, Any]] = []
        for p in sorted(self.proposed_dir.glob("*.proposal.json")):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if data.get("status") == "pending":
                    pending_props.append(data)
            except Exception:
                continue

        by_target: Dict[str, List[Dict[str, Any]]] = {}
        for prop in pending_props:
            by_target.setdefault(prop["target_path"], []).append(prop)
        for target, props in by_target.items():
            if len(props) > 1:
                conflicts.append(
                    {
                        "type": "multiple_pending_proposals_same_target",
                        "target_path": target,
                        "proposal_ids": [x["proposal_id"] for x in props],
                    }
                )

        # F11: Verify hash-chained audit log integrity
        audit_chain = AuditLogger.verify_chain(self.audit_file)

        ok = (
            len(metadata_issues) == 0
            and len(reference_issues) == 0
            and len(l3_findings) == 0
            and len(conflicts) == 0
            and audit_chain["ok"]
        )

        return {
            "checked_at": now_iso(),
            "as_of_date": ref_date.isoformat(),
            "ok": ok,
            "file_count": len(md_files),
            "pending_proposals_count": len(pending_props),
            "metadata_issues": metadata_issues,
            "reference_issues": reference_issues,
            "l3_findings": l3_findings,
            "duplicates": duplicates,
            "conflicts": conflicts,
            "stale_items": stale_items,
            "unconfirmed_items": unconfirmed_items,
            "audit_chain": audit_chain,
        }
