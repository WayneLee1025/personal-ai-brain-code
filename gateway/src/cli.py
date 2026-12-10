"""V1.1 Hardened local CLI with Plan C Dual-Factor Admin Auth (Passphrase + Interactive TTY Confirmation — F06)."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path
from typing import Callable, Mapping, Optional, TextIO

SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from admin_auth import AdminAuthReceipt, AdminAuthenticator
from backup import BackupManager
from engine import MemoryGateway
from governance import MemoryGovernance
from security import AccessDeniedError, AuditLogger, GatewayError

DEFAULT_ROOT = Path(__file__).resolve().parents[2]


def _print_json(data: object, stream: Optional[TextIO] = None) -> None:
    out = stream or sys.stdout
    if out is sys.stdout and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    out.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    out.flush()


def main(
    argv: list[str] | None = None,
    *,
    stdin_stream: Optional[TextIO] = None,
    stdout_stream: Optional[TextIO] = None,
    stderr_stream: Optional[TextIO] = None,
    getpass_fn: Optional[Callable[[str], str]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    parser = argparse.ArgumentParser(description="Personal AI Brain V1.1 Hardened Gateway CLI")
    parser.add_argument("--root", default=str(DEFAULT_ROOT), help="Root directory of Personal AI Brain")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("admin-init", help="Interactive TTY setup of salted PBKDF2 admin passphrase verifier")

    p_get = sub.add_parser("get", help="Read a single memory file")
    p_get.add_argument("--caller", default="codex")
    p_get.add_argument("--path", required=True)
    p_get.add_argument("--grant", default=None)
    p_get.add_argument("--task-id", default=None)

    p_search = sub.add_parser("search", help="Search authorized memory")
    p_search.add_argument("--caller", default="codex")
    p_search.add_argument("--query", required=True)
    p_search.add_argument("--max-results", type=int, default=10)
    p_search.add_argument("--grant", default=None)
    p_search.add_argument("--task-id", default=None)

    p_ctx = sub.add_parser("context", help="Generate minimal task context")
    p_ctx.add_argument("--caller", default="codex")
    p_ctx.add_argument("--task", required=True)
    p_ctx.add_argument("--task-type", default="general")
    p_ctx.add_argument("--max-chars", type=int, default=3200)
    p_ctx.add_argument("--grant", default=None)
    p_ctx.add_argument("--task-id", default=None)

    p_prop = sub.add_parser("propose", help="Submit a memory update proposal")
    p_prop.add_argument("--caller", default="codex")
    p_prop.add_argument("--target", required=True)
    p_prop.add_argument("--op", choices=["append_section", "replace_text"], default="append_section")
    p_prop.add_argument("--content", required=True)
    p_prop.add_argument("--find-text", default=None)
    p_prop.add_argument("--summary", required=True)
    p_prop.add_argument("--rationale", required=True)
    p_prop.add_argument("--source", default=None)
    p_prop.add_argument("--classification", default="unconfirmed_item")
    p_prop.add_argument("--sensitivity", default="L1")

    p_rev = sub.add_parser("review", help="List memory update proposals")
    p_rev.add_argument("--caller", default="codex")
    p_rev.add_argument("--status", default="pending")

    p_app = sub.add_parser("approve", help="Approve or reject a proposal (admin dual-factor auth required)")
    p_app.add_argument("--caller", default="admin")
    p_app.add_argument("--proposal-id", required=True)
    p_app.add_argument("--proposal-sha256", required=True, help="Mandatory proposal content SHA-256 seen during review")
    p_app.add_argument("--decision", choices=["approve", "reject"], required=True)
    p_app.add_argument("--note", default="")

    p_grant = sub.add_parser("grant-l2", help="Issue task-bound L2 grant (admin dual-factor auth required)")
    p_grant.add_argument("--caller", default="admin")
    p_grant.add_argument("--grantee", required=True)
    p_grant.add_argument("--task-id", required=True)
    p_grant.add_argument("--purpose", default="task_scoped_l2_review")
    p_grant.add_argument("--paths", nargs="+", required=True)
    p_grant.add_argument("--ttl", type=int, default=30)

    p_revoke = sub.add_parser("revoke-l2", help="Revoke an active L2 grant (admin dual-factor auth required)")
    p_revoke.add_argument("--caller", default="admin")
    p_revoke.add_argument("--authorization-id", default=None)
    p_revoke.add_argument("--reason", default="manual_revoke")

    p_comp = sub.add_parser("complete-task", help="Invalidate all L2 grants bound to a completed task")
    p_comp.add_argument("--caller", default="admin")
    p_comp.add_argument("--task-id", required=True)

    p_gov = sub.add_parser("governance", help="Run memory governance & audit hash-chain check")
    p_gov.add_argument("--caller", default="admin")
    p_gov.add_argument("--as-of", default=None)

    p_va = sub.add_parser("verify-audit", help="Verify audit log hash-chain integrity")
    p_va.add_argument("--caller", default="admin")

    p_bak = sub.add_parser("backup", help="Create local backup archive with SHA-256 manifest")
    p_bak.add_argument("--caller", default="admin")
    p_bak.add_argument("--label", default="manual")

    p_res = sub.add_parser("restore", help="Restore backup archive (admin dual-factor auth required)")
    p_res.add_argument("--caller", default="admin")
    p_res.add_argument("--archive", required=True)
    p_res.add_argument("--target-root", default=None)
    p_res.add_argument("--dry-run", action="store_true")
    p_res.add_argument("--force-overwrite-newer", action="store_true")

    p_pack = sub.add_parser("chatgpt-pack", help="Generate cloud-safe minimal L0/L1 context pack for ChatGPT")
    p_pack.add_argument("--task", required=True)
    p_pack.add_argument("--task-type", default="general")
    p_pack.add_argument("--max-chars", type=int, default=2400)

    p_man = sub.add_parser("manifest", help="Generate SHA-256 file inventory (admin dual-factor auth required)")
    p_man.add_argument("--caller", default="admin")
    p_man.add_argument("--output", required=True)

    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    gw = MemoryGateway(root)
    auth = AdminAuthenticator(root, gw.audit)
    in_s = stdin_stream if stdin_stream is not None else sys.stdin
    out_s = stdout_stream if stdout_stream is not None else sys.stdout
    err_s = stderr_stream if stderr_stream is not None else sys.stderr
    env_m = env if env is not None else os.environ

    def require_admin_auth(action: str, resource: str) -> AdminAuthReceipt:
        return auth.authenticate(
            action,
            resource,
            stdin_stream=in_s,
            prompt_stream=err_s,
            getpass_fn=getpass_fn,
            env=env_m,
        )

    try:
        if args.cmd == "admin-init":
            if not (callable(getattr(in_s, "isatty", None)) and in_s.isatty()):
                raise AccessDeniedError("admin-init 必须在交互式 TTY 终端中执行。")
            # Independent review hardening: if verifier already exists, require dual-factor auth before rotating!
            if auth.verifier_file.is_file():
                require_admin_auth("cli.admin-init.rotate", "admin_auth.json")
            gp = getpass_fn or getpass.getpass
            p1 = gp("请设置 Personal AI Brain 管理员口令（至少 8 位）: ")
            p2 = gp("请再次输入管理员口令确认: ")
            if p1 != p2:
                raise AccessDeniedError("两次输入的口令不一致，已取消初始化。")
            res = auth.configure_verifier(p1)
            gw.audit.record(caller="admin", action="admin.init", resource="admin_auth.json", sensitivity="L2", result="ALLOW", reason="verifier_configured")
            _print_json(res, out_s)
            return 0

        # F06: ANY CLI invocation claiming --caller admin MUST pass Plan C dual-factor auth!
        admin_receipt: Optional[AdminAuthReceipt] = None
        caller = getattr(args, "caller", None)
        if caller == "admin":
            res_desc = getattr(args, "path", None) or getattr(args, "proposal_id", None) or getattr(args, "archive", None) or getattr(args, "output", None) or args.cmd
            admin_receipt = require_admin_auth(f"cli.{args.cmd}", str(res_desc))

        if args.cmd == "get":
            _print_json(gw.memory_get(args.caller, args.path, task_grant=args.grant, task_id=args.task_id), out_s)
        elif args.cmd == "search":
            _print_json(gw.memory_search(args.caller, args.query, max_results=args.max_results, task_grant=args.grant, task_id=args.task_id), out_s)
        elif args.cmd == "context":
            _print_json(gw.memory_context(args.caller, args.task, task_type=args.task_type, max_chars=args.max_chars, task_grant=args.grant, task_id=args.task_id), out_s)
        elif args.cmd == "propose":
            _print_json(
                gw.memory_propose(
                    caller=args.caller,
                    target_path=args.target,
                    operation=args.op,
                    content=args.content,
                    summary=args.summary,
                    rationale=args.rationale,
                    classification=args.classification,
                    sensitivity=args.sensitivity,
                    find_text=args.find_text,
                    source=args.source,
                ),
                out_s,
            )
        elif args.cmd == "review":
            _print_json(gw.memory_review(args.caller, status_filter=args.status), out_s)
        elif args.cmd == "approve":
            _print_json(
                gw.memory_approve(
                    args.caller,
                    args.proposal_id,
                    args.decision,
                    note=args.note,
                    expected_proposal_sha256=args.proposal_sha256,
                    admin_receipt=admin_receipt,
                ),
                out_s,
            )
        elif args.cmd == "grant-l2":
            _print_json(
                gw.issue_l2_grant(
                    args.caller,
                    args.grantee,
                    args.task_id,
                    args.paths,
                    ttl_minutes=args.ttl,
                    purpose=args.purpose,
                    admin_receipt=admin_receipt,
                ),
                out_s,
            )
        elif args.cmd == "revoke-l2":
            _print_json(
                gw.revoke_l2_grant(
                    args.caller,
                    authorization_id=args.authorization_id,
                    reason=args.reason,
                    admin_receipt=admin_receipt,
                ),
                out_s,
            )
        elif args.cmd == "complete-task":
            _print_json(gw.complete_l2_task(args.caller, args.task_id, admin_receipt=admin_receipt), out_s)
        elif args.cmd == "governance":
            gw._require_action(args.caller, "memory.governance", "brain/*")
            gov = MemoryGovernance(root)
            _print_json(gov.run_audit(as_of=args.as_of), out_s)
        elif args.cmd == "verify-audit":
            gw._require_action(args.caller, "memory.verify_audit", "audit/gateway.jsonl")
            _print_json(AuditLogger.verify_chain(root / "audit" / "gateway.jsonl"), out_s)
        elif args.cmd == "backup":
            gw._require_action(args.caller, "memory.backup", "backups/*")
            bm = BackupManager(root)
            _print_json(bm.create_backup(label=args.label, audit=gw.audit, caller=args.caller), out_s)
        elif args.cmd == "restore":
            gw._require_action(args.caller, "memory.restore", args.archive)
            bm = BackupManager(root)
            target = Path(args.target_root) if args.target_root else None
            _print_json(
                bm.restore_backup(
                    Path(args.archive),
                    target_root=target,
                    dry_run=args.dry_run,
                    force_overwrite_newer=args.force_overwrite_newer,
                    audit=gw.audit,
                    caller=args.caller,
                ),
                out_s,
            )
        elif args.cmd == "chatgpt-pack":
            _print_json(gw.generate_chatgpt_context_pack(args.task, task_type=args.task_type, max_chars=args.max_chars), out_s)
        elif args.cmd == "manifest":
            gw._require_action(args.caller, "memory.manifest", args.output)
            bm = BackupManager(root)
            _print_json(bm.generate_sha256_inventory(Path(args.output)), out_s)
        return 0
    except (GatewayError, FileNotFoundError, ValueError) as exc:
        _print_json({"ok": False, "code": getattr(exc, "code", type(exc).__name__), "error": str(exc)}, out_s)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
