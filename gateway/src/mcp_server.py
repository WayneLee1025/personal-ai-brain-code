"""V1.1 Hardened MCP JSON-RPC 2.0 STDIO adapter (fixes F13 & F15).

Security invariants:
1. Strict JSON-RPC 2.0 validation (jsonrpc == "2.0", string method).
2. Hard 1 MB frame limit (MAX_MESSAGE_BYTES = 1_048_576) on both Content-Length and JSONL modes.
3. Rejects negative/zero/oversized/truncated Content-Length and invalid UTF-8 cleanly without crashing.
4. Catches ValueError/TypeError as structured -32602 Invalid params (never leaks tracebacks or host paths).
5. Uses silent read-only enumeration in resources/list (eliminating spurious L2 DENY audit noise).
6. Never writes debug logs to stdout; stdout carries strictly valid JSON-RPC 2.0 frames.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from engine import UNIFORM_ACCESS_DENIED, MemoryGateway
from security import GatewayError

MAX_MESSAGE_BYTES = 1_048_576  # 1 MB hard frame limit (F13)
DEFAULT_CALLER = "codex_readonly"

SERVER_INFO = {
    "name": "personal-ai-brain",
    "version": "1.1.1",
}

# Wave A2: Explicit tool-to-policy-action mapping & hard-blocked admin tools on MCP
TOOL_ACTION_MAP: Dict[str, str] = {
    "memory_get": "memory.get",
    "memory_search": "memory.search",
    "memory_context": "memory.context",
    "memory_propose": "memory.propose",
    "memory_review": "memory.review",
}
MCP_FORBIDDEN_TOOLS = frozenset(
    {
        "memory_approve",
        "memory_grant_l2",
        "memory_revoke_l2",
        "admin_init",
        "memory_restore",
        "memory_backup",
        "memory_manifest",
        "memory_governance",
        "memory_verify_audit",
    }
)


class FrameError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


class BrainMCPServer:
    """Thin hardened STDIO JSON-RPC 2.0 MCP adapter wrapping MemoryGateway."""

    def __init__(self, root_dir: Path, caller: str = DEFAULT_CALLER, allow_propose: bool = False) -> None:
        self.gateway = MemoryGateway(root_dir)
        self.caller = caller
        self.allow_propose = allow_propose
        self.schemas_path = Path(root_dir).resolve() / "gateway" / "schemas" / "gateway_tools.schema.json"
        self.tool_catalog = json.loads(self.schemas_path.read_text(encoding="utf-8"))["tools"]

    def _exposed_tools(self) -> List[Dict[str, Any]]:
        # Wave A2: Server-side caller-policy filtering (Fail-Closed for unknown or empty-action callers).
        callers = self.gateway.policy.get("callers", {})
        cpol = callers.get(self.caller) if isinstance(callers, dict) else None
        if not isinstance(cpol, dict):
            return []
        allowed_actions = cpol.get("allowed_actions")
        if not isinstance(allowed_actions, list) or not allowed_actions:
            return []

        tools: List[Dict[str, Any]] = []
        for t in self.tool_catalog:
            name = t["name"]
            if name in MCP_FORBIDDEN_TOOLS:
                continue
            action = TOOL_ACTION_MAP.get(name)
            if action is None or action not in allowed_actions:
                continue
            if name == "memory_propose" and not self.allow_propose:
                continue
            tools.append(
                {
                    "name": name,
                    "description": t["description"],
                    "inputSchema": t["inputSchema"],
                }
            )
        return tools

    def handle_request(self, req: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(req, dict):
            return self._err(None, -32600, "Invalid Request: message must be a JSON object")

        req_id = req.get("id")
        if req.get("jsonrpc") != "2.0":
            return self._err(req_id, -32600, "Invalid Request: jsonrpc must be '2.0'")

        method = req.get("method")
        if not isinstance(method, str) or not method.strip():
            return self._err(req_id, -32600, "Invalid Request: missing or invalid method")

        params = req.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            return self._err(req_id, -32602, "Invalid params: params must be an object")

        if req_id is None and method.startswith("notifications/"):
            return None

        try:
            if method == "initialize":
                proto = params.get("protocolVersion") if isinstance(params.get("protocolVersion"), str) else "2024-11-05"
                return self._ok(
                    req_id,
                    {
                        "protocolVersion": proto,
                        "capabilities": {
                            "tools": {"listChanged": False},
                            "resources": {"subscribe": False, "listChanged": False},
                        },
                        "serverInfo": SERVER_INFO,
                        "instructions": (
                            "Personal AI Brain V1.1 安全加固本地记忆网关（默认只读、四级权限隔离、严禁绕过审批直写）。"
                            f" 当前调用身份：{self.caller}。"
                        ),
                    },
                )

            if method == "ping":
                return self._ok(req_id, {})

            if method == "tools/list":
                return self._ok(req_id, {"tools": self._exposed_tools()})

            if method == "tools/call":
                return self._ok(req_id, self._dispatch_tool(params))

            if method == "resources/list":
                return self._ok(req_id, {"resources": self._list_authorized_resources()})

            if method == "resources/read":
                uri = params.get("uri")
                if not isinstance(uri, str) or not uri.startswith("brain://"):
                    return self._err(req_id, -32602, "Invalid params: uri must start with brain://")
                rel = uri[len("brain://") :]
                res = self.gateway.memory_get(self.caller, rel)
                return self._ok(
                    req_id,
                    {
                        "contents": [
                            {
                                "uri": uri,
                                "mimeType": "text/markdown",
                                "text": res["content"],
                            }
                        ]
                    },
                )

            return self._err(req_id, -32601, f"Method not found: {method}")
        except GatewayError as exc:
            return self._err(req_id, -32001, f"[{exc.code}] {exc}")
        except (ValueError, TypeError, KeyError):
            return self._err(req_id, -32602, "Invalid params")
        except Exception:
            # F13: Never leak stack traces, host paths, or raw internal exception strings
            return self._err(req_id, -32603, "Internal server error")

    def _list_authorized_resources(self) -> List[Dict[str, Any]]:
        # F15: Use silent read-only enumeration (no spurious L2 DENY audit noise!)
        docs = self.gateway.list_authorized_docs(self.caller)
        return [
            {
                "uri": f"brain://{d['path']}",
                "name": d["title"],
                "description": f"Sensitivity: {d['sensitivity']} | Version: v{d['version']}",
                "mimeType": "text/markdown",
            }
            for d in docs
        ]

    def _dispatch_tool(self, params: Dict[str, Any]) -> Dict[str, Any]:
        name = params.get("name")
        args = params.get("arguments")
        if not isinstance(name, str) or not isinstance(args, dict):
            return self._tool_error("INVALID_PARAMS", "工具名或参数格式非法。")

        allowed_names = {t["name"] for t in self._exposed_tools()}
        if name not in allowed_names:
            self.gateway.audit.record(
                caller=self.caller,
                action="mcp.tool_call",
                resource="tool:unauthorized_or_unavailable",
                result="DENY",
                reason="tool_not_authorized_or_unavailable",
            )
            # Wave A2: Uniform denial that does not leak internal tool catalog or hidden tool names
            return self._tool_error("ACCESS_DENIED", UNIFORM_ACCESS_DENIED)

        # Wave A2: Block caller_id / caller spoofing via tool arguments
        if "caller" in args or "caller_id" in args:
            self.gateway.audit.record(
                caller=self.caller,
                action="mcp.tool_call",
                resource=f"tool:{name}",
                result="DENY",
                reason="caller_spoofing_attempt",
            )
            return self._tool_error("ACCESS_DENIED", UNIFORM_ACCESS_DENIED)

        try:
            if name == "memory_get":
                if not isinstance(args.get("path"), str):
                    raise ValueError("path must be string")
                result = self.gateway.memory_get(
                    caller=self.caller,
                    path=args["path"],
                    task_grant=args.get("task_grant") if isinstance(args.get("task_grant"), str) else None,
                    task_id=args.get("task_id") if isinstance(args.get("task_id"), str) else None,
                )
            elif name == "memory_search":
                if not isinstance(args.get("query"), str):
                    raise ValueError("query must be string")
                max_res = args.get("max_results", 10)
                if isinstance(max_res, bool) or not isinstance(max_res, int):
                    raise ValueError("max_results must be integer")
                result = self.gateway.memory_search(
                    caller=self.caller,
                    query=args["query"],
                    max_results=max_res,
                    task_grant=args.get("task_grant") if isinstance(args.get("task_grant"), str) else None,
                    task_id=args.get("task_id") if isinstance(args.get("task_id"), str) else None,
                )
            elif name == "memory_context":
                if not isinstance(args.get("task_description"), str):
                    raise ValueError("task_description must be string")
                max_c = args.get("max_chars", 3200)
                if isinstance(max_c, bool) or not isinstance(max_c, int):
                    raise ValueError("max_chars must be integer")
                tt = args.get("task_type", "general")
                if not isinstance(tt, str):
                    raise ValueError("task_type must be string")
                result = self.gateway.memory_context(
                    caller=self.caller,
                    task_description=args["task_description"],
                    task_type=tt,
                    max_chars=max_c,
                    task_grant=args.get("task_grant") if isinstance(args.get("task_grant"), str) else None,
                    task_id=args.get("task_id") if isinstance(args.get("task_id"), str) else None,
                )
            elif name == "memory_propose":
                for req_k in ("target_path", "operation", "content", "summary", "rationale"):
                    if not isinstance(args.get(req_k), str):
                        raise ValueError(f"{req_k} must be string")
                result = self.gateway.memory_propose(
                    caller=self.caller,
                    target_path=args["target_path"],
                    operation=args["operation"],
                    content=args["content"],
                    summary=args["summary"],
                    rationale=args["rationale"],
                    classification=args.get("classification", "unconfirmed_item") if isinstance(args.get("classification", "unconfirmed_item"), str) else "unconfirmed_item",
                    sensitivity=args.get("sensitivity", "L1") if isinstance(args.get("sensitivity", "L1"), str) else "L1",
                    find_text=args.get("find_text") if isinstance(args.get("find_text"), str) else None,
                    source=args.get("source") if isinstance(args.get("source"), str) else None,
                    task_grant=args.get("task_grant") if isinstance(args.get("task_grant"), str) else None,
                    task_id=args.get("task_id") if isinstance(args.get("task_id"), str) else None,
                )
            elif name == "memory_review":
                st = args.get("status", "pending")
                if not isinstance(st, str):
                    raise ValueError("status must be string")
                result = self.gateway.memory_review(caller=self.caller, status_filter=st)
            else:
                return self._tool_error("UNKNOWN_TOOL", f"未知工具：{name}")

            return {
                "isError": False,
                "content": [{"type": "text", "text": json.dumps({"ok": True, "data": result}, ensure_ascii=False, indent=2)}],
            }
        except GatewayError as exc:
            return self._tool_error(exc.code, str(exc))
        except (ValueError, TypeError, KeyError):
            return self._tool_error("INVALID_PARAMS", "参数类型或必填项校验失败。")
        except Exception:
            return self._tool_error("INTERNAL_ERROR", "网关内部处理异常，已按 Fail-Closed 拒绝。")

    @staticmethod
    def _tool_error(code: str, message: str) -> Dict[str, Any]:
        return {
            "isError": True,
            "content": [{"type": "text", "text": json.dumps({"ok": False, "code": code, "error": message}, ensure_ascii=False)}],
        }

    @staticmethod
    def _ok(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _err(req_id: Any, code: int, message: str) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _read_message(stream: Any) -> Tuple[Optional[Any], str]:
    """Read framed or JSONL JSON-RPC message with strict 1 MB cap and UTF-8 / length checks (F13)."""
    while True:
        line = stream.readline(MAX_MESSAGE_BYTES + 2)
        if not line:
            return None, "jsonl"
        if len(line) > MAX_MESSAGE_BYTES:
            # Drain remainder of oversized line
            while line and not line.endswith(b"\n"):
                line = stream.readline(MAX_MESSAGE_BYTES)
            raise FrameError(-32600, f"Message exceeds maximum frame size ({MAX_MESSAGE_BYTES} bytes)")
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.lower().startswith(b"content-length:"):
            raw_len = stripped.split(b":", 1)[1].strip()
            try:
                length = int(raw_len)
            except ValueError as exc:
                raise FrameError(-32700, "Invalid Content-Length header") from exc
            if length <= 0 or length > MAX_MESSAGE_BYTES:
                raise FrameError(-32600, f"Content-Length out of allowed bounds (1..{MAX_MESSAGE_BYTES})")
            # Consume remaining headers until blank line
            header_count = 0
            while True:
                hdr = stream.readline(4096)
                header_count += 1
                if not hdr or hdr.strip() == b"":
                    break
                if header_count > 32:
                    raise FrameError(-32600, "Too many headers")
            body = stream.read(length)
            if len(body) != length:
                raise FrameError(-32700, "Truncated message body (Content-Length mismatch)")
            try:
                text = body.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise FrameError(-32700, "Invalid UTF-8 encoding") from exc
            try:
                return json.loads(text), "framed"
            except json.JSONDecodeError as exc:
                raise FrameError(-32700, "Invalid JSON payload") from exc

        try:
            text = stripped.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FrameError(-32700, "Invalid UTF-8 encoding") from exc
        try:
            return json.loads(text), "jsonl"
        except json.JSONDecodeError as exc:
            raise FrameError(-32700, "Invalid JSON payload") from exc


def _write_message(stream: Any, payload: Dict[str, Any], mode: str) -> None:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if mode == "framed":
        header = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
        stream.write(header + raw)
    else:
        stream.write(raw + b"\n")
    stream.flush()


def main() -> None:
    parser = argparse.ArgumentParser(description="Personal AI Brain V1.1 Hardened MCP STDIO Server")
    parser.add_argument("--root", required=True, help="Explicit Personal AI Brain data directory")
    parser.add_argument("--caller", default=DEFAULT_CALLER, help="Policy profile (default: %(default)s)")
    parser.add_argument("--allow-propose", action="store_true", help="Expose memory_propose only if the caller policy allows it")
    args = parser.parse_args()
    if not args.root.strip():
        parser.error("--root must be a non-empty data directory")

    try:
        server = BrainMCPServer(root_dir=Path(args.root), caller=args.caller, allow_propose=args.allow_propose)
    except Exception:
        # Fail-closed startup without printing tracebacks to stdout
        sys.exit(1)

    in_stream = sys.stdin.buffer
    out_stream = sys.stdout.buffer

    while True:
        try:
            msg, mode = _read_message(in_stream)
        except FrameError as exc:
            _write_message(out_stream, server._err(None, exc.code, str(exc)), "jsonl")
            continue
        except Exception:
            _write_message(out_stream, server._err(None, -32700, "Parse error"), "jsonl")
            continue
        if msg is None:
            break
        resp = server.handle_request(msg)
        if resp is not None:
            _write_message(out_stream, resp, mode)


if __name__ == "__main__":
    main()
