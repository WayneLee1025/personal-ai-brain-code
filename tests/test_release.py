"""Run local MCP and policy regressions with generated content."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gateway" / "src"))
sys.path.insert(0, str(ROOT / "examples"))
from bootstrap_demo import (
    L2_MARKER, PENDING_ROWS, PROTECTED_PATH, PUBLIC_MARKER, REFERENCE_MARKER,
    RESTRICTED_ROW_MARKER, SECONDARY_MARKER, SECONDARY_PATH, SECTION_MARKER, create_demo,
)
from engine import MemoryGateway
from governance import MemoryGovernance
from mcp_server import BrainMCPServer
from security import ValidationError


def call(name, args):
    return {"method": "tools/call", "params": {"name": name, "arguments": args}}


def request_batch(root, caller, commands, *, allow_propose=False):
    requests = [
        dict(command, id=index, jsonrpc="2.0")
        for index, command in enumerate(commands, 1)
    ]
    encoded = "\n".join(json.dumps(request, ensure_ascii=False) for request in requests) + "\n"
    env = dict(os.environ, BRAIN_AUDIT_DIR=str(root / "audit"))
    cmd = [sys.executable, "-I", "-B", str(ROOT / "gateway/src/mcp_server.py"), "--root", str(root)]
    if caller is not None:
        cmd.extend(["--caller", caller])
    if allow_propose:
        cmd.append("--allow-propose")
    proc = subprocess.run(
        cmd,
        input=encoded, encoding="utf-8", capture_output=True, cwd=root, env=env, check=True, timeout=20,
    )
    responses = {obj["id"]: obj for obj in map(json.loads, proc.stdout.splitlines())}
    return [responses[request["id"]]["result"] for request in requests]


def payload(response):
    return json.loads(response["content"][0]["text"])


def content_hashes(root):
    return {
        p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in (root / "brain").rglob("*.md")
    }


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="pab-release-test-")
        self.addCleanup(temporary.cleanup)
        self.root = create_demo(Path(temporary.name) / "demo")
        self.enterContext(patch.dict(os.environ, BRAIN_AUDIT_DIR=str(self.root / "audit")))

    def test_mcp_requires_explicit_nonempty_root(self):
        for flags in ([], ["--root", ""], ["--root", "  "]):
            with self.subTest(flags=flags):
                proc = subprocess.run(
                    [sys.executable, "-I", "-B", str(ROOT / "gateway/src/mcp_server.py"), *flags],
                    cwd=self.root, input="", encoding="utf-8", capture_output=True, timeout=10,
                )
                self.assertEqual(proc.returncode, 2)
                self.assertIn("--root", proc.stderr)
                self.assertEqual(proc.stdout, "")
        self.assertFalse((self.root / "audit").exists())
        self.assertFalse((self.root / "brain/proposed").exists())

    def test_default_profile_and_explicit_opt_ins(self):
        before = content_hashes(self.root)
        reads = {"memory_get", "memory_search", "memory_context"}
        review = reads | {"memory_review"}
        for caller, allow, expected in (
            (None, False, reads),
            (None, True, reads),
            ("codex_readonly", True, reads),
            ("codex", False, review),
            ("codex", True, review | {"memory_propose"}),
        ):
            with self.subTest(caller=caller, allow=allow):
                catalog, profile, proposals, submission = request_batch(self.root, caller, [
                    {"method": "tools/list"},
                    call("memory_get", {"path": "me.md"}),
                    call("memory_review", {}),
                    call("memory_propose", {
                        "target_path": "me.md", "operation": "append_section",
                        "content": "Synthetic sensor note.", "summary": "Demo note",
                        "rationale": "Check proposal staging",
                    }),
                ], allow_propose=allow)
                self.assertEqual({tool["name"] for tool in catalog["tools"]}, expected)
                self.assertIn(PUBLIC_MARKER, payload(profile)["data"]["content"])
                if "memory_review" in expected:
                    self.assertTrue(payload(proposals)["ok"])
                else:
                    self.assertEqual(payload(proposals)["code"], "ACCESS_DENIED")
                if "memory_propose" in expected:
                    self.assertEqual(payload(submission)["data"]["status"], "pending")
                else:
                    self.assertEqual(payload(submission)["code"], "ACCESS_DENIED")
                self.assertEqual(content_hashes(self.root), before)

    def test_python_adapter_uses_same_readonly_default(self):
        server = BrainMCPServer(self.root)
        self.assertEqual(server.caller, "codex_readonly")

    def test_readonly_catalog_projection_and_pending_rows(self):
        before = content_hashes(self.root)
        hello, catalog, profile, facts, pending, hidden, context, denied = request_batch(
            self.root, "codex_readonly", [
                {"method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
                {"method": "tools/list"},
                call("memory_get", {"path": "me.md"}),
                call("memory_get", {"path": "facts.md"}),
                call("memory_search", {"query": "U-001 U-002 U-003"}),
                call("memory_search", {"query": RESTRICTED_ROW_MARKER}),
                call("memory_context", {"task_description": "财务目标合成复验", "task_type": "finance_review", "max_chars": 6000}),
                call("memory_get", {"path": PROTECTED_PATH}),
            ]
        )
        self.assertEqual(hello["serverInfo"]["version"], "1.1.1")
        self.assertEqual({tool["name"] for tool in catalog["tools"]}, {"memory_get", "memory_search", "memory_context"})
        visible = [payload(item)["data"] for item in (profile, facts, pending, context)]
        profile_data, facts_data, search_data, context_data = visible
        self.assertIn(PUBLIC_MARKER, profile_data["content"])
        for secret in (REFERENCE_MARKER, RESTRICTED_ROW_MARKER, SECTION_MARKER, PROTECTED_PATH, L2_MARKER):
            self.assertNotIn(secret, json.dumps(visible, ensure_ascii=False))
        self.assertEqual(tuple(row for row in facts_data["content"].splitlines() if row.startswith("| U-")), PENDING_ROWS)
        self.assertEqual(tuple(hit["snippet"] for hit in search_data["results"]), PENDING_ROWS)
        self.assertEqual(tuple(row for row in context_data["context"].splitlines() if row.startswith("| U-")), PENDING_ROWS)
        self.assertEqual(payload(hidden)["data"]["total_hits"], 0)
        self.assertEqual(payload(denied)["code"], "ACCESS_DENIED")
        self.assertEqual(set(payload(denied)), {"ok", "code", "error"})
        self.assertEqual(content_hashes(self.root), before)

    def test_scoped_authorization_remains_available(self):
        gateway = MemoryGateway(self.root, audit_dir=self.root / "audit")
        token = gateway.issue_l2_grant("admin", "codex", "synthetic-review", [PROTECTED_PATH], ttl_minutes=5)["token"]
        args = {"task_grant": token, "task_id": "synthetic-review"}
        get, search, context, wrong_document, wrong_task = request_batch(self.root, "codex", [
            call("memory_get", {"path": PROTECTED_PATH, **args}),
            call("memory_search", {"query": L2_MARKER, **args}),
            call("memory_context", {"task_description": "财务目标合成复验", "task_type": "finance_review", **args}),
            call("memory_get", {"path": SECONDARY_PATH, **args}),
            call("memory_get", {"path": PROTECTED_PATH, **args, "task_id": "another-synthetic-task"}),
        ])
        self.assertEqual(payload(get)["data"]["content"], L2_MARKER)
        self.assertEqual([item["path"] for item in payload(search)["data"]["results"]], [PROTECTED_PATH])
        context_body = payload(context)["data"]["context"]
        self.assertIn(L2_MARKER, context_body)
        self.assertNotIn(SECONDARY_MARKER, context_body)
        self.assertNotIn(REFERENCE_MARKER, context_body)
        self.assertEqual([payload(item)["code"] for item in (wrong_document, wrong_task)],
                         ["ACCESS_DENIED", "ACCESS_DENIED"])

    def test_governance_reports_a_conflicting_synthetic_metric(self):
        result = MemoryGovernance(self.root).run_audit()
        conflicts = [entry for entry in result["conflicts"] if entry["type"] == "numeric_value_conflict"]
        self.assertEqual([(entry["metric"], entry["values"]) for entry in conflicts],
                         [("demo_interval", ["5ms", "7ms"])])

    def test_configuration_validation_rejects_non_private_review_location(self):
        path = self.root / "gateway/config/access_policy.json"
        policy = json.loads(path.read_bytes())
        policy["read_projection"]["finance_review_document"] = "facts.md"
        path.write_bytes(json.dumps(policy).encode())
        with self.assertRaises(ValidationError):
            MemoryGateway(self.root, audit_dir=self.root / "audit")


if __name__ == "__main__":
    unittest.main()
