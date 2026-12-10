"""Wave B2: Standalone, repeatable SHA-256 manifest generator and verifier.

Security & governance invariants:
1. Public manifest (docs/SHA256-MANIFEST.json) NEVER includes L2 files (brain/private/**),
   runtime logs (audit/**), backups (backups/**), credentials (admin_auth.json), or itself.
2. Protected L2 manifest (audit/protected/L2-SHA256-MANIFEST.json) stores brain/private/**
   fingerprints exclusively in a gitignored protected path.
3. Verification checks missing files, extra files, duplicate paths, SHA-256 mismatches,
   and guarantees zero L2 leakage in the public manifest.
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

from security import now_iso, sha256_file

MANIFEST_VERSION = "1.1.1"

EXCLUDED_PREFIXES = (
    ".git/",
    "backups/",
    "audit/",
    "brain/.obsidian/",
)
EXCLUDED_EXACT = frozenset(
    {
        "gateway/config/admin_auth.json",
    }
)
SENSITIVE_PREFIXES = ("brain/private/",)


def _is_excluded_runtime_or_secret(rel: str) -> bool:
    norm = rel.replace("\\", "/")
    if norm in EXCLUDED_EXACT:
        return True
    if any(norm.startswith(p) for p in EXCLUDED_PREFIXES):
        return True
    if "/__pycache__/" in f"/{norm}" or norm.endswith((".pyc", ".pyo", ".tmp", ".bak", ".lock")):
        return True
    return False


def _is_l2_sensitive(rel: str) -> bool:
    norm = rel.replace("\\", "/").casefold()
    return any(norm.startswith(p) for p in SENSITIVE_PREFIXES)


def generate_manifests(
    root_dir: Path,
    public_output: Optional[Path] = None,
    protected_output: Optional[Path] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    root = Path(root_dir).resolve()
    pub_out = (public_output or (root / "docs" / "SHA256-MANIFEST.json")).resolve()
    prot_out = (protected_output or (root / "audit" / "protected" / "L2-SHA256-MANIFEST.json")).resolve()

    pub_files: List[Dict[str, Any]] = []
    prot_files: List[Dict[str, Any]] = []

    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        if p.resolve() in (pub_out, prot_out):
            continue
        rel = p.relative_to(root).as_posix()
        if _is_excluded_runtime_or_secret(rel):
            continue
        entry = {
            "path": rel,
            "size_bytes": p.stat().st_size,
            "sha256": sha256_file(p),
        }
        if _is_l2_sensitive(rel):
            prot_files.append(entry)
        else:
            pub_files.append(entry)

    ts = now_iso()
    pub_payload = {
        "manifest_version": MANIFEST_VERSION,
        "scope": "public_code_docs_and_l0_l1_memory",
        "generated_at": ts,
        "excluded_categories": [
            "git_metadata (.git/)",
            "runtime_audit_and_locks (audit/)",
            "local_backups (backups/)",
            "l2_sensitive_memory (protected manifest only)",
            "local_credentials (gateway/config/admin_auth.json)",
            "manifest_self",
        ],
        "file_count": len(pub_files),
        "files": pub_files,
    }
    prot_payload = {
        "manifest_version": MANIFEST_VERSION,
        "scope": "protected_l2_memory_only",
        "sensitivity": "L2",
        "protected": True,
        "generated_at": ts,
        "file_count": len(prot_files),
        "files": prot_files,
    }

    pub_out.parent.mkdir(parents=True, exist_ok=True)
    pub_out.write_text(json.dumps(pub_payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    prot_out.parent.mkdir(parents=True, exist_ok=True)
    prot_out.write_text(json.dumps(prot_payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return pub_payload, prot_payload


def verify_manifest(
    root_dir: Path,
    manifest_path: Optional[Path] = None,
    *,
    is_protected: bool = False,
) -> Dict[str, Any]:
    root = Path(root_dir).resolve()
    mpath = (manifest_path or (root / ("audit/protected/L2-SHA256-MANIFEST.json" if is_protected else "docs/SHA256-MANIFEST.json"))).resolve()
    data = json.loads(mpath.read_text(encoding="utf-8"))
    entries = data.get("files", [])

    seen: set[str] = set()
    duplicates: List[str] = []
    missing: List[str] = []
    mismatches: List[str] = []
    l2_leaks: List[str] = []

    for item in entries:
        rel = str(item.get("path", "")).replace("\\", "/")
        if rel in seen:
            duplicates.append(rel)
            continue
        seen.add(rel)
        if not is_protected and _is_l2_sensitive(rel):
            l2_leaks.append(rel)
        fp = root / rel
        if not fp.is_file():
            missing.append(rel)
            continue
        if sha256_file(fp) != item.get("sha256"):
            mismatches.append(rel)

    # Check for extra files on disk that should be manifested
    extra: List[str] = []
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.resolve() == mpath:
            continue
        rel = p.relative_to(root).as_posix()
        if _is_excluded_runtime_or_secret(rel):
            continue
        in_scope = _is_l2_sensitive(rel) if is_protected else (not _is_l2_sensitive(rel))
        if in_scope and rel not in seen:
            extra.append(rel)

    ok = not (duplicates or missing or mismatches or extra or l2_leaks)
    return {
        "ok": ok,
        "manifest_path": str(mpath),
        "manifest_version": data.get("manifest_version"),
        "checked_count": len(seen),
        "missing": missing,
        "extra": extra,
        "duplicates": duplicates,
        "mismatches": mismatches,
        "l2_leaks": l2_leaks,
    }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Personal AI Brain Wave B2 SHA-256 Manifest Tool")
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[2]))
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("generate")
    p_ver = sub.add_parser("verify")
    p_ver.add_argument("--include-protected", action="store_true")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    if args.cmd == "generate":
        pub, prot = generate_manifests(root)
        print(json.dumps({"ok": True, "public_count": pub["file_count"], "protected_l2_count": prot["file_count"]}, ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "verify":
        res = {"public": verify_manifest(root, is_protected=False)}
        if args.include_protected:
            res["protected"] = verify_manifest(root, is_protected=True)
        all_ok = all(v["ok"] for v in res.values())
        print(json.dumps({"ok": all_ok, **res}, ensure_ascii=False, indent=2))
        return 0 if all_ok else 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
