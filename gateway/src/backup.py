"""V1.1 Hardened backup, verification, conflict-safe recovery, rollback, and SHA-256 manifest tools (fixes F09 & F10)."""

from __future__ import annotations

import json
import re
import secrets
import shutil
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from security import (
    TZ_SHANGHAI,
    AuditLogger,
    ConflictError,
    ValidationError,
    file_lock,
    now_iso,
    parse_frontmatter,
    sha256_bytes,
    sha256_file,
)

MAX_ARCHIVE_BYTES = 50 * 1024 * 1024  # 50 MB
MAX_ZIP_FILES = 500
MAX_UNCOMPRESSED_BYTES = 100 * 1024 * 1024  # 100 MB


def _is_safe_zip_member(name: str) -> bool:
    if not name or "\x00" in name:
        return False
    norm = name.replace("\\", "/")
    if norm.startswith("/") or norm.startswith("//") or re.match(r"^[A-Za-z]:", norm):
        return False
    parts = [p for p in norm.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        return False
    return True


def _extract_valid_doc_version(raw_bytes: bytes) -> Optional[int]:
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    fm, _ = parse_frontmatter(text)
    if not fm or "id" not in fm or "version" not in fm:
        return None
    try:
        return int(fm["version"])
    except (TypeError, ValueError):
        return None


class BackupManager:
    """Manage local ZIP backups with concurrency-safe naming, strict malicious-ZIP checks, conflict detection, and rollback recovery."""

    def __init__(self, root_dir: Path) -> None:
        self.root_dir = Path(root_dir).resolve()
        self.brain_dir = self.root_dir / "brain"
        self.config_dir = self.root_dir / "gateway" / "config"
        self.backups_dir = self.root_dir / "backups"
        self.locks_dir = self.root_dir / "audit" / "locks"
        self.backups_dir.mkdir(parents=True, exist_ok=True)
        self.locks_dir.mkdir(parents=True, exist_ok=True)
        self.backup_lock = self.locks_dir / "backup_ops.lock"

    def _collect_backup_files(self, base_root: Optional[Path] = None) -> List[Path]:
        root = (base_root or self.root_dir).resolve()
        files: List[Path] = []
        for base in (root / "brain", root / "gateway" / "config"):
            if not base.exists():
                continue
            for p in sorted(base.rglob("*")):
                if p.is_file():
                    rel = p.relative_to(root).as_posix()
                    if "__pycache__" in rel or rel.endswith(".tmp") or rel.endswith(".lock"):
                        continue
                    files.append(p)
        return files

    def create_backup(self, label: str = "manual", *, base_root: Optional[Path] = None, audit: Optional[AuditLogger] = None, caller: str = "admin") -> Dict[str, Any]:
        """Create collision-free ZIP archive + SHA-256 manifest under exclusive lock (F10)."""
        safe_label = "".join(c if c.isalnum() or c in "-_" else "_" for c in label)[:32] or "manual"
        src_root = (base_root or self.root_dir).resolve()

        with file_lock(self.backup_lock, timeout_sec=15.0):
            now_dt = datetime.now(TZ_SHANGHAI)
            ts = now_dt.strftime("%Y%m%dT%H%M%S_%f")
            uid = secrets.token_hex(3)
            backup_id = f"brain-backup-{ts}-{uid}-{safe_label}"
            archive_name = f"{backup_id}.zip"
            archive_path = self.backups_dir / archive_name
            manifest_path = self.backups_dir / f"{backup_id}.manifest.json"

            files = self._collect_backup_files(src_root)
            file_hashes: Dict[str, Dict[str, Any]] = {}

            with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for fpath in files:
                    rel = fpath.relative_to(src_root).as_posix()
                    raw = fpath.read_bytes()
                    zf.writestr(rel, raw)
                    entry: Dict[str, Any] = {
                        "sha256": sha256_bytes(raw),
                        "size_bytes": len(raw),
                    }
                    if rel.casefold().endswith(".md"):
                        ver = _extract_valid_doc_version(raw)
                        if ver is not None:
                            entry["version"] = ver
                    file_hashes[rel] = entry

            archive_sha256 = sha256_file(archive_path)
            manifest = {
                "schema_version": "1.1.0",
                "backup_id": backup_id,
                "created_at": now_iso(),
                "root_dir": str(src_root),
                "label": safe_label,
                "archive_file": archive_name,
                "archive_sha256": archive_sha256,
                "file_count": len(file_hashes),
                "files": file_hashes,
            }
            manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")

            if audit is not None:
                audit.record(
                    caller=caller,
                    action="memory.backup",
                    resource=archive_name,
                    sensitivity="L2",
                    result="ALLOW",
                    reason=f"backup_created:files={len(file_hashes)}",
                    after_sha256=archive_sha256,
                )

            return {
                "backup_id": backup_id,
                "archive_path": str(archive_path),
                "manifest_path": str(manifest_path),
                "archive_sha256": archive_sha256,
                "file_count": len(file_hashes),
            }

    def verify_backup(self, archive_path: Path) -> Dict[str, Any]:
        """Strict verification against tampering, duplicates, extra unmanifested entries, path traversal, and ZIP bombs (F10)."""
        archive_path = Path(archive_path).resolve()
        manifest_path = archive_path.with_name(f"{archive_path.stem}.manifest.json")
        if not archive_path.is_file():
            raise FileNotFoundError(f"备份归档不存在：{archive_path}")
        if not manifest_path.is_file():
            raise FileNotFoundError(f"备份校验清单不存在：{manifest_path}")

        if archive_path.stat().st_size > MAX_ARCHIVE_BYTES:
            return {"ok": False, "reason": "archive_exceeds_size_limit", "mismatches": ["archive_too_large"]}

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        actual_archive_sha = sha256_file(archive_path)
        if actual_archive_sha != manifest.get("archive_sha256"):
            return {
                "ok": False,
                "reason": "archive_sha256_mismatch",
                "expected": manifest.get("archive_sha256"),
                "actual": actual_archive_sha,
                "mismatches": ["archive_sha256_mismatch"],
            }

        mismatches: List[str] = []
        manifest_files: Dict[str, Any] = manifest.get("files", {})

        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                infos = zf.infolist()
                if len(infos) > MAX_ZIP_FILES:
                    mismatches.append("too_many_zip_members")

                names = [info.filename for info in infos]
                # F10: Reject duplicate ZIP member names!
                if len(names) != len(set(names)):
                    seen = set()
                    dups = sorted({n for n in names if n in seen or seen.add(n)})
                    mismatches.append(f"duplicate_zip_entries:{','.join(dups)}")

                # F10: Reject unsafe paths & check total uncompressed size
                total_uncompressed = 0
                for info in infos:
                    if not _is_safe_zip_member(info.filename):
                        mismatches.append(f"unsafe_zip_path:{info.filename}")
                    total_uncompressed += int(info.file_size)
                if total_uncompressed > MAX_UNCOMPRESSED_BYTES:
                    mismatches.append("uncompressed_size_limit_exceeded")

                name_set = set(names)
                manifest_set = set(manifest_files.keys())

                # F10: Reject extra unmanifested files inside ZIP!
                extra_files = sorted(name_set - manifest_set)
                for ef in extra_files:
                    mismatches.append(f"unmanifested_extra_file:{ef}")

                # Check every manifested file exists & matches SHA-256
                for rel, meta in manifest_files.items():
                    if not _is_safe_zip_member(rel):
                        mismatches.append(f"unsafe_manifest_path:{rel}")
                        continue
                    if rel not in name_set:
                        mismatches.append(f"missing:{rel}")
                        continue
                    raw = zf.read(rel)
                    actual = sha256_bytes(raw)
                    if actual != meta.get("sha256"):
                        mismatches.append(f"sha_mismatch:{rel}")
        except zipfile.BadZipFile:
            return {"ok": False, "reason": "bad_zip_file", "mismatches": ["bad_zip_file"]}

        return {
            "ok": len(mismatches) == 0,
            "archive_path": str(archive_path),
            "manifest_path": str(manifest_path),
            "file_count": len(manifest_files),
            "mismatches": mismatches,
        }

    def restore_backup(
        self,
        archive_path: Path,
        target_root: Optional[Path] = None,
        dry_run: bool = False,
        force_overwrite_newer: bool = False,
        audit: Optional[AuditLogger] = None,
        caller: str = "admin",
        _inject_mid_restore_error: bool = False,
    ) -> Dict[str, Any]:
        """Conflict-aware, staging-verified, rollback-protected restore (F09 & F10)."""
        verify = self.verify_backup(archive_path)
        if not verify["ok"]:
            raise ValueError(f"备份校验未通过，终止恢复：{verify}")

        archive_path = Path(archive_path).resolve()
        manifest_path = archive_path.with_name(f"{archive_path.stem}.manifest.json")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        dest_root = (target_root or self.root_dir).resolve()
        manifest_files: Dict[str, Any] = manifest["files"]

        # Step 1: Compute target manifest & detect conflicts with legitimate newer/modified files (F09)
        conflicts: List[Dict[str, Any]] = []
        target_existing_files: List[Path] = []
        with zipfile.ZipFile(archive_path, "r") as zf:
            for rel, meta in manifest_files.items():
                out_path = (dest_root / rel).resolve()
                out_path.relative_to(dest_root)
                if not out_path.is_file():
                    continue
                target_existing_files.append(out_path)
                cur_bytes = out_path.read_bytes()
                cur_sha = sha256_bytes(cur_bytes)
                if cur_sha == meta["sha256"]:
                    continue
                # Check if target Markdown is a valid (non-corrupted) newer or legitimately edited version
                if rel.casefold().endswith(".md"):
                    cur_ver = _extract_valid_doc_version(cur_bytes)
                    bak_ver = meta.get("version")
                    if bak_ver is None:
                        bak_ver = _extract_valid_doc_version(zf.read(rel))
                    if cur_ver is not None:
                        if bak_ver is not None and cur_ver > bak_ver:
                            conflicts.append(
                                {
                                    "path": rel,
                                    "reason": "target_version_newer_than_backup",
                                    "target_version": cur_ver,
                                    "backup_version": bak_ver,
                                }
                            )
                        else:
                            conflicts.append(
                                {
                                    "path": rel,
                                    "reason": "target_valid_file_differs_from_backup",
                                    "target_version": cur_ver,
                                    "backup_version": bak_ver,
                                }
                            )

        if conflicts and not force_overwrite_newer:
            if audit is not None:
                audit.record(
                    caller=caller,
                    action="memory.restore",
                    resource=archive_path.name,
                    sensitivity="L2",
                    result="DENY",
                    reason=f"restore_conflicts_detected:{len(conflicts)}",
                )
            raise ConflictError(
                f"恢复已中止：目标目录存在 {len(conflicts)} 个更新或已合法修改的记忆文件（禁止静默覆盖）。"
                f"冲突项：{[c['path'] for c in conflicts]}。如需强制覆盖请显式确认 force_overwrite_newer=True。"
            )

        if dry_run:
            return {
                "ok": True,
                "dry_run": True,
                "target_root": str(dest_root),
                "would_restore_count": len(manifest_files),
                "conflicts": conflicts,
            }

        # Step 2: Create isolated pre-restore safety snapshot before modifying any target files (F09)
        pre_restore_snapshot: Optional[Dict[str, Any]] = None
        if target_existing_files:
            pre_restore_snapshot = self.create_backup(label="pre-restore", base_root=dest_root)

        # Step 3: Extract & verify ALL files in a temporary staging directory first (F09)
        staging_dir = Path(tempfile.mkdtemp(prefix="brain_restore_stage_"))
        try:
            staged_files: Dict[str, Path] = {}
            with zipfile.ZipFile(archive_path, "r") as zf:
                for rel, meta in manifest_files.items():
                    if not _is_safe_zip_member(rel):
                        raise ValueError(f"备份归档包含非法路径：{rel}")
                    st_path = (staging_dir / rel).resolve()
                    st_path.relative_to(staging_dir.resolve())
                    st_path.parent.mkdir(parents=True, exist_ok=True)
                    data = zf.read(rel)
                    st_path.write_bytes(data)
                    if sha256_file(st_path) != meta["sha256"]:
                        raise ValueError(f"暂存区 SHA-256 校验失败：{rel}")
                    staged_files[rel] = st_path

            # Step 4: Audit PRE_COMMIT before mutating target_root
            if audit is not None:
                audit.record(
                    caller=caller,
                    action="memory.restore.pre_commit",
                    resource=archive_path.name,
                    sensitivity="L2",
                    result="ALLOW",
                    reason=f"files={len(staged_files)}",
                    before_sha256=pre_restore_snapshot["archive_sha256"] if pre_restore_snapshot else None,
                    after_sha256=manifest["archive_sha256"],
                )

            # Step 5: Apply staged files with automatic rollback on mid-restore error
            dest_root.mkdir(parents=True, exist_ok=True)
            verified_hashes: Dict[str, str] = {}
            applied_count = 0
            try:
                for rel, st_path in staged_files.items():
                    if _inject_mid_restore_error and applied_count == 1:
                        raise IOError("SIMULATED_MID_RESTORE_FAILURE")
                    out_path = (dest_root / rel).resolve()
                    out_path.relative_to(dest_root)
                    out_path.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(st_path, out_path)
                    actual_sha = sha256_file(out_path)
                    if actual_sha != manifest_files[rel]["sha256"]:
                        raise ValueError(f"恢复后 SHA-256 校验失败：{rel}")
                    verified_hashes[rel] = actual_sha
                    applied_count += 1
            except Exception as exc:
                # Rollback automatically from pre-restore snapshot!
                if pre_restore_snapshot is not None:
                    snap_zip = Path(pre_restore_snapshot["archive_path"])
                    with zipfile.ZipFile(snap_zip, "r") as rzf:
                        for rname in rzf.namelist():
                            if _is_safe_zip_member(rname):
                                rout = (dest_root / rname).resolve()
                                rout.relative_to(dest_root)
                                rout.parent.mkdir(parents=True, exist_ok=True)
                                rout.write_bytes(rzf.read(rname))
                if audit is not None:
                    audit.record(
                        caller=caller,
                        action="memory.restore.rollback",
                        resource=archive_path.name,
                        sensitivity="L2",
                        result="ERROR",
                        reason=f"rolled_back_after:{type(exc).__name__}",
                    )
                raise

            if audit is not None:
                audit.record(
                    caller=caller,
                    action="memory.restore",
                    resource=archive_path.name,
                    sensitivity="L2",
                    result="ALLOW",
                    reason=f"restored={len(verified_hashes)}",
                    after_sha256=manifest["archive_sha256"],
                )

            return {
                "ok": True,
                "dry_run": False,
                "target_root": str(dest_root),
                "restored_count": len(verified_hashes),
                "verified_sha256_count": len(verified_hashes),
                "pre_restore_snapshot": pre_restore_snapshot["archive_path"] if pre_restore_snapshot else None,
                "verified_files": verified_hashes,
            }
        finally:
            shutil.rmtree(staging_dir, ignore_errors=True)

    def generate_sha256_inventory(self, output_path: Path, exclude_prefixes: Optional[List[str]] = None) -> Dict[str, Any]:
        # Wave B2: Default public inventory excludes runtime audit logs, backups, git metadata,
        # local admin verifier, and L2 sensitive memory (brain/private/ belongs in protected manifest only).
        excludes = exclude_prefixes or [".git/", "backups/", "__pycache__/", "audit/", "brain/private/", "brain/.obsidian/"]
        entries: List[Dict[str, Any]] = []
        for p in sorted(self.root_dir.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(self.root_dir).as_posix()
            if rel == "gateway/config/admin_auth.json":
                continue
            if any(rel.startswith(ex) or f"/{ex}" in rel or "__pycache__" in rel for ex in excludes):
                continue
            if p.resolve() == output_path.resolve():
                continue
            entries.append(
                {
                    "path": rel,
                    "size_bytes": p.stat().st_size,
                    "sha256": sha256_file(p),
                }
            )
        payload = {
            "manifest_version": "1.1.1",
            "generated_at": now_iso(),
            "file_count": len(entries),
            "files": entries,
        }
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return payload
