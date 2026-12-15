"""Corpus identity, staging, publication, backup and recovery."""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import shutil
import tempfile
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

from .filesystem import (
    _try_atomic_exchange,
    destination_lock,
    file_lock,
    fsync_directory,
)

SCHEMA_VERSION = 10
CORPUS_OWNER = "ghidra-decomp"

OWNED_SCHEMA_VERSIONS = frozenset({2, 3, 4, 5, 6, 7, 8, 9, SCHEMA_VERSION})


@dataclass(frozen=True)
class DestinationState:
    """Identity of a destination checked before a long-running export."""

    exists: bool
    device: int | None = None
    inode: int | None = None
    mode: int | None = None
    group: int | None = None


def sha256_file(path: Path) -> str:
    """Return the SHA-256 digest of a file without loading it into memory."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot_input(source: Path, destination: Path) -> dict[str, Any]:
    """Copy an input once and return the identity of the exact copied bytes."""
    source_path = source.resolve()
    digest = hashlib.sha256()
    size = 0
    with source_path.open("rb") as input_stream, destination.open("xb") as snapshot:
        for chunk in iter(lambda: input_stream.read(1024 * 1024), b""):
            snapshot.write(chunk)
            digest.update(chunk)
            size += len(chunk)
        snapshot.flush()
        os.fsync(snapshot.fileno())
    return {"path": str(source_path), "sha256": digest.hexdigest(), "size": size}


def build_fingerprint(
    input_identity: Path | Mapping[str, Any], analysis: dict[str, Any]
) -> dict[str, Any]:
    """Build the complete, canonical input and analysis fingerprint."""
    if isinstance(input_identity, Path):
        input_data = {
            "path": str(input_identity.resolve()),
            "sha256": sha256_file(input_identity),
            "size": input_identity.stat().st_size,
        }
    else:
        input_data = dict(input_identity)
    fingerprint: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "input": input_data,
        "analysis": analysis,
    }
    hash_input = {key: value for key, value in input_data.items() if key != "path"}
    canonical = json.dumps(
        {**fingerprint, "input": hash_input},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    fingerprint["sha256"] = hashlib.sha256(canonical).hexdigest()
    return fingerprint


def _owned_complete_manifest(output: Path) -> bool:
    manifest_path = output / "manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        logger.warning("failed to read or parse manifest.json", exc_info=True)
        return False
    return (
        isinstance(manifest, dict)
        and manifest.get("schema_version") in OWNED_SCHEMA_VERSIONS
        and manifest.get("status") == "complete"
        and isinstance(manifest.get("tool"), dict)
        and manifest["tool"].get("name") == CORPUS_OWNER
        and isinstance(manifest.get("input"), dict)
        and isinstance(manifest.get("fingerprints"), dict)
        and isinstance(manifest.get("indexes"), dict)
        and not (output / ".run-state.json").exists()
    )


def validate_destination(output: Path) -> DestinationState:
    """Reject destinations that are neither empty nor owned complete corpora."""
    if not output.exists():
        return DestinationState(exists=False)
    if not output.is_dir():
        raise ValueError(f"Output path is not a directory: {output}")

    entries = {path.name for path in output.iterdir()}
    if entries and not _owned_complete_manifest(output):
        raise ValueError(
            f"Refusing to replace incomplete or unowned output directory: {output}"
        )

    stat = output.stat()
    return DestinationState(
        exists=True,
        device=stat.st_dev,
        inode=stat.st_ino,
        mode=stat.st_mode & 0o7777,
        group=stat.st_gid,
    )


def _backup_directories(output: Path) -> list[Path]:
    """Find backups using a literal prefix, not a user-controlled glob pattern."""
    prefix = f".{output.name}.backup-"
    return [
        path
        for path in output.parent.iterdir()
        if path.name.startswith(prefix)
        and path.is_dir()
        and _owned_complete_manifest(path)
    ]


def _backup_generation(output: Path, backup: Path) -> int:
    prefix = f".{output.name}.backup-"
    generation = backup.name[len(prefix) :].split("-", 1)[0]
    try:
        return int(generation)
    except ValueError:
        logger.warning("failed to parse backup generation number", exc_info=True)
        return -1


def staging_prefix(output: Path) -> str:
    """Return the literal prefix shared by every staging sibling of an output."""
    return f".{output.name}.staging-"


def _staging_lock_path(staging: Path) -> Path:
    """Return the ownership lock beside a staging directory."""
    return staging.parent / f"{staging.name}.lock"


def _staging_directories(output: Path) -> list[Path]:
    """Find staging siblings using a literal prefix, not a user-controlled glob."""
    prefix = staging_prefix(output)
    return [
        path
        for path in output.parent.iterdir()
        if path.name.startswith(prefix) and path.is_dir()
    ]


def staging_lock(staging: Path) -> contextlib.AbstractContextManager[None]:
    """Hold ownership of a staging directory for the lifetime of a run."""
    from contextlib import contextmanager as _cm

    @_cm
    def _lock() -> Iterator[None]:
        lock_path = _staging_lock_path(staging)
        try:
            with file_lock(lock_path, blocking=False) as acquired:
                if not acquired:
                    raise ValueError(f"Staging directory is already owned: {staging}")
                yield
        finally:
            lock_path.unlink(missing_ok=True)

    return _lock()


def sweep_orphan_staging(output: Path) -> list[Path]:
    """Remove staging siblings abandoned by a killed run."""
    removed = []
    for staging in _staging_directories(output):
        lock_path = _staging_lock_path(staging)
        with file_lock(lock_path, blocking=False) as acquired:
            if not acquired:
                continue
            shutil.rmtree(staging, ignore_errors=True)
            if not staging.exists():
                removed.append(staging)
        if not staging.exists():
            lock_path.unlink(missing_ok=True)
    if removed:
        fsync_directory(output.parent)
    return removed


def recover_destination(output: Path) -> bool:
    """Restore an owned backup left by an interrupted publication."""
    with destination_lock(output):
        sweep_orphan_staging(output)
        if output.exists():
            return False
        backups = _backup_directories(output)
        if not backups:
            return False
        newest = max(backups, key=lambda path: _backup_generation(output, path))
        os.replace(newest, output)
        fsync_directory(output.parent)
        for stale in backups:
            if stale != newest:
                shutil.rmtree(stale, ignore_errors=True)
        fsync_directory(output.parent)
        return True


def publish_directory(
    staging: Path, output: Path, expected: DestinationState
) -> Path | None:
    """Atomically publish staging, restoring the prior corpus on failure."""
    with destination_lock(output):
        if not staging.is_dir() or not _owned_complete_manifest(staging):
            raise ValueError(
                f"Refusing to publish incomplete staging directory: {staging}"
            )
        current = validate_destination(output)
        if current != expected:
            raise ValueError(f"Output directory changed during export: {output}")

        staging.chmod(expected.mode if expected.mode is not None else 0o755)
        if expected.group is not None and hasattr(os, "chown"):
            try:
                os.chown(staging, -1, expected.group)
            except PermissionError:
                logger.debug("failed to chown staging directory", exc_info=True)

        backup: Path | None = None
        if current.exists:
            backup = Path(
                tempfile.mkdtemp(
                    prefix=f".{output.name}.backup-{time.time_ns()}-",
                    dir=output.parent,
                )
            )
            backup.rmdir()

        if backup is not None and _try_atomic_exchange(staging, output):
            fsync_directory(output.parent)
            try:
                shutil.rmtree(staging)
                fsync_directory(output.parent)
            except OSError:
                logger.warning(
                    "failed to remove staging directory after exchange", exc_info=True
                )
                try:
                    os.replace(staging, backup)
                    fsync_directory(output.parent)
                except OSError:
                    logger.warning(
                        "failed to move staging to backup after exchange failure",
                        exc_info=True,
                    )
                return backup
            return None

        old_moved = False
        new_moved = False
        try:
            if backup is not None:
                os.replace(output, backup)
                old_moved = True
                fsync_directory(output.parent)
            os.replace(staging, output)
            new_moved = True
            fsync_directory(output.parent)
        except BaseException as publication_error:
            rollback_errors = []
            if new_moved:
                try:
                    os.replace(output, staging)
                    fsync_directory(output.parent)
                    new_moved = False
                except BaseException as error:  # noqa: BLE001
                    rollback_errors.append(error)
            if old_moved and backup is not None and not output.exists():
                try:
                    os.replace(backup, output)
                    fsync_directory(output.parent)
                    old_moved = False
                except BaseException as error:  # noqa: BLE001
                    rollback_errors.append(error)
            for rollback_error in rollback_errors:
                publication_error.add_note(f"Rollback also failed: {rollback_error}")
            raise

        if backup is not None:
            try:
                shutil.rmtree(backup)
                fsync_directory(output.parent)
            except OSError:
                logger.warning("failed to clean up backup directory", exc_info=True)
                return backup
        return None
