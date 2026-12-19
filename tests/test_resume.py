"""Unit tests for resume index loading error handling."""

from __future__ import annotations

import logging

from ghidra_decomp.decompiler.setup.resume import load_resume_index


def test_missing_directory_returns_empty_no_warning(tmp_path, caplog):
    """Missing previous run directory returns {} with no WARNING."""
    missing = tmp_path / "nonexistent"
    with caplog.at_level(logging.DEBUG, logger="ghidra_decomp.decompiler.setup.resume"):
        result = load_resume_index(missing, {"sha256": "abc123"})

    assert result == {}
    assert not any(r.levelno >= logging.WARNING for r in caplog.records)


def test_corrupt_manifest_returns_empty_with_warning(tmp_path, caplog):
    """Corrupt JSON in manifest.json returns {} with WARNING logged."""
    (tmp_path / "manifest.json").write_text("{invalid json", encoding="utf-8")
    (tmp_path / "functions.json").write_text("[]", encoding="utf-8")

    with caplog.at_level(
        logging.WARNING, logger="ghidra_decomp.decompiler.setup.resume"
    ):
        result = load_resume_index(tmp_path, {"sha256": "abc123"})

    assert result == {}
    assert any(
        "corrupt resume index" in r.message and r.levelno >= logging.WARNING
        for r in caplog.records
    )


def test_corrupt_functions_json_returns_empty_with_warning(tmp_path, caplog):
    """Corrupt functions.json also triggers the JSONDecodeError path."""
    (tmp_path / "manifest.json").write_text("{}", encoding="utf-8")
    (tmp_path / "functions.json").write_text("not json", encoding="utf-8")

    with caplog.at_level(
        logging.WARNING, logger="ghidra_decomp.decompiler.setup.resume"
    ):
        result = load_resume_index(tmp_path, {"sha256": "abc123"})

    assert result == {}
    assert any(
        "corrupt resume index" in r.message and r.levelno >= logging.WARNING
        for r in caplog.records
    )
