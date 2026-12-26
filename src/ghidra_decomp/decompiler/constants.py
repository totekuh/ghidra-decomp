"""Shared constants for the decompiler package."""

from __future__ import annotations

PROJECT_NAME = "project"

STATUS_SUCCESS = "success"
STATUS_FALLBACK = "fallback"
STATUS_FAILED = "failed"
STATUS_EXTERNAL = "external"
STATUSES = (STATUS_SUCCESS, STATUS_FALLBACK, STATUS_FAILED, STATUS_EXTERNAL)

TYPE_USAGE_LIMIT = 200
