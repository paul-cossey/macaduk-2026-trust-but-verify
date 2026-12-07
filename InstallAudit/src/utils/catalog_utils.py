# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""Helpers for reading a Munki catalog item."""

from typing import Any, Optional


def installs_entries(catalog_item: Optional[dict[str, Any]]) -> list[dict[str, Any]]:
    """The dictionaries in a catalog item's installs array ([] if it has none)."""
    installs = (catalog_item or {}).get("installs") or []
    return [entry for entry in installs if isinstance(entry, dict)]


def installs_paths(catalog_item: Optional[dict[str, Any]]) -> list[str]:
    """The paths in a catalog item's installs array, without trailing slashes."""
    return [str(entry["path"]).rstrip("/") for entry in installs_entries(catalog_item) if entry.get("path")]
