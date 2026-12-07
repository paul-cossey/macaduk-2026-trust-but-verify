# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
Finding severities and risk levels, shared by the install media, capability and uninstall checks.

Severities (on findings): info < low < medium < high < critical.
Risk levels (on an analysis): Low, Medium, High, Critical - or Incomplete when the analysis couldn't look at
everything it should have, which is never treated as safe.
"""

from collections.abc import Iterable

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]

RISK_LOW = "Low"
RISK_MEDIUM = "Medium"
RISK_HIGH = "High"
RISK_CRITICAL = "Critical"
RISK_INCOMPLETE = "Incomplete"

# Risk levels that already outrank an incomplete analysis, and those that need confirmation before installing
SERIOUS_RISK_LEVELS = (RISK_HIGH, RISK_CRITICAL)
CONFIRM_RISK_LEVELS = (*SERIOUS_RISK_LEVELS, RISK_INCOMPLETE)


def severity_rank(severity: str) -> int:
    """Position of severity in SEVERITY_ORDER (unknown severities rank lowest)."""
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else 0


def risk_level(severities: Iterable[str], incomplete: bool = False) -> str:
    """
    Overall risk: the highest severity found, as a risk level.

    An incomplete analysis is 'Incomplete' unless it already found something high or critical.
    """
    top = max(severities, key=severity_rank, default="info")
    level = {"critical": RISK_CRITICAL, "high": RISK_HIGH, "medium": RISK_MEDIUM}.get(top, RISK_LOW)
    return RISK_INCOMPLETE if incomplete and level not in SERIOUS_RISK_LEVELS else level
