# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
Startup validation of the VirusTotal and ThreatLabs API keys.

Each configured key is checked once at startup. On a terminal, a definitively unusable key
offers an interactive menu to replace it, continue, or exit. In a non-interactive session
the run continues with the key, after logging an ERROR (see below).

Logging: everything is printed for the user. These outcomes are also logged at INFO, so
they are recorded when logging is configured: an indeterminate result, a key that could not
be saved, and the menu ending with "continue" or EOF. INFO is below the
WARNING threshold of Python's fallback handler, so when logging isn't configured nothing is
shown twice. Prompts, progress, menu feedback and successes are printed only.
An unusable key in a non-interactive session is logged at ERROR, so it reaches stderr even
without logging configured (alongside the printed message), because nobody can respond to it.
"""

from __future__ import annotations

import logging
import os
import sys
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from .config_manager import THREATLABS_KEY_ENV, VIRUSTOTAL_KEY_ENV, ConfigManager, get_env_key

if TYPE_CHECKING:
    from ..security.key_check import KeyCheckResult

logger = logging.getLogger(__name__)


class _KeyChecker(Protocol):
    """Structural type satisfied by VirusTotalAnalyzer and ThreatLabsScanner.

    test_connection() returns a KeyCheckResult (contract documented in
    src/security/key_check.py) and handles its own runtime errors. Errors building the
    checker (bad import, broken constructor) are programming errors and propagate.
    """
    def test_connection(self) -> KeyCheckResult:
        """Check the key against the service."""


# The scanners are imported inside these factories, as elsewhere in src.core, so importing
# src (e.g. from configure.py) doesn't load the whole src.security package.

def _virustotal_checker(key: str) -> _KeyChecker:
    """Build a VirusTotal analyzer for a key-only check (submit_new=False never needs curl)."""
    from ..security.virustotal_analyzer import VirusTotalAnalyzer
    return VirusTotalAnalyzer(api_key=key, submit_new=False)


def _threatlabs_checker(key: str) -> _KeyChecker:
    """Build a ThreatLabs scanner for a key-only check."""
    from ..security.threatlabs_scanner import ThreatLabsScanner
    return ThreatLabsScanner(api_key=key)


@dataclass(frozen=True)
class _KeyService:
    """Everything the key-validation flow needs to know about one service."""
    name: str
    env_var: str
    make_checker: Callable[[str], _KeyChecker]
    save_key: Callable[[ConfigManager, str], None]
    rejected_hint: str = ""


_VIRUSTOTAL = _KeyService(
    name='VirusTotal',
    env_var=VIRUSTOTAL_KEY_ENV,
    make_checker=_virustotal_checker,
    save_key=ConfigManager.set_virustotal_key,
)
_THREATLABS = _KeyService(
    name='ThreatLabs',
    env_var=THREATLABS_KEY_ENV,
    make_checker=_threatlabs_checker,
    save_key=ConfigManager.set_threatlabs_key,
    rejected_hint="ThreatLabs keys expire every 30 days — this is a common cause of failures.",
)


def _persist_key(config: ConfigManager, service: _KeyService, new_key: str, from_env: bool) -> bool:
    """Write or activate a validated key.

    When the original key came from an env var, only os.environ is updated; the config
    file is left untouched so the replacement stays in the environment where it belongs.
    Otherwise the key is set on config and save_config() is called.
    Returns False when save_config() didn't write the file (the write or its backup
    failed); the key is still set on the shared config object, so it is in use for this
    session either way.
    """
    if from_env:
        os.environ[service.env_var] = new_key
        return True
    service.save_key(config, new_key)
    if config.save_config():
        return True
    logger.info("Could not write the %s API key to the config file — in use for this session only", service.name)
    return False


def _activate_new_key(config: ConfigManager, service: _KeyService, new_key: str, from_env: bool,
                      message: str) -> None:
    """Persist a validated key and tell the user, in one message, where it now lives."""
    note = f" ({message})" if message else ""
    if not _persist_key(config, service, new_key, from_env):
        print(f"  ✅ Key valid{note}, but the config file could not be written — in use for this session only.")
    elif from_env:
        print(f"  ✅ Key valid{note}. ${service.env_var} updated for this session only.")
        print("     Update your shell profile to make the new key permanent.")
    else:
        print(f"  ✅ Key valid and saved{note}.")


def _prompt_new_key(config: ConfigManager, service: _KeyService, from_env: bool) -> bool:
    """Prompt for a new API key, validate it, and activate it if valid.

    Returns True when the new key validated (caller should close the menu), including
    when the config file write failed — the key is still in use for this session.
    Returns False to keep the menu loop running (bad key, empty entry, indeterminate).
    EOFError from input and KeyboardInterrupt are not caught here — they propagate
    to _run_key_prompt's loop handler.
    """
    # Visible input, as in configure.py: getpass hides the paste, so it looks like nothing was entered
    new_key = input(f"  New {service.name} API key (input is visible): ").strip()
    if not new_key:
        print("  No key entered — try again or choose another option.")
        return False

    # Full line, so a message printed while saving (e.g. by save_config) can't land mid-line
    print("  Validating new key...")
    result = service.make_checker(new_key).test_connection()
    if result.valid is True:
        _activate_new_key(config, service, new_key, from_env, result.message)
    elif result.valid is False:
        print(f"  ❌ New key also invalid ({result.message}). Try again or choose another option.")
    else:
        logger.info("Could not verify new %s API key (%s) — not saved", service.name, result.message)
        print(f"  ⚠️  Could not verify key ({result.message}) — not saved. Try again or continue.")
    return result.valid is True


def _run_key_prompt(config: ConfigManager, service: _KeyService, from_env: bool) -> None:
    """Run the interactive key-replacement loop (caller ensures stdin is a tty)."""
    while True:
        try:
            choice = input("\n  Select [1/2/3]: ").strip()
            if choice == '1':
                if _prompt_new_key(config, service, from_env):
                    return
            elif choice == '2':
                logger.info("Invalid %s API key — user chose to continue", service.name)
                print(f"  Continuing with the existing invalid {service.name} key.")
                return
            elif choice == '3':
                print("\nExiting. Run 'python3 configure.py' to update your API keys.")
                sys.exit(1)
            else:
                print("  Invalid choice — please enter 1, 2, or 3.")
        except KeyboardInterrupt:
            print("\n\nInterrupted.")
            sys.exit(130)
        except EOFError:
            # Treat closed input like option 3 — never continue silently with a proven-bad key
            logger.info("Invalid %s API key — EOF on prompt; exiting", service.name)
            print("\n\nEOF on prompt — exiting. Run 'python3 configure.py' to update your API keys.")
            sys.exit(1)


def _handle_rejected_key(config: ConfigManager, service: _KeyService, from_env: bool,
                         result: KeyCheckResult) -> None:
    """Explain a definitively unusable key and, on a terminal, offer to replace it.

    The service's hint (e.g. ThreatLabs key expiry) is shown only when the service rejected
    the key, not when the key failed the local format check and was never sent.
    """
    print(f"❌ {result.message}")
    if service.rejected_hint and result.rejected_by_service:
        print(f"\n  ℹ️  {service.rejected_hint}")
    if not sys.stdin.isatty():
        logger.error("Invalid %s API key — cannot prompt in non-interactive session; scanning will not work",
                     service.name)
        print(f"  ⚠️  stdin is not a terminal — continuing with the existing invalid {service.name} key.")
        return
    if from_env:
        print(f"\n  ⚠️  This key comes from the ${service.env_var} environment variable.")
        print(f"     If you enter a replacement below, ${service.env_var} will be updated for this session.")
        print("     Update your shell profile to make the change permanent.")
    print("\n  Options:")
    print(f"    1. Enter a new {service.name} API key")
    if result.rejected_by_service:
        print("    2. Continue anyway (scanning will likely fail with auth errors)")
    else:
        print("    2. Continue anyway (scanning with this key will not work)")
    print("    3. Exit")
    _run_key_prompt(config, service, from_env)


def _validate_single_key(config: ConfigManager, service: _KeyService, key: str) -> None:
    """Test one API key and prompt to replace it if it is definitively invalid.

    Args:
        config: ConfigManager instance
        service: The service the key belongs to
        key: The API key to test (pre-fetched by caller to avoid double-read)
    """
    # get_env_key() is the same function get_*_key() uses, so this matches the key's real source
    from_env = bool(get_env_key(service.env_var))

    print(f"  Checking {service.name} key... ", end='', flush=True)
    try:
        result = service.make_checker(key).test_connection()
    except KeyboardInterrupt:
        print("\n\nInterrupted.")
        sys.exit(130)

    if result.valid is True:
        note = f" ({result.message})" if result.message else ""
        print(f"✅ Valid{note}")
    elif result.valid is False:
        _handle_rejected_key(config, service, from_env, result)
    else:
        # Indeterminate — don't prompt to replace a potentially good key
        logger.info("Could not verify %s API key (%s) — continuing", service.name, result.message)
        print(f"⚠️  Could not verify ({result.message}) — continuing, but scanning may fail.")


def validate_api_keys(config: ConfigManager) -> None:
    """Check the VirusTotal key (if set) and the ThreatLabs key (if set and ThreatLabs is enabled).

    Prompts to replace a key only when it is definitively invalid.
    """
    vt_key = config.get_virustotal_key()
    tl_key = config.get_threatlabs_key() if config.is_threatlabs_enabled() else ''

    if not vt_key and not tl_key:
        return

    print("\n🔑 Validating API keys...")
    if vt_key:
        _validate_single_key(config, _VIRUSTOTAL, vt_key)
    if tl_key:
        _validate_single_key(config, _THREATLABS, tl_key)
