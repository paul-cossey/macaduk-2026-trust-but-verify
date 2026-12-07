# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
Configuration manager for InstallAudit.

Handles reading/writing configuration from ~/.install_audit.json
"""

import copy
import os
import json
import sys
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Optional, TypeVar, Union, overload

# Environment variables that override the API keys in the config file
VIRUSTOTAL_KEY_ENV = 'VIRUSTOTAL_API_KEY'
THREATLABS_KEY_ENV = 'THREATLABS_API_KEY'

# A value in the config file (JSON)
ConfigValue = Union[str, int, float, bool, list, dict, None]
T = TypeVar('T', bound=ConfigValue)

# Default configuration file path
CONFIG_FILE = Path.home() / '.install_audit.json'

# Default configuration structure
DEFAULT_CONFIG = {
    'api_keys': {
        'virustotal': '',
        'threatlabs': ''
    },
    'features': {
        'extract_icon': True,
        'create_ea': True,
        'ea_license_header': True,
        'ea_custom_header': '',
        'enable_threatlabs_scan': True,
        'knockknock_use_virustotal': False,
        'auto_create_profiles': True,
        'auto_install_dragged_media': False
    },
    'defaults': {
        'log_lookback_minutes': 20,
        'catalog': 'testing',
        'munki_manifest_name': 'auto-update',
        'save_location': '~/Downloads',
        'profile_organization': '',
        'profile_identifier_prefix': '',
        'installation_method': 'munki_local',
        'report_title': 'InstallAudit Software Title Installation Test Report'
    }
}


def _stripped(value: object) -> str:
    """Return value stripped of surrounding whitespace; non-strings (e.g. a number typed
    into the config file) and None are treated as unset and return ''."""
    return value.strip() if isinstance(value, str) else ''


def _write_private_json(path: Path, data: dict[str, Any]) -> None:
    """Write data as JSON to path; see _write_private_bytes."""
    _write_private_bytes(path, json.dumps(data, indent=2).encode('utf-8'))


def _write_private_bytes(path: Path, data: bytes) -> None:
    """Atomically write data to path, readable and writable only by its owner (it holds API keys).

    The data goes to a temp file in the same directory, which tempfile creates 0600 with an
    unpredictable name. It is fsynced so it is fully on disk before os.replace() renames it
    over the target: a failed write never touches the existing file, and a crash leaves
    either the old file or the new one. A symlinked path is resolved first, so the link is kept.
    When running as root, it keeps the file's existing owner, or raises without writing if it
    can't (see _keep_owner).
    """
    target = path.resolve()
    with tempfile.NamedTemporaryFile(dir=target.parent, prefix=f'.{target.name}.', suffix='.tmp',
                                     delete=False) as f:
        try:
            if os.geteuid() == 0:
                _keep_owner(f.fileno(), target)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.replace(f.name, target)
        except BaseException:
            _remove_temp_file(f.name)
            raise


def _keep_owner(fd: int, target: Path) -> None:
    """Give the temp file the owner of the file it replaces, or of its directory for a new file.

    Called only when running as root (typically via sudo), so the config stays owned by the
    user instead of becoming root-owned and unreadable to the next unprivileged run. If
    ownership can't be changed (e.g. a root-squashed NFS home), it raises OSError, so the
    write fails and the existing file is left as it was.
    """
    st = (target if target.exists() else target.parent).stat()
    try:
        os.fchown(fd, st.st_uid, st.st_gid)
    except OSError as e:
        raise OSError(f"couldn't keep the owner of {target} ({e}), so it was not written; "
                      "run without sudo to save it") from e


def _remove_temp_file(name: str) -> None:
    """Delete a leftover temp file, warning if that fails (it may hold API keys)."""
    try:
        os.unlink(name)
    except OSError as e:
        print(f"Warning: could not remove temporary file {name}: {e}", file=sys.stderr)


def get_env_key(env_var: str) -> str:
    """Return the API key in env_var, stripped; '' when unset or blank.

    A blank env var is treated as unset, so the config file key is used instead.
    Shared by the get_*_key() methods and by callers that need to know where a key came from.
    """
    return _stripped(os.environ.get(env_var))


class ConfigManager:
    """Manages configuration file for InstallAudit."""

    def __init__(self, config_path: Optional[Path] = None) -> None:
        """
        Initialize config manager.

        Args:
            config_path: Path to config file (defaults to ~/.install_audit.json)
        """
        self.config_path = config_path or CONFIG_FILE
        # Set when the existing file couldn't be fully used, so the next save backs it up first
        self._backup_before_save = False
        self.config = self._load_config()

    def _load_config(self) -> dict[str, Any]:
        """
        Load configuration from file.

        Returns:
            Configuration dictionary
        """
        if not self.config_path.exists():
            # Create default config file
            self._create_default_config()
            return copy.deepcopy(DEFAULT_CONFIG)

        try:
            with open(self.config_path, 'r') as f:
                config = json.load(f)

            # Merge with defaults to ensure all keys exist
            return self._merge_with_defaults(config)

        except Exception as e:
            print(f"Warning: Error loading config from {self.config_path}: {e}", file=sys.stderr)
            print("Using default configuration", file=sys.stderr)
            self._backup_before_save = True
            return copy.deepcopy(DEFAULT_CONFIG)

    def _merge_with_defaults(self, config: object) -> dict[str, Any]:
        """
        Merge user config with defaults to ensure all keys exist.

        Known sections are merged over a deep copy of the defaults, so DEFAULT_CONFIG is
        never mutated. Unknown top-level sections are kept silently, so save_config() doesn't
        drop them. A known section that isn't a dict, or a file that isn't a JSON object
        (including null, a list or a number), prints a warning, uses the defaults for it and
        makes the next save_config() back the file up.

        Args:
            config: Parsed JSON content of the config file

        Returns:
            Merged configuration
        """
        merged: dict[str, Any] = copy.deepcopy(DEFAULT_CONFIG)
        if not isinstance(config, dict):
            # e.g. the file holds a JSON list — nothing to merge
            print(f"Warning: {self.config_path} doesn't hold a JSON object — using default configuration",
                  file=sys.stderr)
            self._backup_before_save = True
            return merged
        for section, values in config.items():
            if section not in merged:
                merged[section] = values
            elif isinstance(values, dict):
                merged[section].update(values)
            else:
                print(f"Warning: ignoring invalid '{section}' section in {self.config_path} — using its defaults",
                      file=sys.stderr)
                self._backup_before_save = True
        self._warn_non_string_keys(merged['api_keys'])
        return merged

    def _warn_non_string_keys(self, api_keys: dict[str, Any]) -> None:
        """Warn about service keys in api_keys that aren't strings; they are treated as unset."""
        for service in DEFAULT_CONFIG['api_keys']:
            value = api_keys.get(service)
            if value is not None and not isinstance(value, str):
                print(f"Warning: api_keys.{service} in {self.config_path} must be a quoted string, "
                      f"found {type(value).__name__} — treating it as unset", file=sys.stderr)

    def _create_default_config(self) -> None:
        """Create default configuration file."""
        try:
            _write_private_json(self.config_path, DEFAULT_CONFIG)
            print(f"✅ Created default configuration file: {self.config_path}")
            print(f"📝 Please edit {self.config_path} to add your API keys")
        except Exception as e:
            print(f"Warning: Could not create config file {self.config_path}: {e}", file=sys.stderr)

    def save_config(self) -> bool:
        """Save current configuration to file (owner-only permissions, since it holds API keys).

        If the existing file couldn't be fully loaded, it is first copied to a new
        <name>.<timestamp>.bak, so the settings that were dropped aren't lost and earlier
        backups are kept. The save is refused if that copy fails.

        Returns:
            True if the file was written; False (after printing why) if the backup or the
            write failed.
        """
        if self._backup_before_save and self.config_path.exists():
            stamp = datetime.now().strftime('%Y%m%d-%H%M%S-%f')
            backup = self.config_path.with_name(f"{self.config_path.name}.{stamp}.bak")
            try:
                _write_private_bytes(backup, self.config_path.read_bytes())
            except Exception as e:
                print(f"Not saving: could not back up {self.config_path} to {backup}: {e}", file=sys.stderr)
                return False
            print(f"Backed up the previous config file to {backup}")
        # Clear now so a retry after a failed write doesn't back up the same file again
        # (a failed write never touches the original file)
        self._backup_before_save = False
        try:
            _write_private_json(self.config_path, self.config)
            return True
        except Exception as e:
            print(f"Error saving config to {self.config_path}: {e}", file=sys.stderr)
            return False

    @overload
    def get(self, *keys: str, default: T) -> T: ...

    @overload
    def get(self, *keys: str) -> ConfigValue: ...

    def get(self, *keys: str, default: ConfigValue = None) -> ConfigValue:
        """
        Get configuration value using nested keys.

        Args:
            *keys: Nested keys to traverse
            default: Default value if key not found

        Returns:
            Configuration value or default

        Example:
            config.get('api_keys', 'virustotal')
            config.get('features', 'extract_icon')
        """
        value = self.config
        for key in keys:
            if isinstance(value, dict) and key in value:
                value = value[key]
            else:
                return default
        return value

    def set(self, *keys: str, value: ConfigValue) -> None:
        """
        Set configuration value using nested keys.

        Args:
            *keys: Nested keys to traverse
            value: Value to set

        Example:
            config.set('api_keys', 'virustotal', value='abc123')
            config.set('features', 'extract_icon', value=False)
        """
        if len(keys) < 1:
            return

        # Navigate to parent dict
        current = self.config
        for key in keys[:-1]:
            if key not in current:
                current[key] = {}
            current = current[key]

        # Set the value
        current[keys[-1]] = value

    # Convenience methods for API keys
    def _get_api_key(self, service: str, env_var: str) -> str:
        """Return the stripped key from env_var if non-blank, else from api_keys.<service>."""
        return get_env_key(env_var) or _stripped(self.get('api_keys', service, default=''))

    def get_virustotal_key(self) -> str:
        """Get VirusTotal API key ($VIRUSTOTAL_API_KEY first, then the config file)."""
        return self._get_api_key('virustotal', VIRUSTOTAL_KEY_ENV)

    def get_threatlabs_key(self) -> str:
        """Get ThreatLabs API key ($THREATLABS_API_KEY first, then the config file)."""
        return self._get_api_key('threatlabs', THREATLABS_KEY_ENV)

    def _set_api_key(self, service: str, env_var: str, key: str) -> None:
        """Set api_keys.<service>, warning if env_var is set, since it takes precedence."""
        self.set('api_keys', service, value=key)
        if get_env_key(env_var):
            print(f"Warning: ${env_var} is set and takes precedence, so the {service} key for "
                  f"{self.config_path} won't be used — unset or update ${env_var}", file=sys.stderr)

    def set_virustotal_key(self, key: str) -> None:
        """Set VirusTotal API key (warns if $VIRUSTOTAL_API_KEY overrides it)."""
        self._set_api_key('virustotal', VIRUSTOTAL_KEY_ENV, key)

    def set_threatlabs_key(self, key: str) -> None:
        """Set ThreatLabs API key (warns if $THREATLABS_API_KEY overrides it)."""
        self._set_api_key('threatlabs', THREATLABS_KEY_ENV, key)

    # Convenience methods for features
    def is_icon_extraction_enabled(self) -> bool:
        """Check if icon extraction is enabled."""
        return self.get('features', 'extract_icon', default=True)

    def is_ea_creation_enabled(self) -> bool:
        """Check if EA creation is enabled."""
        return self.get('features', 'create_ea', default=True)

    def is_ea_license_header_enabled(self) -> bool:
        """Check if EA license header is enabled."""
        return self.get('features', 'ea_license_header', default=True)

    def get_ea_custom_header(self) -> str:
        """Get custom company name for EA license header."""
        return self.get('features', 'ea_custom_header', default='')

    def is_threatlabs_enabled(self) -> bool:
        """Check if ThreatLabs scanning is enabled."""
        return self.get('features', 'enable_threatlabs_scan', default=True)

    def is_knockknock_virustotal_enabled(self) -> bool:
        """Check if KnockKnock VirusTotal integration is enabled."""
        return self.get('features', 'knockknock_use_virustotal', default=False)

    def is_auto_create_profiles_enabled(self) -> bool:
        """Check if automatic configuration profile creation is enabled."""
        return self.get('features', 'auto_create_profiles', default=True)

    def is_auto_install_enabled(self) -> bool:
        """Check if automatic installation of dragged media is enabled."""
        return self.get('features', 'auto_install_dragged_media', default=False)

    def get_default_log_lookback_minutes(self) -> int:
        """Get default log lookback period in minutes."""
        return self.get('defaults', 'log_lookback_minutes', default=20)

    def get_default_catalog(self) -> str:
        """Get default Munki catalog name."""
        return self.get('defaults', 'catalog', default='testing')

    def get_munki_manifest_name(self) -> str:
        """Get Munki manifest filename (without .plist extension)."""
        return self.get('defaults', 'munki_manifest_name', default='auto-update')

    def get_default_save_location(self) -> str:
        """Get default save location for reports and profiles."""
        return self.get('defaults', 'save_location', default='~/Downloads')

    def get_profile_organization(self) -> str:
        """Get profile organization name."""
        return self.get('defaults', 'profile_organization', default='')

    def get_profile_identifier_prefix(self) -> str:
        """Get profile identifier prefix (reverse domain)."""
        return self.get('defaults', 'profile_identifier_prefix', default='')

    def get_installation_method(self) -> str:
        """Get installation method (munki_local, manual, or munki_standard)."""
        return self.get('defaults', 'installation_method', default='munki_local')

    def get_report_title(self) -> str:
        """Get markdown report title."""
        return self.get('defaults', 'report_title', default='InstallAudit Software Title Installation Test Report')

    def print_config(self) -> None:
        """Print current configuration (masking API keys)."""
        print("\n" + "=" * 60)
        print("Current Configuration")
        print("=" * 60)
        print(f"\nConfig file: {self.config_path}")
        print("\nAPI Keys:")

        vt_key = self.get_virustotal_key()
        tl_key = self.get_threatlabs_key()

        print(f"  VirusTotal: {'*' * 20 if vt_key else '(not set)'}")
        print(f"  ThreatLabs: {'*' * 20 if tl_key else '(not set)'}")

        print("\nFeatures:")
        print(f"  Extract Icon:            {self.is_icon_extraction_enabled()}")
        print(f"  Create EA:               {self.is_ea_creation_enabled()}")
        print(f"  EA License Header:       {self.is_ea_license_header_enabled()}")
        print(f"  Auto Create Profiles:    {self.is_auto_create_profiles_enabled()}")
        print(f"  Auto Install Media:      {self.is_auto_install_enabled()}")

        custom_header = self.get_ea_custom_header()
        if custom_header:
            print(f"  EA Company Name:         '{custom_header}'")
        else:
            print("  EA Company Name:         (not set)")

        print(f"  ThreatLabs Scanning:     {self.is_threatlabs_enabled()}")
        print(f"  KnockKnock VirusTotal:   {self.is_knockknock_virustotal_enabled()}")

        print("\nDefaults:")
        print(f"  Installation Method:     {self.get_installation_method()}")
        print(f"  Log Lookback (minutes):  {self.get_default_log_lookback_minutes()}")
        print(f"  Catalog:                 {self.get_default_catalog()}")
        print(f"  Munki Manifest:          {self.get_munki_manifest_name()}")
        print(f"  Report Title:            {self.get_report_title()}")
        print()


# Global config instance
_config_instance = None


def get_config(reload: bool = False) -> ConfigManager:
    """
    Get global config instance.

    Args:
        reload: If True, reload config from file

    Returns:
        ConfigManager instance
    """
    global _config_instance

    if _config_instance is None or reload:
        _config_instance = ConfigManager()

    return _config_instance
