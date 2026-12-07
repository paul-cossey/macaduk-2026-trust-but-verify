# Copyright (c) 2026 Paul Cossey. All rights reserved.
# SPDX-License-Identifier: BSD-3-Clause
"""
Package analysis module for checking deprecated dependencies in PKG files.
"""

import subprocess
import os
import logging
from typing import Any, Optional

logger = logging.getLogger(__name__)


class PackageAnalyzer:
    """Analyzes PKG files for deprecated dependencies and other issues."""

    def __init__(self) -> None:
        """Initialize the PackageAnalyzer."""
        self.pkgcheck_script = os.path.join(
            os.path.dirname(__file__),
            'pkgcheck.sh'
        )
        self.cache_directory = '/Library/Managed Installs/Cache'

    def analyze_packages_in_cache(self) -> dict[str, Any]:
        """
        Analyze all packages in the Munki cache directory.

        Returns:
            Dict containing package analysis results
        """
        try:
            print("\n📦 Analyzing packages for deprecated dependencies...")

            if not os.path.exists(self.cache_directory):
                print(f"❌ Cache directory not found: {self.cache_directory}")
                return {"error": "Cache directory not found"}

            # Find all packages in cache
            packages_found, dmgs_found = self._find_cache_items()

            if not packages_found and not dmgs_found:
                print("ℹ️  No PKG or DMG files found in cache directory")
                return {"packages_found": 0, "analysis_results": []}

            print(f"📦 Found {len(packages_found)} PKG file(s) and {len(dmgs_found)} DMG file(s)")

            # Analyze PKG files directly, then DMG files (which may contain PKGs)
            analysis_results = []
            for item_path in packages_found + dmgs_found:
                print(f"🔍 Analyzing {os.path.basename(item_path)}...")
                result = self._analyze_single_package(item_path)
                if result:
                    analysis_results.append(result)

            total_issues, critical_issues = self._print_issue_summary(analysis_results)

            return {
                "packages_found": len(packages_found) + len(dmgs_found),
                "analysis_results": analysis_results,
                "total_issues": total_issues,
                "critical_issues": critical_issues
            }

        except Exception as e:
            logger.exception("Error analyzing packages")
            print(f"❌ Error analyzing packages: {e}")
            return {"error": str(e)}

    def _find_cache_items(self) -> tuple[list[str], list[str]]:
        """Return the (PKG/MPKG paths, DMG paths) of regular files in the cache directory."""
        packages_found = []
        dmgs_found = []

        for item in os.listdir(self.cache_directory):
            item_path = os.path.join(self.cache_directory, item)
            if not os.path.isfile(item_path):
                continue
            if item.lower().endswith(('.pkg', '.mpkg')):
                packages_found.append(item_path)
            elif item.lower().endswith('.dmg'):
                dmgs_found.append(item_path)

        return packages_found, dmgs_found

    @staticmethod
    def _print_issue_summary(analysis_results: list[dict[str, Any]]) -> tuple[int, int]:
        """Print the issue summary and return (total_issues, critical_issues)."""
        total_issues = sum(len(result.get('deprecated_dependencies', [])) for result in analysis_results)
        critical_issues = sum(len(result.get('critical_issues', [])) for result in analysis_results)

        if total_issues > 0:
            print(f"⚠️  Found {total_issues} deprecated dependency issue(s)")
            if critical_issues > 0:
                print(f"🚨 Found {critical_issues} critical issue(s) (Python 2 usage)")
        else:
            print("✅ No deprecated dependencies found")

        return total_issues, critical_issues

    def analyze_single_package(self, package_path: str) -> Optional[dict[str, Any]]:
        """
        Analyze a single package file (public method for external use).

        Args:
            package_path: Path to the package file (.pkg, .mpkg, or .dmg)

        Returns:
            Dict containing analysis results or None if analysis fails
        """
        try:
            if not os.path.exists(package_path):
                print(f"❌ Package file not found: {package_path}")
                return {"error": "Package file not found"}

            print(f"🔍 Analyzing {os.path.basename(package_path)}...")
            result = self._analyze_single_package(package_path)

            if result:
                # Show summary
                if result.get("deprecated_dependencies"):
                    issues = len(result["deprecated_dependencies"])
                    print(f"   ⚠️  Found {issues} deprecated dependency issue(s)")
                    if result.get("critical"):
                        print("   🚨 Critical issues found")
                else:
                    print("   ✅ No deprecated dependencies found")

            return result

        except Exception as e:
            logger.exception("Error analyzing package")
            print(f"❌ Error analyzing package: {e}")
            return {"error": str(e)}

    def _analyze_single_package(self, package_path: str) -> Optional[dict[str, Any]]:
        """
        Analyze a single package file using the pkgcheck script.

        Args:
            package_path: Path to the package file

        Returns:
            Dict containing analysis results or None if analysis fails
        """
        try:
            # Run pkgcheck script
            result = subprocess.run(
                [self.pkgcheck_script, package_path],
                capture_output=True,
                text=True,
                # 2 minute timeout
                timeout=120
            )

            if result.returncode != 0:
                print(f"   ⚠️  pkgcheck returned non-zero exit code: {result.returncode}")
                if result.stderr:
                    print(f"   Error: {result.stderr}")
                return None

            # Parse the structured output
            analysis_result = self._parse_pkgcheck_output(result.stdout, package_path)

            return analysis_result

        except subprocess.TimeoutExpired:
            print(f"   ❌ Analysis timed out for {os.path.basename(package_path)}")
            return None
        except Exception as e:
            logger.exception(f"Error analyzing {package_path}")
            print(f"   ❌ Error analyzing {os.path.basename(package_path)}: {e}")
            return None

    _PACKAGE_INFO_KEYS = {
        'PKG_NAME': 'name',
        'PKG_TYPE': 'type',
        'PKG_IDENTIFIER': 'identifier',
        'PKG_VERSION': 'version',
        'PKG_LOCATION': 'install_location',
        'PKG_COMPONENTS': 'components_count',
    }

    _COMPONENT_INFO_KEYS = {
        'PKG_TYPE': 'type',
        'PKG_IDENTIFIER': 'identifier',
        'PKG_VERSION': 'version',
        'PKG_LOCATION': 'install_location',
    }

    @staticmethod
    def _parse_pkgcheck_output(output: str, package_path: str) -> dict[str, Any]:
        """
        Parse the structured output from pkgcheck script.

        Args:
            output: Raw output from pkgcheck script
            package_path: Path to the analyzed package

        Returns:
            Dict containing parsed analysis results
        """
        result: dict[str, Any] = {
            "package_path": package_path,
            "package_name": os.path.basename(package_path),
            "package_info": {},
            "components": [],
            "deprecated_dependencies": [],
            "critical_issues": [],
            "python_usage": [],
            "signature": None,
            "notarized": None,
            "dmg_info": {},
            "errors": []
        }

        current_component = None

        for line in output.strip().split('\n'):
            if ':' not in line:
                continue

            key, _, value = line.partition(':')
            if key == '    PKG_INFO':
                # New component
                current_component = {
                    "name": value,
                    "info": {},
                    # Stays enabled until a PKG_STATUS line overrides it
                    "status": "enabled"
                }
                result["components"].append(current_component)
            elif key.startswith('    '):
                # Component information (indented lines)
                PackageAnalyzer._apply_component_line(result, current_component, key[4:], value)
            else:
                PackageAnalyzer._apply_top_level_line(result, key, value)

        return result

    @staticmethod
    def _apply_top_level_line(result: dict[str, Any], key: str, value: str) -> None:
        """Apply a non-indented pkgcheck line (package, DMG, script analysis, error) to the result."""
        if key in PackageAnalyzer._PACKAGE_INFO_KEYS:
            result["package_info"][PackageAnalyzer._PACKAGE_INFO_KEYS[key]] = value
        elif key == 'PKG_SIGNATURE':
            result["signature"] = value
        elif key == 'PKG_NOTARIZED':
            result["notarized"] = value
        elif key == 'DMG_INFO':
            result["dmg_info"]["name"] = value
        elif key == 'DMG_MOUNTED':
            result["dmg_info"]["mounted_path"] = value
        elif key == 'DMG_UNMOUNTED':
            result["dmg_info"]["unmounted"] = True
        elif key == 'ERROR':
            result["errors"].append(value)
        else:
            PackageAnalyzer._apply_script_line(result, key, value, None)

    @staticmethod
    def _apply_component_line(
        result: dict[str, Any], current_component: Optional[dict[str, Any]], key: str, value: str
    ) -> None:
        """Apply an indented pkgcheck line to the current component or the script analysis results."""
        if key in PackageAnalyzer._COMPONENT_INFO_KEYS:
            if current_component:
                current_component["info"][PackageAnalyzer._COMPONENT_INFO_KEYS[key]] = value
        elif key == 'PKG_STATUS':
            if current_component:
                current_component["status"] = value
        else:
            component_name = current_component["name"] if current_component else "unknown"
            PackageAnalyzer._apply_script_line(result, key, value, component_name)

    @staticmethod
    def _apply_script_line(result: dict[str, Any], key: str, value: str, component_name: Optional[str]) -> None:
        """
        Apply a script analysis line (shebang or Python usage) to the result.

        component_name is None for top-level lines; component-level lines are stripped and tagged.
        """
        if key == 'DEPRECATED_SHEBANG':
            PackageAnalyzer._append_shebang_entry(result, value, component_name, critical=False)
        elif key == 'CRITICAL_DEPRECATED_SHEBANG':
            PackageAnalyzer._append_shebang_entry(result, value, component_name, critical=True)
        elif key == 'PYTHON_USAGE':
            # Format: PYTHON_USAGE:script_path
            usage = {"script": value, "type": "python_reference"}
            if component_name is not None:
                usage["script"] = value.strip()
                usage["component"] = component_name
            result["python_usage"].append(usage)

    @staticmethod
    def _append_shebang_entry(
        result: dict[str, Any], value: str, component_name: Optional[str], critical: bool
    ) -> None:
        """Append a (critical) deprecated shebang entry parsed from 'script_path:shebang'."""
        script_path, separator, shebang = value.partition(':')
        if not separator:
            return

        entry = {
            "type": "deprecated_shebang",
            "script": script_path,
            "shebang": shebang,
            "severity": "warning"
        }
        target = "deprecated_dependencies"
        if critical:
            entry["type"] = "critical_deprecated_shebang"
            entry["severity"] = "critical"
            entry["description"] = "Python 2 usage - will break in macOS 12.3+"
            target = "critical_issues"
        if component_name is not None:
            entry["script"] = script_path.strip()
            entry["component"] = component_name
        result[target].append(entry)

    @staticmethod
    def get_analysis_summary(analysis_results: list[dict[str, Any]]) -> dict[str, Any]:
        """
        Generate a summary of all package analysis results.

        Args:
            analysis_results: List of individual package analysis results

        Returns:
            Dict containing summary information
        """
        if not analysis_results:
            return {
                "total_packages": 0,
                "packages_with_issues": 0,
                "total_deprecated_dependencies": 0,
                "total_critical_issues": 0,
                "issue_breakdown": {}
            }

        total_packages = len(analysis_results)
        packages_with_issues = 0
        total_deprecated = 0
        total_critical = 0
        issue_breakdown = {}

        for result in analysis_results:
            deprecated_count = len(result.get('deprecated_dependencies', []))
            critical_count = len(result.get('critical_issues', []))

            if deprecated_count > 0 or critical_count > 0:
                packages_with_issues += 1

            total_deprecated += deprecated_count
            total_critical += critical_count

            # Count issue types
            for issue in result.get('deprecated_dependencies', []):
                issue_type = issue.get('type', 'unknown')
                issue_breakdown[issue_type] = issue_breakdown.get(issue_type, 0) + 1

            for issue in result.get('critical_issues', []):
                issue_type = issue.get('type', 'unknown')
                issue_breakdown[issue_type] = issue_breakdown.get(issue_type, 0) + 1

        return {
            "total_packages": total_packages,
            "packages_with_issues": packages_with_issues,
            "total_deprecated_dependencies": total_deprecated,
            "total_critical_issues": total_critical,
            "issue_breakdown": issue_breakdown
        }
