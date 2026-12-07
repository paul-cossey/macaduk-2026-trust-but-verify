# Utils — Shared Utilities

The `utils` module provides shared helper functions for subprocess execution, file operations, and package analysis.

## Files

| File | Class / Purpose |
|------|----------------|
| `process_utils.py` | `ProcessUtils` — subprocess execution with output capture and error handling |
| `file_helpers.py` | `FileHelpers` — file and path utilities (temp files, directory management, etc.) |
| `binary_extractor.py` | Extracts Mach-O binaries from installed applications for ThreatLabs scanning |
| `package_analyzer.py` | Analyses PKG installer scripts for deprecated dependencies and security issues |
| `pkgcheck.sh` | Shell script for PKG file inspection (must be executable: `chmod +x`) |
| `severity.py` | Finding severities and risk levels (Low … Critical, Incomplete) shared by the install media, capability and uninstall checks |
| `plist_utils.py` | `read_plist` / `parse_plist` — plist reading for files from the software under test; reports a problem (including malformed XML) instead of raising; `url_schemes` / `dict_value` tolerate wrongly typed Info.plist values |
| `vendor_docs.py` | `fetch_vendor_docs` — reads one vendor documentation page (https, public hosts only, redirects re-checked, size and time capped) for the AI assessment; the text is unverified vendor claims. Its title and meta description (`summary`) can set the app type, as unconfirmed, only when neither the app's identity, its description nor a recognised App Store category gives one |
| `catalog_utils.py` | `installs_entries` / `installs_paths` — the installs array of a Munki catalog item |
| `local_model.py` | `LocalModel` — on-device Apple Intelligence access shared by all AI features; model/version detection |
| `local_model_helper.swift` | FoundationModels helper compiled once per run by `local_model.py` |

## On-Device Model

`LocalModel` checks the Mac can run Apple's on-device model (macOS 26+, Apple silicon, `swiftc` from the Xcode CLT; the helper reports whether Apple Intelligence is on and its model downloaded), compiles `local_model_helper.swift` once per run into a temporary directory, and runs each request in the console user's session (Apple Intelligence is per-user; the tester runs as root). Requests are `{"instructions", "prompt"}` JSON on stdin; prompts are kept within `PROMPT_CHAR_BUDGET` characters and retried once at half size if the 8K-token context overflows. The helper uses the `permissiveContentTransformations` guardrails, as it is summarising supplied content. Nothing leaves the Mac.

## Package Security Analysis

The `package_analyzer` scans PKG files in the Munki cache (`/Library/Managed Installs/Cache`) for:

| Check | What It Flags |
|-------|--------------|
| Python 2 | Scripts using the deprecated Python 2 interpreter |
| Bash version | Scripts using old bash versions with known vulnerabilities |
| Perl | Scripts relying on the deprecated Perl interpreter |
| Ruby | Scripts using the deprecated Ruby interpreter |

Analysis results are included in the final test report, with critical issues highlighted.

### Scratch Directory

The `scratch/` subdirectory is used for temporary working files during package extraction and analysis.
