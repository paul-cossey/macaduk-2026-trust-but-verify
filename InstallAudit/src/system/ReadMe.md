# System — State Checks & Comparisons

The `system` module captures system state before and after installation and compares the snapshots to identify changes.

## Files

| File | Class | Purpose |
|------|-------|---------|
| `checks.py` | `SystemChecker` | Gathers system information — hardware, OS, security tool versions, XProtect config |
| `comparisons.py` | `SystemComparator` | Compares pre/post BTM snapshots, login items, file system changes, system extensions |
| `notifications.py` | `NotificationChecker` | Analyses notification database changes |
| `uninstall_verifier.py` | `UninstallVerifier` | Checks the `uninstall_method` really removes the title; suggests pre/post-uninstall scripts |

## Uninstall Verification

Munki workflow only (manual installs aren't uninstalled by the tester). Does the title's `uninstall_method` actually remove what it put on the Mac **outside users' home folders**?

1. **Snapshots** before install, after testing (just before uninstall) and after uninstall: `/Applications`, `/Library` (Application Support, LaunchDaemons/Agents, PrivilegedHelperTools, Preferences, Extensions, Frameworks, Logs, Caches, plug-in folders…), `/usr/local`, `/opt`, `/etc/paths.d`, `/etc/newsyslog.d`, `/etc/sudoers.d` and `/Users/Shared` — plus loaded system launchd jobs, package receipts and system extensions. Apple items and Munki's own state are ignored. A snapshot takes well under a second. If `launchctl`, `pkgutil` or `systemextensionsctl` fails during a snapshot, a watched folder can't be listed (a missing folder is normal), or there's no pre-install snapshot, a clean-looking result is reported as **could not verify** rather than complete.
2. **Leftovers** are what the title added (between the first two snapshots) that is still there afterwards, plus payload roots (from the install media analysis) and `installs` paths still present. They're attributed to the title by its identifiers — bundle IDs and receipt IDs as substrings, vendor and title names (e.g. `microsoft`) as whole words only; generic words such as `local` or `helper` are never used. Other changes during the test are listed separately for manual review. Without a pre-install snapshot, only payload and `installs` items are checked.
   A package only "owns" an app bundle in `/Applications`, or an item at least two levels into `/Library`, `/etc` or `/Users/Shared`, or a non-standard folder in `/usr/local` / `/opt` — never a shared folder like `/Library/Fonts`, `/Applications/Utilities`, `/usr/local/bin` or `/Library/Preferences/SystemConfiguration`. Payload items that already existed before installing aren't counted. Users' home folders (except `/Users/Shared`) are never leftovers.
3. **uninstall_method** is explained — e.g. `removepackages` only removes receipt-listed files, so script- and runtime-created files and loaded launchd jobs survive it.
4. **Suggested scripts** for attributed leftovers, from a fixed template (`#!/bin/zsh --no-rcs`, quoted arrays, existence checks): a `preuninstall_script` that boots out the title's launchd jobs (system domain, and LaunchAgents in the console user's `gui/<uid>` domain) and a `postuninstall_script` that removes leftover paths and `pkgutil --forget`s stale receipts. Only paths under allowed prefixes with no shell-special characters go into a script; anything else (and system extensions, and launchd jobs whose plist label can't be read or has unusual characters) is listed for manual removal. The scripts are saved next to the report (mode 644) — they're suggestions to review, never run by the tester.
5. **AI review** (on-device, Objective-See persona): uninstall verdict, what remains and why the method misses it, the risk of leaving it, and whether the suggested scripts cover every leftover.

## BTM (Background Task Management) Analysis

The `SystemComparator` parses `sfltool dumpbtm` output to detect new login items:

### Login Item Categories

| Category | Description | Profile RuleType |
|----------|-------------|-----------------|
| Managed | Traditional system-managed login items | `BundleIdentifier` |
| Non-managed | Application-specific login items | `BundleIdentifier` |
| LaunchAgents / LaunchDaemons | System-level persistence | `Label` |

### Detection Details

Each detected item includes:
- Full application path and metadata
- BTM type and enabled/disabled status
- Bundle ID, version, and code signing info
- Raw BTM section for technical analysis

## System Information Gathered

- Hardware model and CPU architecture
- macOS version
- Security tool versions and installation status
- XProtect version, installation date, and scan configuration
- VM detection warnings
- Rosetta 2 compatibility status (Apple Silicon)

## Notification Analysis

Monitors the notification database for permission changes introduced by the installed software.
