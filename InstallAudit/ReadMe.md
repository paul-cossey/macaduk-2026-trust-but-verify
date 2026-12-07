# InstallAudit

A testing utility for validating software titles before deployment. Automates installation testing, monitors system and security changes, and generates macOS configuration profiles.

## What It Does

1. Installs a software title via Munki (or manual installation)
2. Monitors system changes — login items, file system, security events, notifications
3. Scans packages and binaries for malware (VirusTotal, ThreatLabs, KnockKnock)
4. Generates macOS configuration profiles (PPPC, notifications, system extensions, File Provider Auto-Enablement, etc.)
5. Reviews the installer and every install script before installing — automated checks plus an on-device AI review, with a prompt before high-risk installs
6. Captures the title's running processes with TaskExplorer, with an on-device Apple Intelligence summary where supported
7. Compares the access the title asks for with what kind of app it is, and looks for AI agents (declared or hidden)
8. Creates Extension Attributes
9. Uninstalls and checks the `uninstall_method` really removed everything outside users' home folders, suggesting pre/post-uninstall scripts for anything left behind
10. Produces a comprehensive markdown test report, topped with an on-device AI risk and behaviour assessment

## Prerequisites

- **macOS** 11 or later
- **Root/administrative access**
- **Munki** client installed and configured
- **Python** 3.9+ (no external packages — pure stdlib)
- **Xcode Command Line Tools** — required for `pkgutil`, `spctl`, and other system utilities used during package analysis. Install with:
  ```bash
  xcode-select --install
  ```

### Security Tools (Recommended)

Install [Objective-See](https://objective-see.org) tools for enhanced security monitoring during testing. Huge thanks to the Objective-See team for their fantastic open-source macOS security tools!

| Tool | Purpose | Download |
|------|---------|----------|
| BlockBlock | Persistence mechanism alerts | [GitHub Releases](https://github.com/objective-see/BlockBlock/releases) |
| LuLu | Network connection monitoring | [GitHub Releases](https://github.com/objective-see/LuLu/releases) |
| RansomWhere | Ransomware behaviour detection | [GitHub Releases](https://github.com/objective-see/RansomWhere/releases) |
| OverSight | Camera/microphone monitoring | [GitHub Releases](https://github.com/objective-see/OverSight/releases) |
| ReiKey | Keyboard event monitoring | [GitHub Releases](https://github.com/objective-see/ReiKey/releases) |
| KnockKnock | Persistence mechanism detection | [GitHub Releases](https://github.com/objective-see/KnockKnock/releases) |
| TaskExplorer | Per-title process, dylib, file and network activity | [GitHub Releases](https://github.com/objective-see/TaskExplorer/releases) |

> **TaskExplorer** 3.x needs macOS 14 or later — run the app once to install and approve its system extension. Use [TaskExplorer 2.1.0](https://github.com/objective-see/TaskExplorer/releases/tag/v2.1.0) on macOS 11–13. On macOS 26 or later on Apple silicon with Apple Intelligence turned on, the report also includes an on-device AI summary of the title's activity (needs the Xcode Command Line Tools to compile a small Swift helper); elsewhere the raw TaskExplorer findings are reported without a summary.


### On-Device AI (Optional)

On macOS 26 or later on Apple silicon, with Apple Intelligence turned on and the Xcode Command Line Tools installed, the tester uses Apple's on-device model (the one behind TaskExplorer's assistant) to:

- review the installer and each install script before installation, paying particular attention to steps that behave differently as root than as the logged-in user
- summarise the title's running processes (TaskExplorer)
- read the finished report and write an **AI Risk Assessment** at the top, reviewing it as an Objective-See-style macOS security engineer: overall risk, behaviour, permissions vs purpose, AI agents, bad-actor indicators, careless coding, root vs user context, and checks before deploying

Nothing leaves the Mac. The AI output is advisory and marked as such; the automated checks drive the risk level and the install prompt. On other Macs everything else still runs and the report says why the AI sections are missing.

### API Keys (Recommended)

For enhanced malware scanning, configure API keys after installation:

| Service | Purpose | File Size Limit | Get a Key |
|---------|---------|----------------|-----------|
| VirusTotal | Package malware scanning (70+ engines) | 650MB (larger files require manual upload) | [virustotal.com](https://www.virustotal.com/) |
| ThreatLabs | Mach-O binary security analysis | 50MB per binary | [ThreatLabs](https://scry.threatlabs.protect.jamfcloud.com) |

> **ThreatLabs** is currently available to any Jamf customer and is in **beta**. API keys expire every 30 days and must be rotated. Generate a new key from the [ThreatLabs portal](https://scry.threatlabs.protect.jamfcloud.com) and update with `python3 configure.py --set-tl-key YOUR_NEW_KEY`.

## Installation

```bash
git clone [repository-url]
cd InstallAudit
```

## Configuration

Run the interactive setup wizard:

```bash
python3 configure.py --edit
```

Or use command-line options:

```bash
python3 configure.py --set-vt-key YOUR_KEY    # Set VirusTotal API key
python3 configure.py --set-tl-key YOUR_KEY    # Set ThreatLabs API key
python3 configure.py --enable threatlabs       # Enable/disable features
python3 configure.py --show                    # View current config
```

Configuration is stored at `~/.install_audit.json`. See the [Configuration & Feature Flags Guide](src/core/ReadMe.md) for full details.

## Usage

```bash
sudo python3 main.py
```

The tool guides you through the workflow interactively — catalog selection, installation, security monitoring, profile generation, and report output.

### Output

All generated files are saved to a folder named after the Munki item:

```
~/Downloads/MunkiItemName/
├── MunkiItemName.icns                    # Extracted application icon
├── Extension Attribute - MunkiName.sh    # EA script (if needed)
├── *.mobileconfig                        # Configuration profiles
├── preuninstall_script.sh                # Suggested, if the uninstall leaves things behind
├── postuninstall_script.sh               # Suggested, if the uninstall leaves things behind
└── report_timestamp.md                   # Test report
```

## Project Structure

```
InstallAudit/
├── main.py              # Entry point
├── configure.py         # Configuration management CLI
└── src/
    ├── core/            # Orchestration & configuration
    ├── munki/           # Munki installation integration
    ├── profiles/        # Config profile generation
    ├── reporting/       # Report generation & output parsing
    ├── security/        # Security scanning & monitoring
    ├── system/          # System state checks & comparisons
    └── utils/           # Shared utilities
```

## Detailed Documentation

Each module has its own ReadMe with in-depth documentation:

| Module | Description |
|--------|-------------|
| [src/core/](src/core/ReadMe.md) | Configuration management, feature flags, and main orchestration |
| [src/munki/](src/munki/ReadMe.md) | Munki and manual installation workflows |
| [src/profiles/](src/profiles/ReadMe.md) | Configuration profile generation and Extension Attributes |
| [src/reporting/](src/reporting/ReadMe.md) | Report generation and output parsing |
| [src/security/](src/security/ReadMe.md) | VirusTotal, ThreatLabs, KnockKnock, XProtect, and security tool integration |
| [src/system/](src/system/ReadMe.md) | System checks, BTM comparisons, and notification analysis |
| [src/utils/](src/utils/ReadMe.md) | Process utilities, file helpers, and package analysis |

## Workflow Overview

1. **Pre-install capture** — BTM snapshot, security tool state, system extensions, notification baseline
2. **Catalog selection** — Munki catalog update, title enumeration, user selection
3. **Package analysis** — Deprecated dependency detection, security vulnerability assessment
4. **Malware scanning** — VirusTotal (packages), ThreatLabs (binaries), KnockKnock (persistence)
5. **Install media review** — before installing (Munki clears its cache afterwards): expand the cached installers (title and required items), check scripts, Distribution JavaScript, Munki embedded scripts and payload; AI review; confirm before high-risk installs
6. **Installation** — Munki-based (or manual) installation with real-time security monitoring
7. **Post-install analysis** — TaskExplorer process snapshot and AI summary, permissions vs app type and AI agent detection, BTM comparison, login items, security events, system changes
8. **Uninstallation** — Munki uninstall, then leftover detection (snapshots before install / before uninstall / after uninstall), AI review and suggested `preuninstall_script` / `postuninstall_script`
9. **Profile generation** — Interactive config profile creation
10. **Report** — Comprehensive markdown report with all findings, then the AI risk assessment written into its top

## Troubleshooting

| Problem | Solution |
|---------|----------|
| BTM parsing errors | Ensure macOS 11+, run with `sudo` |
| Security tools missing | Tools are optional — script continues without them |
| Munki issues | Verify Munki client and test repo config |
| Permission denied | Must run with `sudo`; check Full Disk Access if needed |
| VirusTotal rate limits | Use an enterprise API key, or wait and retry |
| ThreatLabs timeouts | Check network; review `/tmp/threatlabs_debug.log` |
| ThreatLabs 401 errors | API key has expired or been revoked — on an interactive terminal (with ThreatLabs enabled) the startup key check offers to replace it; keys expire every 30 days, so rotate via the [ThreatLabs portal](https://scry.threatlabs.protect.jamfcloud.com) |
| TaskExplorer scan failed | Launch TaskExplorer once and approve its system extension in System Settings › General › Login Items & Extensions |
| No AI sections in report | Needs macOS 26+, Apple silicon, Apple Intelligence turned on (model downloaded) and `swiftc` from the Xcode CLT; the reason is shown in the report and in System Information |
| Asked to confirm before install | The automated install media checks rated the installer High or Critical — review the listed findings; the answer is recorded in the report |
| pkgcheck errors | Run `chmod +x src/utils/pkgcheck.sh` |

## Author

Paul Cossey
