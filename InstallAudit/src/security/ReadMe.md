# Security — Scanning & Monitoring

The `security` module provides real-time security monitoring, malware scanning, and persistence detection during software installation testing.

## Files

| File | Class | Purpose |
|------|-------|---------|
| `monitoring.py` | `SecurityMonitoring` | Real-time security event monitoring during installation |
| `tool_manager.py` | `SecurityToolManager` | Manages security tool lifecycle (detect, reset, verify) |
| `event_processor.py` | `SecurityEventProcessor` | Parses and analyses security events from unified logs |
| `virustotal_analyzer.py` | — | VirusTotal API integration for package malware scanning |
| `threatlabs_scanner.py` | `ThreatLabsScanner` | ThreatLabs API integration for Mach-O binary analysis |
| `key_check.py` | `KeyCheckResult` | Shared API key validation helpers: result type, HTTP status mapping, key format check, redaction |
| `knockknock_scanner.py` | `KnockKnockScanner` | KnockKnock CLI integration for persistence mechanism detection |
| `taskexplorer_scanner.py` | `TaskExplorerScanner` | TaskExplorer CLI snapshot of the title's processes, plus on-device AI summary |
| `capability_analyzer.py` | `CapabilityAnalyzer` | Requested access vs app type, and AI agent detection, for the installed app |
| `install_media_analyzer.py` | `InstallMediaAnalyzer` | Pre-install review of installer media, install scripts and payload (automated checks + on-device AI) |

## Security Tools

| Tool | Status | Purpose |
|------|--------|---------|
| RansomWhere | Active (reset between tests) | Ransomware behaviour detection |
| OverSight | Active | Camera/microphone access monitoring |
| ReiKey | Active | Keyboard event monitoring |
| DHS | Active | System security scanning |
| BlockBlock | Monitored (unified log) | Persistence mechanism alerts |
| LuLu | Monitored (unified log) | Network connection monitoring + VT analysis |
| XProtect | Monitored (unified log) | Apple's built-in malware protection |
| KnockKnock | Monitored (before/after) | Persistence mechanism detection |
| TaskExplorer | Snapshot (after install) | Per-title process, dylib, file and network activity |

## VirusTotal Integration

- Scans downloaded PKG files using 70+ antivirus engines
- Automatic SHA-256 hash lookup; submits new files for analysis (up to 650MB)
- Files over 650MB require manual upload
- Scans URLs and IPs detected by LuLu network monitoring
- 5-minute analysis timeout; direct links to VT reports

### Configuration

```bash
python3 configure.py --set-vt-key YOUR_API_KEY
```

> Public API keys have rate limits — enterprise keys recommended for heavy use.

## ThreatLabs Integration

- Scans Mach-O binaries extracted during installation
- SHA-256 hash lookup with intelligent caching (avoids resubmission)
- Parallel scanning via `ThreadPoolExecutor` with configurable batch sizes (default: 100)
- Binaries over 50MB are not uploaded and are reported as too large
- Result categories: clean / suspicious / malicious, plus pending (timed out), unknown (including failed submissions), too large and unsupported
- YARA rule matching and developer info extraction
- Debug log: `/tmp/threatlabs_debug.log`

### Configuration

```bash
python3 configure.py --set-tl-key YOUR_KEY
python3 configure.py --enable threatlabs      # or --disable
```

### API Endpoints

| Endpoint | Purpose |
|----------|---------|
| `/api/v1/submissions/upload` | Binary submission |
| `/api/v1/submissions/{id}/status` | Analysis polling |
| `/api/v1/submissions/{id}/results` | Results retrieval |
| `/api/v1/hashes/sha256/{hash}/exists` | Hash existence check |
| `/api/v1/users/me` | API key validation at startup |

Base URL: `https://api.scry.threatlabs.protect.jamfcloud.com`

## KnockKnock Integration

- Before/after scanning with KnockKnock CLI
- Detects new, modified, and removed persistence items
- Covers launch agents/daemons, browser extensions, login items, kernel extensions, and more
- Optional VirusTotal scanning of new persistence items (`knockknock_use_virustotal` — disabled by default to preserve API quota)

## TaskExplorer Integration

- Runs after the user has launched and tested the title (Munki workflow), while its processes are still running
- If none of the title's app bundles is running by then, its main app (the first `.app` in the `installs` array) is launched in the console user's session and given 10 seconds to start its helpers before the snapshot; the report notes when this happened or when the app couldn't be started
- `TaskExplorer -explore -detailed -skipVT`, run as the console user (the CLI needs no root)
- Tasks are attributed to the title if their executable is under a path in the catalog item's `installs` array, or they share a Team ID with the title and aren't inside another app bundle (catches helpers in `/Library/PrivilegedHelperTools` etc., but not the vendor's other apps); the report marks Team ID matches
- VirusTotal is skipped (`-skipVT`); binaries are already covered by ThreatLabs and the package by VirusTotal

### Requirements

| Item | Requirement |
|------|-------------|
| TaskExplorer 3.x | macOS 14+, system extension approved (run the app once) |
| TaskExplorer 2.1.0 | macOS 11–13 (not tested with this integration) |
| AI summary | macOS 26+, Apple silicon, Apple Intelligence enabled and model downloaded, `swiftc` (Xcode CLT) |

### AI Summary

TaskExplorer's built-in assistant only runs inside the app (its MCP server is compiled into debug builds only), so the tester uses the same on-device model directly via `src/utils/local_model.py`: a condensed digest of the title's tasks is kept within the model's 8K-token context (retried at half size on overflow) and run in the console user's session. Nothing leaves the Mac. The summary is marked as AI-generated in the report, followed by the underlying per-process data.

The model and its version are recorded in the report's System Information (`- AI model: ...`). FoundationModels has no API for the model version, so it is read from the MobileAsset history logs (`/System/Library/AssetsV2/history/`) for the `com.apple.fm.language.instruct_3b.base.generic` asset, alongside the FoundationModels framework build. If the Mac can't run the summary, the line gives the reason instead.

## Install Media Analysis

Runs after download and the VirusTotal/ThreatLabs scans and **before installation**, because Munki clears its cache once the install finishes (manual installs: before the user installs).

- The cached installer (`installer_item_location` from the catalog item), plus any other installer in the Munki cache (e.g. of `requires` items; stale leftovers are included too), is expanded with `pkgutil --expand` into a temporary directory — scripts, `Distribution`, `PackageInfo` and `Bom`, without unpacking the payload. Disk images are mounted read-only (`-nobrowse`), packages inside are expanded the same way and app bundles noted, then the image is detached. Nothing from the media is run. The temporary directory is removed afterwards and script text is not kept in the report.
- Collected: every file in each component's `Scripts` (including sourced helpers and binaries), the Distribution JavaScript, the Munki catalog item's embedded scripts (`installcheck_script`, `preinstall_script`, `postinstall_script`, `uninstall_script`, …), and the payload file list with modes and owners (`lsbom`).

### Automated checks

Installs always run as root, so the checks pay particular attention to **user context**: `$HOME`, `~/`, `$USER`/`whoami`, `open`, bare-domain `defaults write`, loading LaunchAgents, `osascript` and hard-coded `/Users/` paths all act for root unless the script switches to the console user (`launchctl asuser`, `sudo -u`, which is noted). Also checked:

| Category | Examples |
|----------|----------|
| Destructive / careless | `rm -rf "$VAR/"` (empty variable deletes from /), `rm -rf /`, `chmod 777`, `chown -R`, `sudo` inside a root script, `killall` |
| Network | `curl … \| sh`, `curl -k`, install-time downloads, plain `http://` |
| Security weakening | Gatekeeper, quarantine stripping, SIP, TCC, certificate trust, accounts/sudoers, firewall, FileVault, kexts |
| Persistence | launchd jobs, cron/periodic, login hooks, `profiles install` |
| Obfuscation | `base64 -d`, `eval`, hex-escaped strings, long base64 blobs, inline interpreters, text addressed to an AI reviewer |
| Temp files | Fixed `/tmp` paths used as root (pre-creation / symlink attacks) |
| Distribution | `system.run()`, external scripts, installation/volume checks, architecture limits, required restart |
| Payload | Set-UID/GID, world-writable items, launchd jobs, privileged helpers, kexts, `/etc`, `/System`, user home folders, `/tmp`, files owned by a non-system account |
| App bundles | Installer/downloader apps (the real install can't be reviewed), embedded launchd jobs, login items and extensions |

The highest severity found is the install media risk level — or **Incomplete** when the review couldn't see everything: media that couldn't be expanded or mounted, an unsupported installer type, no installer found for an item that needs one, a Munki cache that exists but can't be listed, a script that is a symlink out of the package (never followed — links to another script in the package are reviewed as their target), unreadable or over 2 MB, a payload list (`lsbom`) or PackageInfo that couldn't be read, or a payload entry escaping its install location. Installer paths must resolve (`realpath`) under the Munki cache, `/Users`, `/Volumes` or `/Applications`, and are only passed to `pkgutil` / `lsbom` if they're absolute and made of ordinary characters; anything else isn't reviewed. A `PackageInfo` that declares entities or a DOCTYPE, or isn't plain 8-bit XML, isn't parsed, and a relative or `..` install location is clamped to `/`. A signature check that fails is an error (shown as "Unknown", never "Unsigned"), and every distinct signer is listed. Unreadable or symlinked folders in a package's `Scripts`, a `Distribution` that can't be read in full, folders below the depth limit in a disk image, more than 50 separate or metapackage-component packages in one installer file, and symlinked installers in one are all recorded as gaps. Hidden folders are inspected like any other down to the depth limit (3 levels). Only the top-level folders macOS itself puts on images (`.Spotlight-V100`, `.fseventsd`, `.Trashes`, `.DocumentRevisions-V100`, `.TemporaryItems`, `.MobileBackups`, and `.HFS+ Private Directory Data` followed by a carriage return — exact names) get a deeper limit of 20 levels, because they nest deeper than 3 on ordinary images; a package or app folder inside them is still found, and going past 20 records the gap. Every other folder, hidden or not, stops at 3 levels and records the gap, including a metadata-named folder nested under a normal one. Executable text files in `Scripts` (or a bundle package's `Resources`) count as scripts even without a shebang or extension. **High, Critical or Incomplete asks for confirmation before installing** (default: no; Ctrl+C counts as no). The answer is recorded in the report; declining takes the item back out of the Munki manifest and ends the test with a report (no profiles, EA or uninstall). Shell lines continued with `\` are joined before checking, and only the script's own comment syntax is skipped.

### AI review

With the on-device model available, each readable script is reviewed (long scripts in parts, then merged), then the installer as a whole: malicious indicators, careless coding, root vs user context, likely install issues and a verdict. Media content is passed as delimited untrusted data and the model is told never to follow instructions inside it; text addressed to an AI is also an automated finding. The small model can still be wrong, so its output is advisory.

## Capability Analysis (Permissions vs Purpose, AI Agents)

Runs after installation (Munki: after the TaskExplorer snapshot, so runtime evidence is included; manual: at the start of the post-install tasks) on the title's installed app bundles — from the catalog item's `installs` array and the install media analysis. Nothing in the app is run.

**What kind of app it is** comes from its name, bundle ID and Munki category first, then the catalog description. If none of those say, the vendor's own App Store category is used, and failing that the vendor documentation page (if one was given; the report says the type came from the website). Either way the type is marked *unconfirmed* in the report and on each unexpected-permission and over-reach finding; it keeps its rules, so an app can't choose lenient ones by declaring a category.

**Vendor documentation (optional).** The tester asks for a vendor documentation URL before this analysis (Enter to skip). The page is fetched read-only (https on the default port, public hosts only, redirects re-checked, the connection pinned to the addresses that were checked, 15 s, 512 KB; if a proxy is set in the environment the proxy makes the connection and its own rules apply) and handed to the on-device risk assessment as an untrusted block of *vendor claims*: it can explain what the app is for and which permissions it might account for, but never lowers the risk, removes a finding or justifies a permission. It doesn't affect the automated findings or the risk level above, except that a type taken only from the vendor's page still gets the full access findings (the page can explain access, never excuse it) and an `ai-undisclosed` finding if AI components turn up. Some vendor sites refuse non-browser clients (HTTP 403); the report then says the page couldn't be used.

**What the title asks for**, each item with its evidence:

| Source | Examples |
|--------|----------|
| `Info.plist` usage descriptions | Camera, Microphone, Contacts, Calendars, Photos, Location, Desktop/Documents/Downloads, Local network, Bluetooth |
| Entitlements | Endpoint Security, Network/System Extension, Apple Events, hardened-runtime exceptions (`disable-library-validation`, `allow-dyld-environment-variables`, `get-task-allow`) |
| Bundle components | Privileged helpers (`LaunchServices`, `LaunchDaemons`), login items, system extensions |
| Code references | Settings deep links (`Privacy_AllFiles` = asks for Full Disk Access, `Privacy_ScreenCapture`, `Privacy_Accessibility`, `Privacy_ListenEvent`, `Privacy_AppBundles`), privacy APIs (`AXIsProcessTrusted`, `CGEventTapCreate`, `CGRequestScreenCaptureAccess`, ScreenCaptureKit), protected data paths (`Messages/chat.db`, Safari history, cookies, Chrome logins, the login keychain, `TCC.db`) |
| Runtime (TaskExplorer) | Protected files the title's processes had open (Messages, Mail, browser data, keychains, TCC, Contacts, Calendars, Photos) |

Code matches inside shared runtimes (Electron/Chromium, Sparkle, Squirrel, Qt…) are ignored — their code mentions privacy APIs whether or not the app uses them.

**What kind of app it is** (simple utility, conferencing, remote support, security tool, backup, developer tool, browser, password manager, AI assistant…) comes from its name, bundle ID and Munki category (whole words only), then its description if those give no answer, then `LSApplicationCategoryType`, then the vendor documentation page. Each type lists the access it plausibly needs; high or medium sensitivity access beyond that is flagged, and **four or more unexpected sensitive permissions the app declares** is flagged as over-reach (access found only in library code is one severity level lower and doesn't count) — a calculator asking for Full Disk Access, Screen Recording, Accessibility, camera and microphone is the textbook case.

**AI agents** — declared or hidden:

| Indicator | Examples |
|-----------|----------|
| Agent-capable | LLM model weights (`.gguf`, `.safetensors`), llama.cpp, MLX, LLM SDKs (OpenAI, Anthropic, LangChain…), Model Context Protocol / tool calling / computer use, cloud LLM API endpoints |
| On-device ML (reported, not treated as an agent) | Core ML models, ONNX/PyTorch, whisper, Apple Foundation Models |
| Careless | Hard-coded LLM API keys |

Agent-capable components raise: AI functionality not apparent from the app's purpose (possibly undisclosed); **AI with broad access** (Full Disk Access, Accessibility, Screen Recording, Input Monitoring, Automation, Messages/browser/Mail/keychain data) — the pattern behind Meta's Muse reading Messages via Full Disk Access, after which Apple tightened Full Disk Access for AI agents (2026); and a **local control channel** (listening sockets, or URL schemes when the app ships agent tooling) through which other local code may drive the agent, as in the Muse configuration issue disclosed by Patrick Wardle.

## XProtect Monitoring

- Uses `sudo xprotect version` and `sudo xprotect status`
- Tracks version, installation date, launch/background scan config
- Monitors unified logs for real-time malware detection and quarantine events
