# Trust, but Verify

> *"довеpяй, но провеpяй"*

**Building a Software Safety Snapshot Before Deploying to Your Fleet**

[MacAD.UK](https://macad.uk) 2026 — Ben Toms & Paul Cossey

---

## About

This repository contains the resources for the MacAD.UK 2026 talk *"Trust, but Verify"*. The session walks through building an automated verification workflow for macOS software titles before deploying them to your fleet.

### Since the talk

InstallAudit has grown since MacAD.UK. It now also:

- **Reviews the installer before installing** — the package, every install script and the payload get automated checks plus an on-device AI review, with a prompt before high-risk installs
- **Captures runtime behaviour with TaskExplorer** — the title's processes, dylibs, files and network activity, summarised by the on-device model where supported
- **Compares the access a title asks for with what kind of app it is**, and looks for AI agents, whether declared or hidden
- **Verifies the uninstall** — checks the `uninstall_method` really removed everything, and suggests pre/post-uninstall scripts for anything left behind
- **Adds an AI risk and behaviour assessment** to the top of the test report

The AI features run entirely on-device using Apple's model (macOS 26 or later, Apple silicon, Apple Intelligence turned on, Xcode Command Line Tools installed). Nothing is sent to a cloud AI service, and everything still works without it — the AI sections are simply left out of the report. See [`InstallAudit/ReadMe.md`](InstallAudit/ReadMe.md) for details.

---

## Repository Structure

```
├── InstallAudit/          # The verification tool (see InstallAudit/ReadMe.md)
├── create_pptx.py         # Generates the presentation slides
├── generate_pptx.sh       # Shell wrapper to set up venv and run create_pptx.py
├── generate_spy_duck_gif.py
├── requirements.txt       # Python dependencies for slide generation (python-pptx, lxml)
└── README.md              # This file
```

### Running InstallAudit

```bash
cd InstallAudit
python3 configure.py --edit   # Configure API keys and preferences
sudo python3 main.py          # Run the verification workflow
```

See [`InstallAudit/ReadMe.md`](InstallAudit/ReadMe.md) for full documentation.

### Regenerating the Presentation

```bash
cd macaduk-2026-trust-but-verify
python3 -m venv env
source env/bin/activate
pip3 install -r requirements.txt
python3 create_pptx.py
```

---

## Links & Resources

### Security Scanning

| Tool | Description | Link |
|------|-------------|------|
| **VirusTotal** | 70+ AV engine scanning of installer media, URLs, and IPs | [virustotal.com](https://www.virustotal.com) |
| **Jamf Threat Labs Binary Scanning** | Mach-O binary deep-scan with YARA rules and AI threat classification | *Beta — speak to Ben or Paul for access* |
| **Apple on-device model** | Apple Intelligence model used by InstallAudit for installer review, TaskExplorer summaries and the report risk assessment | [Apple Security Guide](https://support.apple.com/en-gb/guide/security/welcome/web) |
| **XProtect** | Apple's built-in YARA-based malware detection | [Apple Security Guide](https://support.apple.com/en-gb/guide/security/sec469d47bd8/web) |

### Objective-See Tools

| Tool | Description | Link |
|------|-------------|------|
| **KnockKnock** | Persistence mechanism baseline scanning | [objective-see.org/products/knockknock.html](https://objective-see.org/products/knockknock.html) |
| **BlockBlock** | Real-time persistence monitoring | [objective-see.org/products/blockblock.html](https://objective-see.org/products/blockblock.html) |
| **LuLu** | macOS firewall / outbound network monitoring | [objective-see.org/products/lulu.html](https://objective-see.org/products/lulu.html) |
| **RansomWhere?** | Ransomware detection via encrypted file creation monitoring | [objective-see.org/products/ransomwhere.html](https://objective-see.org/products/ransomwhere.html) |
| **OverSight** | Camera & microphone access monitoring | [objective-see.org/products/oversight.html](https://objective-see.org/products/oversight.html) |
| **ReiKey** | Keyboard event tap (keylogger) detection | [objective-see.org/products/reikey.html](https://objective-see.org/products/reikey.html) |
| **TaskExplorer** | Per-title process, dylib, file and network activity | [objective-see.org/products/taskexplorer.html](https://objective-see.org/products/taskexplorer.html) |
| **Dylib Hijack Scanner (DHS)** | Dynamic library hijack detection | [objective-see.org/products/dhs.html](https://objective-see.org/products/dhs.html) |

### Threat Intelligence & Blog Posts

| Topic | Link |
|-------|------|
| LockBit macOS Ransomware (2023) | [objective-see.org/blog/blog_0x75.html](https://objective-see.org/blog/blog_0x75.html) |
| Turtle Ransomware | [objective-see.org/blog/blog_0x76.html](https://objective-see.org/blog/blog_0x76.html) |
| OSX.Dummy (2018) | [objective-see.org/blog/blog_0x32.html](https://objective-see.org/blog/blog_0x32.html) |
| OSX.FruitFly — Keylogger undetected 13+ years | [objective-see.org/blog/blog_0x36.html](https://objective-see.org/blog/blog_0x36.html) |
| Zoom Dylib Hijack Vulnerability (2020) | [objective-see.org/blog/blog_0x56.html](https://objective-see.org/blog/blog_0x56.html) |
| HandBrake Trojanised Mirror (2017) | [objective-see.org/blog/blog_0x1D.html](https://objective-see.org/blog/blog_0x1D.html) |
| XcodeGhost (2015) | [unit42.paloaltonetworks.com](https://unit42.paloaltonetworks.com/novel-malware-xcodeghost-modifies-xcode-infects-apple-ios-apps) |
| KeRanger Ransomware (2016) | [unit42.paloaltonetworks.com](https://unit42.paloaltonetworks.com/new-os-x-ransomware-keranger-infected-transmission-bittorrent-client-installer) |
| Codecov Supply Chain Attack (2021) | [about.codecov.io/security-update](https://about.codecov.io/security-update) |
| XProtect Weekly Updates | [eclecticlight.co](https://eclecticlight.co/2025/07/11/what-happened-to-xprotect-this-week) |

### Other Tools & Platforms

| Tool | Description | Link |
|------|-------------|------|
| **Munki** | Open-source macOS software management | [github.com/munki/munki](https://github.com/munki/munki) |
| **AutoPkg** | Automated macOS software packaging | [github.com/autopkg/autopkg](https://github.com/autopkg/autopkg) |
| **pkgcheck** | macOS installer package analysis and validation | [github.com/scriptingosx/pkgcheck](https://github.com/scriptingosx/pkgcheck) |
| **VirusTotalReporter** | AutoPkg processor for VirusTotal scanning of downloads | [github.com/autopkg/nstrauss-recipes](https://github.com/autopkg/nstrauss-recipes/tree/master/VirusTotalReporter) |
| **Jamf Auto Update** | Automated app packaging and deployment | [datajar.co.uk/products/jamf-auto-update](https://datajar.co.uk/products/jamf-auto-update) |
| **Objective-See** | Free macOS security tools by Patrick Wardle | [objective-see.org](https://objective-see.org) |
