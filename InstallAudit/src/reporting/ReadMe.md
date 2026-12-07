# Reporting — Report Generation & Output Parsing

The `reporting` module generates comprehensive markdown test reports and parses process output logs.

## Files

| File | Class | Purpose |
|------|-------|---------|
| `report_generator.py` | `ReportGenerator` | Builds the full markdown test report |
| `output_parser.py` | `OutputParser` | Parses `managedsoftwareupdate` and other process output |
| `report_risk_assessor.py` | `ReportRiskAssessor` | On-device AI risk and behaviour assessment of the finished report |

## Report Structure

Reports are saved as:

```
install_audit_[AppName]_[Version]_[Timestamp].md
```

### Sections

| Section | Contents |
|---------|----------|
| AI Risk Assessment | On-device AI summary of the whole report: overall risk, behaviour, bad-actor indicators, careless coding, root vs user context, checks before deploying (added after the report is saved) |
| System Information | Hardware, OS, AI model and version, security tool versions, XProtect config, VM warnings, Rosetta status |
| Permissions & AI Capabilities | Per app: app type, findings, AI components and control channels, and each requested permission marked expected or unexpected with its evidence |
| Install Media Analysis | Pre-install review of the installer, install scripts and payload: automated findings, risk level, AI assessment and per-script AI summaries |
| Package Analysis | Deprecated dependency detection, security issues in installer scripts |
| VirusTotal Malware Analysis | Multi-engine detection results, direct links to VT reports |
| ThreatLabs Binary Analysis | Mach-O threat levels, YARA matches, developer info |
| XProtect Monitoring | Version, scan config, real-time detection events |
| Catalog Information | Munki catalog validation, selected package details |
| Installation Results | Success/failure, process output, error analysis |
| System Changes | New login items (managed/non-managed), file system changes, system extensions |
| Security Events | Tool alerts, persistence changes, network activity, camera/mic access |
| Configuration Profiles | Generated profiles, validation warnings, manual review items |
| Code Signing Analysis | Signature verification, certificate chain, trust evaluation |
| Uninstall Results | Munki uninstall outcome |
| Uninstall Verification | `uninstall_method` explained, leftovers outside users' home folders (with severity), other changes, AI uninstall review, suggested `preuninstall_script` / `postuninstall_script` |
| Raw BTM Sections | Full `sfltool dumpbtm` output for technical analysis |

### AI Risk Assessment

Once the report is saved, `ReportRiskAssessor` reads it with the on-device model (see `src/utils/local_model.py`), prompted as an Objective-See-style macOS security engineer (evidence first, sceptical of vendor claims, separating malice from careless engineering). The report is larger than the model's 8K-token context, so each chunk (whole `##` sections where possible, up to 15 chunks) is first reduced to its risk-relevant facts, then the facts are combined into the assessment, which is inserted under the report title. The report's own critical, high and medium automated findings are passed to the final step verbatim as verified findings, so they survive summarising and the model is told never to contradict them. Lines where a check couldn't run in full — a failed analysis, an **Incomplete** install media risk level, an uninstall that could not be verified, anything starting `⚠️  Not checked:` — are passed as `[GAP]` facts, so missing coverage is never mistaken for a clean result. Only the tester's own lines count, from non-AI report blocks; text quoted from the software under test can't pose as either. The report must be a `.md` file inside its output folder (canonical path check) or it isn't touched. The assessment covers: overall risk, behaviour, permissions vs purpose, AI agents, bad-actor indicators, careless coding, root vs user context, and checks before deploying. The model's text is then filtered against the report (a line naming an identifier, file or path found nowhere in the report or the vendor's text is removed), and three parts are written by the tester rather than the model: **Overall risk** (never lower than the checks allow; the model can only raise it), **Before deploying** (one step per verified finding, gap and generated profile) and **AI agents: none found** when no AI components were detected. Requested access and network activity are passed in from the report's own sections and marked *not checked* when a section is missing. If no part of the report could be read, no assessment is written; if some parts failed, the section says so. If the model isn't available the section says why.

### Report Title

The markdown heading is configurable via `defaults.report_title` in `~/.install_audit.json`.
