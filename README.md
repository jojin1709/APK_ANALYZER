# APK Analyzer Pro

APK Analyzer Pro is a free online Android APK security analysis website for security researchers, bug bounty hunters, Android developers, students, and app owners who want a fast first-pass review of an APK file.

Use the live website:

https://apk-analyzer-zd3r.onrender.com/

Developed by [JOJIN JOHN](https://www.linkedin.com/in/jojin-john/).

## What It Does

APK Analyzer Pro helps review Android APK files directly from the browser. Upload an APK, run the analysis, and get a structured security report with findings, permissions, secrets, endpoints, manifest details, SBOM/library signals, decompile guidance, Frida starter scripts, and exportable reports.

The goal is to make Android security review easier, cleaner, and more useful for bug bounty and mobile application testing workflows.

## How To Use

1. Open the website: https://apk-analyzer-zd3r.onrender.com/
2. Click the APK upload box or drag and drop an `.apk` file.
3. Keep the analysis modules enabled or turn off anything you do not need.
4. Click `ANALYZE APK`.
5. Review the results in the tabs:
   - Findings
   - APK Info
   - SBOM
   - Tools
   - Frida
   - Permissions
   - Secrets
   - Endpoints
   - Manifest
   - Testing
   - Decompile
   - Workspace
   - History
   - Bug Bounty
6. Export the final result as JSON, TXT, Markdown, or PDF.

Users do not need to install anything locally. The public website is the main way to use this project.

## Main Features

- APK metadata extraction
- AndroidManifest.xml review
- Permission risk classification
- Dangerous permission highlighting
- Hardcoded secret candidate detection
- Runtime endpoint discovery
- HTTP vs HTTPS endpoint classification
- Reference URL filtering
- Network security config review
- Exported component review
- ADB backup and debuggable flag checks
- DEX string-based security signal detection
- Storage API review signals
- WebView attack surface signals
- Crypto implementation review signals
- IPC and deep link review signals
- Native library and ABI summary
- Signing metadata summary
- SBOM/library fingerprinting
- APK diff mode for comparing two APK builds
- Decompiled workspace search for JADX/apktool output
- Frida starter scripts for authorized runtime testing
- Bug bounty style report output
- Severity override and researcher notes
- Export JSON, TXT, Markdown, and printable PDF

## Analysis Tabs

### Findings

Shows the main security findings with severity, confidence, bounty value, OWASP mapping, evidence, location, and recommended fix.

### APK Info

Shows package name, version, SDK data, file hash, ZIP entries, DEX files, native ABIs, signing metadata, and interesting files.

### SBOM

Lists detected third-party SDK and library fingerprints such as networking, telemetry, payment, storage, analytics, push, deep-linking, and media libraries.

### Tools

Shows useful reverse engineering tools and whether they are available in the current server environment.

### Frida

Generates starter scripts for authorized dynamic testing, including TLS/pinning observation, root/emulator check monitoring, WebView bridge monitoring, and endpoint logging.

### Permissions

Explains requested Android permissions and highlights sensitive permissions such as camera, location, SMS, contacts, microphone, phone, storage, and privileged permissions.

### Secrets

Shows detected hardcoded secret candidates such as API keys, JWT-like values, private key markers, AWS key candidates, Slack token candidates, and generic secret assignments.

### Endpoints

Shows runtime endpoint candidates found in APK strings, including protocol, TLS status, auth hints, and endpoint category.

### Manifest

Reviews manifest security flags such as debuggable, backup allowed, cleartext traffic, network security config, and exported components.

### Testing

Provides manual verification commands and review ideas for researchers.

### Decompile

Provides a practical decompile, patch, rebuild, align, sign, install, and runtime test workflow.

### Workspace

Lets researchers import decompiled text output from JADX/apktool and search for risky APIs, endpoints, tokens, WebView usage, crypto code, storage calls, and other evidence.

### History

Stores recent browser-side analysis history for quick comparison and review.

### Bug Bounty

Creates a bug bounty style report that can be copied or exported.

## Export Formats

- JSON for structured machine-readable results
- TXT for simple plain-text reporting
- Markdown for bug bounty or GitHub-style writeups
- PDF through the browser print flow

## Intended Users

- Bug bounty hunters
- Mobile app penetration testers
- Android developers
- Security students
- App owners
- Reverse engineers
- QA teams doing mobile security checks

## Responsible Use

Use APK Analyzer Pro only on APKs you own, are authorized to test, or are allowed to inspect under a bug bounty or security research program. The tool is designed for defensive security review and authorized research.

## Accuracy Notes

APK Analyzer Pro is a security review assistant, not a final proof of exploitability. Static analysis can identify strong evidence and review targets, but some issues require manual confirmation with tools such as JADX, apktool, adb, Burp Suite, and Frida.

Treat results as:

- Evidence-backed when exact APK strings, manifest values, or metadata support the finding
- Candidate findings when the evidence suggests risk but exploitability needs manual proof
- Review items when the behavior may be normal but is important for sensitive apps

## Privacy Notes

APK files uploaded to the live website are processed by the deployed analyzer service. Do not upload private, confidential, customer, production, or third-party APKs unless you have permission and are comfortable using the hosted service.

For public bug bounty or authorized testing, follow the target program rules before uploading or analyzing any APK.

## Project Status

Current version: `v2.1.0`

Live website:

https://apk-analyzer-zd3r.onrender.com/

GitHub repository:

https://github.com/jojin1709/APK_ANALYZER

## Developer

Developed by:

**JOJIN JOHN**

LinkedIn:

https://www.linkedin.com/in/jojin-john/

## License

This project is released under the MIT License.

See [LICENSE](LICENSE) for details.
