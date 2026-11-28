# ScopeGuard — Web Security Assessment Lab

An industry-oriented, local-first security assessment and reporting workflow for authorized bug-bounty and application security work. No paid APIs or npm dependencies. **This is not an automated exploitation framework or a complete penetration test.**

![ScopeGuard UI preview](docs/ui-preview.svg)

*Illustration of the implemented workflow using synthetic data.*

## What it does
- Record a program name (HackerOne, Bugcrowd, private engagement or your own application), policy reference, exact HTTPS URL, permission expiry and explicit authorization.
- Run one bounded HTTPS HEAD request to that endpoint, validate TLS through the operating system trust store, inspect response security headers and report observations.
- Analyze HSTS, CSP, MIME sniffing, framing policy, referrer policy, wildcard CORS and redirect/status context.
- Export JSON evidence summaries with limitations and remediation guidance.
- Explore offline synthetic training data without contacting any target.

## Installation
Install Git and Node.js 22+ using their official downloads: https://git-scm.com/downloads and https://nodejs.org/en/download. No npm install step is required.

### Windows (PowerShell)
```powershell
git clone https://github.com/0xpratikparmar/web-security-labs.git
cd web-security-labs
node start.mjs
```
### Linux (Bash; Ubuntu, Debian, Kali)
```bash
git clone https://github.com/0xpratikparmar/web-security-labs.git
cd web-security-labs
node start.mjs
```
### macOS (Terminal; Apple Silicon or Intel)
```bash
git clone https://github.com/0xpratikparmar/web-security-labs.git
cd web-security-labs
node start.mjs
```

Open http://127.0.0.1:8787. The server binds only to loopback. Stop with Ctrl+C. Run `node --test test/assessment.test.mjs` for offline tests.

## How to use
1. Click **Load offline demo** first to learn the interface.
2. Read the current bug bounty program's asset scope, automation policy, exclusions and testing limits. Listing a domain on a platform is not blanket authorization.
3. Enter only the exact approved HTTPS endpoint, program name, policy reference and authorization expiry. Confirm the checkbox only if the program permits this check.
4. Click **Run authorized assessment**. The service performs a single HEAD request, does not follow redirects, and refuses private/reserved IPv4 destinations, IP literals, non-HTTPS targets, credentials and query strings. Public IPv4 DNS results are pinned for the connection.
5. Review observations and their context, export JSON and use it as a starting point for authorized manual verification. Missing headers alone are not automatically reportable vulnerabilities.

## Coverage and safety boundaries
No target crawling, brute force, fuzzing, authentication bypass, exploit payloads, out-of-scope requests, data exfiltration or automated submissions. No platform integration or automatic scope scraping. No SQL injection, XSS, IDOR, SSRF or other exploit testing is implemented. The tool does not independently verify permission. It is not a substitute for human-led pentesting or program-specific approval. Single-user local service; no production certification. Do not expose to a network. The IPv4-only probe does not support IPv6-only targets.

## Architecture
Browser scope form → loopback HTTP API → scope validation → public DNS check → single TLS-verified HEAD → header analysis → report/export. Offline demo bypasses all network checks. Tests cover validation, public IP restrictions, informational classifications, origin guard and throttling with no live third-party targets.

## Roadmap
Offline vulnerable-app training, approved manual checklists, report templates, policy import, and independent security review. Native integrations or more invasive testing are not implemented.

## Previous lab notes
# Web Security Labs
Local-only secure coding exercise: escaping HTML output. Run `python3 -m unittest`. No remote targets.

Owner: [0xpratikparmar](https://github.com/0xpratikparmar). AI-assisted starter learning project; review and extend before presenting as independent work.

