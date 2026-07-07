# Security Policy

## Reporting a Vulnerability

If you believe you have found a security vulnerability in tls-auditor, please report it privately.  Do **not** open a public issue for security problems.

Preferred: use GitHub's [private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability) on this repository (Security tab -> Report a vulnerability).

Alternatively, email **vuln@mvct.com** with a description of the issue, steps to reproduce, and any relevant environment details.

Please include:

- A clear description of the vulnerability and its impact.
- Steps to reproduce (a proof-of-concept script or command sequence is ideal).
- The affected version or commit, and the Windows / PowerShell version you tested on.

## What to Expect

- Acknowledgement of your report as soon as reasonably possible.
- An assessment of the issue and, where accepted, a fix or mitigation.
- Credit for the discovery if you would like it, once a fix is available.

## Scope

tls-auditor is a read-only auditing tool that inspects local or remote registry settings.  Areas of particular interest for security reports include:

- Any path where the script could be induced to write outside its intended output file.
- Injection or unsafe evaluation of data parsed from the Microsoft documentation source in update mode.
- Credential or sensitive-data exposure in output or logs.
