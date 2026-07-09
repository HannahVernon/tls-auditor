---
Agent-Readme: 0.1
Name: tls-auditor
Description: Windows Schannel TLS/SSL protocol compliance auditor (PowerShell).
Version: 1.0
Updated: 2026-07-07
Tags: tls, schannel, security, audit, windows, powershell
Languages: powershell
Docs: ./ARCHITECTURE.md
Issues: ./issues
Contacts: Hannah Vernon
---

# AGENT-README - tls-auditor

## Purpose

tls-auditor is a PowerShell tool that audits a Windows machine's Schannel TLS/SSL protocol configuration (registry policy) and reports each protocol/role as enabled, optional, disabled, or not-supported, with a compliance verdict.  "Done" means the change is parser-clean on Windows PowerShell 5.1 and PowerShell 7+, the audit output is correct, and docs are updated in the same change.

## Setup & commands

No build step; it is a single script.

```powershell
# Audit the local machine
.\Test-TlsCompliance.ps1

# Audit remote machines (needs Remote Registry + rights)
.\Test-TlsCompliance.ps1 -ComputerName SERVER01,SERVER02 | Format-Table

# Refresh the OS-defaults data on an INTERNET-connected machine
.\Test-TlsCompliance.ps1 -UpdateDefaults -DefaultsPath .\tls-defaults.json

# Remediate: report-only by default; -Apply to write. -WhatIf/-Confirm supported.
.\Set-TlsCompliance.ps1
.\Set-TlsCompliance.ps1 -DisableWeakProtocols -EnableStrongProtocols -Apply -BackupPath C:\tls-backups

# Parser validation (run before every commit)
$errors = $null; $tokens = $null
[System.Management.Automation.Language.Parser]::ParseFile("$PWD\Test-TlsCompliance.ps1", [ref]$tokens, [ref]$errors) | Out-Null
if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Error $_.Message } }
```

## Conventions

Facts (non-negotiable):
- Target both Windows PowerShell 5.1 and PowerShell 7+.  Do not use syntax that only parses on 7+ (for example, `if` used inline as an expression argument).
- `.ps1` files use CRLF line endings (enforced by `.gitattributes`) and have comment-based help before `[CmdletBinding()]`.
- Pipeline output stays clean (objects only); human-readable summaries go to the host stream via `Write-Host`.
- OS-default data comes from Microsoft's Schannel table; the parser must normalize non-breaking spaces (U+00A0) that appear in OS names.

Preferences (negotiable):
- Prefer explicit, readable code over dense one-liners.
- Comment only where a reader would otherwise be puzzled.

## Guardrails

- Protected paths: none are generated, but never rewrite `tls-defaults.json` by hand; regenerate it with `-UpdateDefaults`.
- Requires approval: deleting files, rewriting git history, changing branch protection, merging or deploying.
- Safe by default: read-only analysis, running the audit (it only reads the registry), running the remediator without `-Apply` (report-only), opening a pull request for review.
- Network: update mode reaches `raw.githubusercontent.com` only.  The audit itself needs no network.
- Never delete the `dev`, `main`, or `master` branches.  Use `git switch` / `git restore`, not `git checkout`.
- Branches: feature/fix work targets `dev`; releases merge `dev` into `main`.
- Validate every `.ps1` with the PowerShell parser before committing.

## Architecture

- Design and data flow: see `ARCHITECTURE.md`.
- User-facing behavior and options: see `FEATURE-GUIDE.md`.
- Main script: `Test-TlsCompliance.ps1` (audit mode + update mode).
- Remediator: `Set-TlsCompliance.ps1` (report-only by default; `-Apply` writes SCHANNEL/.NET registry values).
- OS-defaults snapshot: `tls-defaults.json` (portable, consumed offline).
- CI/CD: none yet.

> Tool-specific notes: this repository follows the maintainer's global Copilot instructions in addition to this file.

## Contacts

- Owner: Hannah Vernon.
- Security reports: see `SECURITY.md` (vuln@mvct.com or GitHub private vulnerability reporting).
- File issues on the repository issue tracker.

## Changes

- 2026-07-07: Initial AGENT-README for the new repository.
