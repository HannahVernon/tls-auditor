# Feature Guide

This guide describes how to run tls-auditor and how to read its output.

## Modes

tls-auditor has two modes, selected by parameter set.

### Audit mode (default)

Audits one or more machines and emits one object per protocol/role.

```powershell
.\Test-TlsCompliance.ps1 [-ComputerName <names>] [-DefaultsPath <path>]
```

### Update mode

Regenerates the portable OS-default file from Microsoft's documentation.  Run this on an Internet-connected machine.

```powershell
.\Test-TlsCompliance.ps1 -UpdateDefaults [-DefaultsPath <path>] [-SourceUrl <url>]
```

## Parameters

`-ComputerName` - one or more machines to audit.  Defaults to the local machine.  Remote auditing requires the Remote Registry service and appropriate permissions.

`-DefaultsPath` - path to the portable `tls-defaults.json`.  In audit mode, if the file exists it is used as the source of OS defaults; otherwise the built-in snapshot is used.  In update mode, this is the output path.  Defaults to `tls-defaults.json` beside the script.

`-UpdateDefaults` - switches to update mode: download, parse, and write the defaults file.  Does not audit anything.

`-SourceUrl` - the raw Markdown URL of Microsoft's Schannel document, used only in update mode.  Override only if Microsoft relocates the document.

## Output columns

Each emitted object includes:

Column | Meaning
------ | -------
MachineName | The audited machine.
OSCaption / OSVersion / OSBuild | Operating-system identity from CIM.
OSProfile | The matched Microsoft OS-default profile label.
Protocol / Role | The protocol (SSL 2.0/3.0, TLS 1.0-1.3) and role (Client/Server).
Enabled / DisabledByDefault | Raw registry DWORD values, or `(absent)`.
State | Configured registry state: Enabled, Disabled, Optional (enabled, not by default), or Not Configured (OS default).
OSDefault | The documented Microsoft default for this protocol/role on the detected OS, or Unknown.
Effective | What actually applies: the registry setting if present, else the OS default.
Compliance | The verdict for the effective state (see below).
CollectedAt | ISO-8601 timestamp of the audit.

The default console view is a compact table (`Protocol`, `Role`, `Effective`, `Compliance`).  Use `Format-List *` or `Export-Csv` for the full set of columns.

## Host summary

In addition to the pipeline objects, the script writes to the host stream (so these do not interfere with `Export-Csv`/`Format-Table`):

- A per-machine header with OS caption, build, and matched profile.
- A compliance rollup: `COMPLIANT` (green) or `NON-COMPLIANT` with each finding listed (red), plus a `REVIEW` line (yellow) when a protocol needs manual review.
- A .NET Framework strong-crypto summary (`SchUseStrongCrypto`, `SystemDefaultTlsVersions`) for the 64-bit and 32-bit v4.0.30319 and v2.0.50727 CLRs.

## Compliance verdicts

The default baseline (documented in the script's comment-based help and adjustable to your policy):

Effective state | Weak protocols (SSL 2.0/3.0, TLS 1.0/1.1) | Strong protocols (TLS 1.2/1.3)
--------------- | ----------------------------------------- | ------------------------------
Enabled | Non-Compliant | Compliant
Disabled | Compliant | Non-Compliant
Not Supported | Compliant | Review (not supported on this OS)
Unknown | Review (OS default unknown) | Review (OS default unknown)

## Common recipes

```powershell
# Only the non-compliant findings, across several servers
.\Test-TlsCompliance.ps1 -ComputerName S1,S2,S3 |
    Where-Object Compliance -eq 'Non-Compliant' |
    Format-Table MachineName,Protocol,Role,Effective

# A CSV compliance record for an audit trail
.\Test-TlsCompliance.ps1 | Export-Csv -NoTypeInformation -Path C:\temp\tls-audit.csv

# Refresh the defaults, then confirm what was written
.\Test-TlsCompliance.ps1 -UpdateDefaults -DefaultsPath .\tls-defaults.json
Get-Content .\tls-defaults.json -Raw | ConvertFrom-Json | Select-Object SourceUrl,GeneratedUtc,ProfileCount
```

## Notes and limitations

- The tool reports configured/effective **policy**, not a live TLS handshake.
- For `Not Configured` protocols, the verdict relies on Microsoft's documented default for the detected build; an explicit registry setting always overrides it and is read directly.
- Starting with Windows 11 Insider Preview (2024), TLS 1.0/1.1 are being disabled by default; in-market OS versions are unaffected as of this writing.
