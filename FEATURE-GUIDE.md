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

## Remediation (Set-TlsCompliance.ps1)

`Set-TlsCompliance.ps1` is the companion remediator.  It writes the SCHANNEL protocol values (and, optionally, the .NET strong-crypto values) needed to satisfy the auditor's baseline.  It is **report-only by default**: without `-Apply` it prints the exact changes it would make and writes nothing.  It also supports the standard `-WhatIf` and `-Confirm` switches.

```powershell
.\Set-TlsCompliance.ps1 [-ComputerName <names>]
    [-DisableWeakProtocols] [-EnableStrongProtocols] [-EnableDotNetStrongCrypto]
    [-ClientOnly | -ServerOnly] [-Apply] [-BackupPath <dir>]
```

### Remediator parameters

`-DisableWeakProtocols` - disable SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1 (`Enabled=0`, `DisabledByDefault=1`).

`-EnableStrongProtocols` - enable TLS 1.2 and TLS 1.3 (`Enabled=1`, `DisabledByDefault=0`).  TLS 1.3 is written only on operating systems whose Schannel supports it (Windows Server 2022 / Windows 11, build 20348 and later); on older builds it is skipped with a note.

`-EnableDotNetStrongCrypto` - set `SchUseStrongCrypto=1` and `SystemDefaultTlsVersions=1` on the 64-bit and 32-bit v4.0.30319 and v2.0.50727 CLR keys.

The three action switches are additive.  When none is supplied, the remediator plans full hardening (all three), but still requires `-Apply` to write.

`-ClientOnly` / `-ServerOnly` - restrict protocol changes to a single role.  Mutually exclusive; the .NET action is unaffected.

`-Apply` - actually write the changes.  Without it the remediator is report-only.

`-BackupPath` - directory to write `.reg` backups of the affected key trees before any change (only with `-Apply`).  Backups use the .NET registry API, not `reg.exe`, so they are unaffected by the `DisableRegistryTools` policy and work for remote machines too.

Protocol changes take effect only after a **reboot**; the remediator prints a reminder when it makes protocol changes.

### Remediation recipes

```powershell
# See what full hardening would change on the local machine (writes nothing)
.\Set-TlsCompliance.ps1

# Disable the weak protocols and enable the strong ones, with a backup first
.\Set-TlsCompliance.ps1 -DisableWeakProtocols -EnableStrongProtocols -Apply -BackupPath C:\tls-backups

# Server-role-only weak-protocol lockdown, dry-run via the standard -WhatIf channel
.\Set-TlsCompliance.ps1 -ServerOnly -DisableWeakProtocols -Apply -WhatIf

# Set the .NET strong-crypto values on a remote machine
.\Set-TlsCompliance.ps1 -ComputerName SERVER01 -EnableDotNetStrongCrypto -Apply
```

## Notes and limitations

- The tool reports configured/effective **policy**, not a live TLS handshake.
- For `Not Configured` protocols, the verdict relies on Microsoft's documented default for the detected build; an explicit registry setting always overrides it and is read directly.
- Starting with Windows 11 Insider Preview (2024), TLS 1.0/1.1 are being disabled by default; in-market OS versions are unaffected as of this writing.
