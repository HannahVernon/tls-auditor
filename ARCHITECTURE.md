# Architecture

tls-auditor pairs a read-only auditor, `Test-TlsCompliance.ps1` (with a companion data file, `tls-defaults.json`), with a report-only-by-default remediator, `Set-TlsCompliance.ps1`.  The auditor has two modes selected by parameter set: **Audit** (default) and **Update**.  The remediator writes the SCHANNEL and .NET strong-crypto registry values needed to bring a machine into line with the auditor's baseline.

## File tree

```
tls-auditor/
  Test-TlsCompliance.ps1   Auditor script (audit + update modes)
  Set-TlsCompliance.ps1    Remediator script (report-only by default; -Apply to write)
  tls-defaults.json        Portable OS-default snapshot (consumed offline)
  AGENT-README.md          Guidance for AI agents (AGENT-README.md convention)
  README.md                Human quick-start
  FEATURE-GUIDE.md         User-facing behavior and options
  ARCHITECTURE.md          This document
  CONTRIBUTING.md          Contribution workflow and standards
  CODE_OF_CONDUCT.md       Contributor Covenant 2.1
  SECURITY.md              Vulnerability reporting
  THIRD-PARTY-NOTICES.md   Dependency/licensing notices (none at present)
  LICENSE                  MIT
  .gitattributes           Line-ending normalization
  .github/
    PULL_REQUEST_TEMPLATE.md
    ISSUE_TEMPLATE/
      bug_report.yml
      feature_request.yml
      config.yml
```

## Concepts

**Configured state vs. OS default vs. effective state.**  Schannel protocol policy lives under `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\<Protocol>\<Client|Server>` as two DWORDs, `Enabled` and `DisabledByDefault`.  When those values are absent, the operating-system default applies, and that default varies by Windows version.  The script therefore computes three things per protocol/role:

- **State** - the configured registry state (Enabled, Disabled, Optional, or Not Configured).
- **OSDefault** - the documented Microsoft default for the detected OS build.
- **Effective** - what actually applies: an explicit registry setting overrides the OS default; otherwise the OS default is used.

Compliance is judged against the **effective** state.

## Audit mode data flow

1. Read OS context (`Win32_OperatingSystem` via CIM; DCOM for remote) to get caption, version, and build.
2. Open `HKLM` locally (`OpenBaseKey`) or remotely (`OpenRemoteBaseKey`).
3. Load OS-default profiles: prefer an external `tls-defaults.json` (via `-DefaultsPath`), else the built-in snapshot.
4. Resolve the profile whose `MinBuild` is the greatest value not exceeding the machine's build.
5. For each protocol (SSL 2.0/3.0, TLS 1.0-1.3) and role (Client/Server): read the two DWORDs, derive State, look up OSDefault, compute Effective, then a Compliance verdict.
6. Emit one object per protocol/role to the pipeline; write a per-machine header, a compliance rollup, and a .NET strong-crypto summary to the host stream.

## Update mode data flow

Run on an Internet-connected machine to regenerate `tls-defaults.json`:

1. Download Microsoft's "Protocols in TLS/SSL (Schannel SSP)" document as raw Markdown.
2. Parse the TLS and pre-TLS (SSL) Markdown tables.  Non-breaking spaces (U+00A0) that Microsoft embeds in OS names are normalized to regular spaces so matching works.
3. Map each OS-label row to a minimum build number using a small, stable name-to-build lookup, because the document lists OS names rather than build numbers.
4. Merge rows that share a build (for example Server 2025 and Windows 11 24H2 both map to 26100) into one profile with a combined label.
5. Write a JSON document with `SourceUrl`, `GeneratedUtc`, and a `Profiles` array, sorted newest-first.

The audit's built-in fallback and the generated JSON share the same profile shape (`MinBuild`, `Label`, `Protocols`) and are resolved by the same function.

## Remediation data flow

`Set-TlsCompliance.ps1` is the companion remediator.  It is report-only by default and writes nothing unless `-Apply` is supplied; it also honours the standard `-WhatIf`/`-Confirm` risk-mitigation switches via `SupportsShouldProcess`.

1. Read OS context (build number) the same way the auditor does, and open `HKLM` locally or remotely.
2. Determine the selected actions.  Action switches (`-DisableWeakProtocols`, `-EnableStrongProtocols`, `-EnableDotNetStrongCrypto`) are additive; when none is supplied, full hardening (all three) is planned.  `-ClientOnly`/`-ServerOnly` scope protocol changes to one role (mutually exclusive) and do not affect the .NET action.
3. Build a change plan: for each targeted value, read the current DWORD and compute the desired value.  A change is only "needed" when the current value differs from the desired one.  TLS 1.3 is planned only when the OS build supports Schannel TLS 1.3 (>= 20348).
4. Print the plan (current -> new) to the host.  In report-only mode, stop here.
5. With `-Apply`: optionally back up the affected key trees to `.reg` files (see below), then write each needed value through `ShouldProcess`.  When protocol values change, print a reboot reminder.

Registry writes use the .NET `RegistryKey` API (`CreateSubKey`/`SetValue`), not `reg.exe`, so they are unaffected by the `DisableRegistryTools` policy that can block `reg.exe`/`regedit`.  Backups (`-BackupPath`) are produced by a built-in `.reg` exporter that walks the target key tree with the same API and writes a UTF-16LE, CRLF, "Windows Registry Editor Version 5.00" file.  Because the exporter uses the open (possibly remote) base key rather than `reg.exe export`, backups work for remote machines too.

## Compatibility

The script targets both Windows PowerShell 5.1 and PowerShell 7+.  It avoids constructs that only parse on 7+ (for example, `if` used inline as an expression argument) and sets a compact default table view via `Update-TypeData` while keeping all properties available for `Format-List`/`Export-Csv`.

## Design decisions

- **Registry is authoritative for policy, not live negotiation.**  The tool reports configured/effective policy, not a live TLS handshake.  Live probing is intentionally out of scope for now.
- **Remediator is report-only by default.**  `Set-TlsCompliance.ps1` never writes without `-Apply`, and it uses the .NET registry API rather than `reg.exe` so it works where registry-editing tools are blocked by policy.
- **Build-number matching** is used to align the running OS with Microsoft's per-version table, since build numbers are what CIM reports reliably.
- **Offline-first**: OS-default data is a portable file so air-gapped servers never need Internet access to be audited.
