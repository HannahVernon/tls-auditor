# Contributing to tls-auditor

Thanks for your interest in improving tls-auditor.  This document covers the prerequisites, branching model, coding standards, and pull-request expectations for the project.

## Prerequisites

- Windows with **Windows PowerShell 5.1** or **PowerShell 7+**.  The script is tested on both.
- For update mode (refreshing the OS-defaults file), a machine with Internet access to raw.githubusercontent.com.
- Optional: [Pester](https://pester.dev/) if you add automated tests.

## Branch Model

- `main` - release branch.  Protected; changes arrive only via reviewed pull requests.
- `dev` - integration branch.  Protected; feature and fix branches target `dev`.
- `feature/<short-description>` - new features, branched from `dev`.
- `fix/<short-description>` - bug fixes, branched from `dev`.

Open pull requests against `dev`.  Releases are cut by merging `dev` into `main`.

Use `git switch` / `git switch -c` to change or create branches, and `git restore` to restore files.

## Coding Standards

The tooling is PowerShell.  Please follow these conventions:

- Every `.ps1` file has comment-based help (`.SYNOPSIS` at minimum) before `[CmdletBinding()]`.
- Validate scripts with the PowerShell parser before committing:

  ```powershell
  $errors = $null; $tokens = $null
  [System.Management.Automation.Language.Parser]::ParseFile(
      "path\to\script.ps1", [ref]$tokens, [ref]$errors) | Out-Null
  if ($errors.Count -gt 0) { $errors | ForEach-Object { Write-Error $_.Message } }
  ```

- Keep the script compatible with both Windows PowerShell 5.1 and PowerShell 7+.  Avoid syntax that only parses on 7+ (for example, `if` used inline as an expression argument).
- Prefer explicit, readable code over dense one-liners.  Comment only where a reader would otherwise be puzzled.
- Objects emitted to the pipeline stay clean; human-readable summaries go to the host stream (`Write-Host`) so `Export-Csv` / `Format-Table` are unaffected.
- Line endings for `.ps1` files are CRLF (enforced by `.gitattributes`).

## Documentation

Update documentation in the same change that alters behavior:

- `README.md` - quick start, usage, requirements.
- `FEATURE-GUIDE.md` - user-facing behavior and options.
- `ARCHITECTURE.md` - structure, data flow, and design decisions.
- `THIRD-PARTY-NOTICES.md` - if you add any dependency.

## Pull Request Expectations

- One logical change per PR.
- Fill in the pull-request template completely.
- Note how you tested (parser validation, manual run on which OS, Pester if applicable).
- No commented-out code or debug leftovers.
- New dependencies must be permissively licensed (MIT / Apache-2.0 / BSD) and security-vetted.
