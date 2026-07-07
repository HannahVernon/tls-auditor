# Third-Party Notices

tls-auditor has **no third-party runtime dependencies**.  It is written in PowerShell and uses only cmdlets and .NET types included with Windows PowerShell 5.1 / PowerShell 7+ and the operating system.

## Data source (update mode)

When run with `-UpdateDefaults`, the script downloads and parses Microsoft's
public documentation to refresh its OS-default table:

- **Source:** "Protocols in TLS/SSL (Schannel SSP)" - Microsoft Learn / MicrosoftDocs.
- **URL:** https://learn.microsoft.com/windows/win32/secauthn/protocols-in-tls-ssl--schannel-ssp-
- **Raw Markdown:** https://raw.githubusercontent.com/MicrosoftDocs/win32/docs/desktop-src/SecAuthN/protocols-in-tls-ssl--schannel-ssp-.md
- **License:** Microsoft documentation is licensed under [CC BY 4.0](https://github.com/MicrosoftDocs/win32/blob/docs/LICENSE); code samples under the [MIT License](https://github.com/MicrosoftDocs/win32/blob/docs/LICENSE-CODE).

Only the factual protocol-default values are extracted; no documentation prose is redistributed in this repository.

If a dependency is ever added, record it here with the package name, version, copyright holder, and license type.
