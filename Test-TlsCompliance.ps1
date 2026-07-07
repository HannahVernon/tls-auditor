<#
.SYNOPSIS
    Audits the SCHANNEL TLS/SSL protocol configuration on a Windows machine and
    reports which protocols are enabled, optional (enabled but not by default),
    or disabled, along with machine and OS context.

.DESCRIPTION
    Reads the SCHANNEL protocol registry keys under
    HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols
    for both the Client and Server roles of each known SSL/TLS protocol version,
    and interprets the Enabled / DisabledByDefault DWORD values into a
    human-readable compliance state.

    It also reports the .NET Framework strong-crypto settings
    (SchUseStrongCrypto and SystemDefaultTlsVersions) for the 64-bit and 32-bit
    v4.0.30319 and v2.0.50727 CLRs, because these govern which TLS versions
    managed applications negotiate.

    The registry is the authoritative source of the configured policy. It does
    NOT reflect protocols that a running process actually negotiates, only what
    the operating system permits. Where a protocol key or value is absent, the
    operating-system default applies (which varies by Windows version).

    Runs against the local machine by default, or a remote machine via the
    remote registry service when -ComputerName is supplied.

.PARAMETER ComputerName
    One or more machine names to audit. Defaults to the local machine.
    Remote auditing requires the Remote Registry service to be running on the
    target and appropriate permissions.

.PARAMETER IncludeNotConfigured
    Include protocols whose registry keys are absent (OS default applies) in
    the protocol output. By default these are still shown; use this switch is
    reserved for future filtering and currently has no suppressing effect.

.PARAMETER DefaultsPath
    Path to the portable OS-defaults JSON file (tls-defaults.json). In audit
    mode, if this file exists it is loaded and used as the source of documented
    OS defaults; if it is absent, the script falls back to its built-in table.
    In update mode, this is the output path the refreshed JSON is written to.
    Defaults to tls-defaults.json beside the script.

.PARAMETER UpdateDefaults
    Switches the script into update mode. It downloads Microsoft's Schannel
    protocol table, parses it, and writes a portable tls-defaults.json to
    -DefaultsPath. Run this on an INTERNET-CONNECTED machine, then copy the
    script and the generated JSON to your air-gapped servers. Update mode does
    not audit any machine.

.PARAMETER SourceUrl
    The raw Markdown URL of Microsoft's Schannel protocol document used by
    update mode. Defaults to the public MicrosoftDocs/win32 copy. Override only
    if Microsoft relocates the document.

.EXAMPLE
    .\Test-TlsCompliance.ps1 -UpdateDefaults -DefaultsPath C:\temp\tls-defaults.json

    On an internet-connected machine, downloads and parses Microsoft's protocol
    table and writes the portable defaults file. Copy that file (and this
    script) to air-gapped servers for offline auditing.

.EXAMPLE
    .\Test-TlsCompliance.ps1 -DefaultsPath C:\tools\tls-defaults.json

    Audits the local machine using the supplied offline defaults file instead of
    the built-in table.

.EXAMPLE
    .\Test-TlsCompliance.ps1

    Audits the local machine and writes the protocol and .NET summaries to the
    host, and emits objects to the pipeline.

.EXAMPLE
    .\Test-TlsCompliance.ps1 -ComputerName SERVER01, SERVER02 | Format-Table

    Audits two remote machines and formats the combined protocol results.

.EXAMPLE
    .\Test-TlsCompliance.ps1 | Export-Csv -NoTypeInformation -Path C:\temp\tls-audit.csv

    Captures the protocol results to CSV for a compliance record.

.NOTES
    Author : Hannah Vernon
    Requires: PowerShell 5.1+. Remote auditing requires the Remote Registry
              service on the target machine.

    Enabled / DisabledByDefault interpretation (per protocol, per role):
      Enabled = 0                       -> Disabled
      Enabled <> 0, DisabledByDefault=1 -> Optional (enabled, not negotiated by default)
      Enabled <> 0, DisabledByDefault=0 -> Enabled
      value absent                      -> Not Configured (OS default applies)

    Compliance verdict (opinionated baseline; adjust to your policy):
      Weak protocols   (SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1)
        Effective Enabled       -> Non-Compliant (should be disabled)
        Effective Disabled       -> Compliant
        Effective Not Supported  -> Compliant (OS cannot negotiate it)
      Strong protocols (TLS 1.2, TLS 1.3)
        Effective Enabled       -> Compliant
        Effective Disabled       -> Non-Compliant (should be available)
        Effective Not Supported  -> Review (not supported on this OS)
      Effective Unknown          -> Review (OS default unknown)

    The Effective column reflects an explicit registry setting when present, or
    the documented OS default (OSDefault column) otherwise. OS defaults come from
    Microsoft's official Schannel protocol table:
    https://learn.microsoft.com/windows/win32/secauthn/protocols-in-tls-ssl--schannel-ssp-
    Note: starting with Windows 11 Insider Preview (2024), TLS 1.0/1.1 are being
    disabled by default; in-market OS versions are unaffected as of this writing.

    Offline workflow: the built-in OS-default table is a point-in-time snapshot.
    To refresh it without giving air-gapped servers Internet access, run this
    script with -UpdateDefaults on an Internet-connected machine to produce a
    portable tls-defaults.json, copy that file next to the script on each target,
    and the audit will prefer it over the built-in table.
#>
[CmdletBinding(DefaultParameterSetName = 'Audit')]
param
(
    [Parameter(Position = 0, ValueFromPipeline = $true, ParameterSetName = 'Audit')]
    [string[]] $ComputerName = $env:COMPUTERNAME,

    [Parameter(ParameterSetName = 'Audit')]
    [switch] $IncludeNotConfigured,

    [Parameter(Mandatory = $true, ParameterSetName = 'Update')]
    [switch] $UpdateDefaults,

    [Parameter(ParameterSetName = 'Update')]
    [string] $SourceUrl = 'https://raw.githubusercontent.com/MicrosoftDocs/win32/docs/desktop-src/SecAuthN/protocols-in-tls-ssl--schannel-ssp-.md',

    [string] $DefaultsPath = (Join-Path -Path $PSScriptRoot -ChildPath 'tls-defaults.json')
)

begin
{
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    # Default to a compact table view; full detail remains via Format-List * or Export-Csv.
    Update-TypeData -TypeName 'Tls.Compliance.Protocol' `
        -DefaultDisplayPropertySet 'Protocol', 'Role', 'Effective', 'Compliance' `
        -Force -ErrorAction SilentlyContinue

    $protocolKeyRoot = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'

    # Ordered oldest-to-newest so the report reads naturally.
    $protocols = @(
        'SSL 2.0'
        'SSL 3.0'
        'TLS 1.0'
        'TLS 1.1'
        'TLS 1.2'
        'TLS 1.3'
    )

    $roles = @('Client', 'Server')

    # Protocols considered weak/deprecated. Anything not listed is treated as strong.
    $weakProtocols = @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1')

    function New-TlsProfile
    {
        <#
            .SYNOPSIS
                Builds one OS-default profile object: a minimum build number, a
                human-readable label, and a hashtable of 'Protocol|Role' defaults.
        #>
        param
        (
            [int]    $MinBuild,
            [string] $Label,
            [string] $Ssl2Client, [string] $Ssl2Server,
            [string] $Ssl3Client, [string] $Ssl3Server,
            [string] $Tls10,      [string] $Tls11,
            [string] $Tls12,      [string] $Tls13
        )

        return [pscustomobject]@{
            MinBuild  = $MinBuild
            Label     = $Label
            Protocols = @{
                'SSL 2.0|Client' = $Ssl2Client
                'SSL 2.0|Server' = $Ssl2Server
                'SSL 3.0|Client' = $Ssl3Client
                'SSL 3.0|Server' = $Ssl3Server
                'TLS 1.0|Client' = $Tls10
                'TLS 1.0|Server' = $Tls10
                'TLS 1.1|Client' = $Tls11
                'TLS 1.1|Server' = $Tls11
                'TLS 1.2|Client' = $Tls12
                'TLS 1.2|Server' = $Tls12
                'TLS 1.3|Client' = $Tls13
                'TLS 1.3|Server' = $Tls13
            }
        }
    }

    function Get-BuiltInTlsDefaultProfiles
    {
        <#
            .SYNOPSIS
                The built-in, point-in-time snapshot of Microsoft's Schannel
                default table, expressed as an array of profile objects ordered
                newest-first. Used when no external tls-defaults.json is supplied.
                Source: https://learn.microsoft.com/windows/win32/secauthn/protocols-in-tls-ssl--schannel-ssp-
        #>
        $NS = 'Not Supported'
        $EN = 'Enabled'
        $DIS = 'Disabled'

        return @(
            New-TlsProfile 20348 'Windows Server 2022+/Windows 11'      $NS  $NS  $DIS $DIS $EN  $EN  $EN $EN
            New-TlsProfile 14393 'Windows 10 1607+/Server 2016-2019'    $NS  $NS  $DIS $DIS $EN  $EN  $EN $NS
            New-TlsProfile 10240 'Windows 10 1507/1511'                 $DIS $DIS $EN  $EN  $EN  $EN  $EN $NS
            New-TlsProfile  9600 'Windows 8.1/Server 2012 R2'           $DIS $DIS $EN  $EN  $EN  $EN  $EN $NS
            New-TlsProfile  9200 'Windows 8/Server 2012'                $DIS $DIS $EN  $EN  $EN  $EN  $EN $NS
            New-TlsProfile  7600 'Windows 7/Server 2008 R2'             $DIS $EN  $EN  $EN  $EN  $DIS $DIS $NS
            New-TlsProfile  6001 'Windows Vista/Server 2008'            $DIS $EN  $EN  $EN  $EN  $DIS $DIS $NS
        )
    }

    function Get-OsBuildPatternMap
    {
        <#
            .SYNOPSIS
                Maps the OS-label text used in Microsoft's table rows to a minimum
                OS build number, so parsed rows can be matched to audited machines
                (which we identify by build number). Ordered most-specific first.
        #>
        return @(
            [pscustomobject]@{ Pattern = 'Windows Server 2025';       MinBuild = 26100 }
            [pscustomobject]@{ Pattern = 'Windows 11, version 24H2';  MinBuild = 26100 }
            [pscustomobject]@{ Pattern = 'Windows 11, version 23H2';  MinBuild = 22631 }
            [pscustomobject]@{ Pattern = 'Windows 11, version 22H2';  MinBuild = 22621 }
            [pscustomobject]@{ Pattern = 'Windows 11, version 21H2';  MinBuild = 22000 }
            [pscustomobject]@{ Pattern = 'Windows Server 2022';       MinBuild = 20348 }
            [pscustomobject]@{ Pattern = 'Windows 10, version 22H2';  MinBuild = 19045 }
            [pscustomobject]@{ Pattern = 'Windows 10, version 21H2';  MinBuild = 19044 }
            [pscustomobject]@{ Pattern = 'Windows 10, version 21H1';  MinBuild = 19043 }
            [pscustomobject]@{ Pattern = 'Windows 10, version 20H2';  MinBuild = 19042 }
            [pscustomobject]@{ Pattern = 'Windows 10, version 2004';  MinBuild = 19041 }
            [pscustomobject]@{ Pattern = 'Windows 10, version 1909';  MinBuild = 18363 }
            [pscustomobject]@{ Pattern = 'Windows 10, version 1903';  MinBuild = 18362 }
            [pscustomobject]@{ Pattern = 'Windows 10, version 1809';  MinBuild = 17763 }
            [pscustomobject]@{ Pattern = 'Windows 10, version 1803';  MinBuild = 17134 }
            [pscustomobject]@{ Pattern = 'Windows 10, version 1709';  MinBuild = 16299 }
            [pscustomobject]@{ Pattern = 'Windows 10, version 1703';  MinBuild = 15063 }
            [pscustomobject]@{ Pattern = 'Windows 10, version 1607';  MinBuild = 14393 }
            [pscustomobject]@{ Pattern = 'Windows 10, version 1511';  MinBuild = 10586 }
            [pscustomobject]@{ Pattern = 'Windows 10, version 1507';  MinBuild = 10240 }
            [pscustomobject]@{ Pattern = 'Windows 8.1';               MinBuild =  9600 }
            [pscustomobject]@{ Pattern = 'Server 2012 R2';            MinBuild =  9600 }
            [pscustomobject]@{ Pattern = 'Windows 8';                 MinBuild =  9200 }
            [pscustomobject]@{ Pattern = 'Server 2012';              MinBuild =  9200 }
            [pscustomobject]@{ Pattern = 'Windows 7';                 MinBuild =  7600 }
            [pscustomobject]@{ Pattern = 'Server 2008 R2';            MinBuild =  7600 }
            [pscustomobject]@{ Pattern = 'Server 2008 with';          MinBuild =  6002 }
            [pscustomobject]@{ Pattern = 'Windows Vista';             MinBuild =  6000 }
            [pscustomobject]@{ Pattern = 'Server 2008';               MinBuild =  6000 }
        )
    }

    function Convert-DefaultStateText
    {
        <#
            .SYNOPSIS
                Normalizes a raw table cell value to one of the canonical states
                used throughout the script.
        #>
        param ([string] $Text)

        $t = ($Text -replace '\*', '').Trim()

        switch -Regex ($t)
        {
            '^(?i)enabled$'        { return 'Enabled' }
            '^(?i)disabled$'       { return 'Disabled' }
            '^(?i)not\s+supported$' { return 'Not Supported' }
            default                 { return $t }
        }
    }

    function Update-TlsDefaultFile
    {
        <#
            .SYNOPSIS
                Downloads Microsoft's Schannel protocol document (Markdown),
                parses the TLS and pre-TLS (SSL) tables, and writes a portable
                tls-defaults.json to the given path. Internet access required.
        #>
        [CmdletBinding()]
        param
        (
            [Parameter(Mandatory = $true)] [string] $SourceUrl,
            [Parameter(Mandatory = $true)] [string] $OutputPath
        )

        Write-Verbose "Downloading $SourceUrl"

        # Prefer modern TLS for the download itself on older PowerShell hosts.
        try
        {
            [Net.ServicePointManager]::SecurityProtocol =
                [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        }
        catch
        {
            Write-Verbose 'Could not raise SecurityProtocol; continuing with host default.'
        }

        $response = Invoke-WebRequest -Uri $SourceUrl -UseBasicParsing
        $markdown = $response.Content
        $lines = $markdown -split "`r?`n"

        $patternMap = Get-OsBuildPatternMap
        $byBuild = @{}

        function Split-MarkdownRow
        {
            param ([string] $Line)

            # Microsoft's Markdown uses non-breaking spaces (U+00A0) inside OS
            # names; normalize them to regular spaces so pattern matching works.
            $normalized = $Line -replace ([char] 0x00A0), ' '
            $trimmed = $normalized.Trim().Trim('|')
            return ($trimmed -split '\|') | ForEach-Object { $_.Trim() }
        }

        function Resolve-RowBuild
        {
            param ([string] $Label, $Map)

            foreach ($entry in $Map)
            {
                if ($Label -like "*$($entry.Pattern)*")
                {
                    return $entry.MinBuild
                }
            }

            return $null
        }

        function Add-ProtocolDefault
        {
            param ($Store, [int] $Build, [string] $Label, [string] $Key, [string] $Value)

            if (-not $Store.ContainsKey($Build))
            {
                $Store[$Build] = @{ Label = $Label; Protocols = @{} }
            }

            # Multiple OS rows can share one build (e.g. Server 2025 and Win 11
            # 24H2 are both 26100); combine their labels so the profile is not
            # mislabelled as only one of them.
            $existing = $Store[$Build].Label
            if ([string]::IsNullOrWhiteSpace($existing))
            {
                $Store[$Build].Label = $Label
            }
            elseif ($existing -notlike "*$Label*" -and $Label -notlike "*$existing*")
            {
                $Store[$Build].Label = "$existing / $Label"
            }

            $Store[$Build].Protocols[$Key] = (Convert-DefaultStateText -Text $Value)
        }

        $currentTable = 'None'

        foreach ($line in $lines)
        {
            if ($line -notmatch '^\s*\|')
            {
                # A blank/non-table line ends the current table block.
                if ($line.Trim().Length -eq 0) { $currentTable = 'None' }
                continue
            }

            $cells = Split-MarkdownRow -Line $line

            # Header detection sets the active table type.
            if ($line -match 'TLS 1\.3 Server') { $currentTable = 'TLS'; continue }
            if ($line -match 'SSL3 Server')     { $currentTable = 'SSL'; continue }
            if ($line -match 'DTLS')            { $currentTable = 'None'; continue }

            # Skip separator rows (---) and the leading 'Windows OS' header remnants.
            if ($line -match '^\s*\|\s*-') { continue }
            if ($cells[0] -eq 'Windows OS') { continue }

            $build = Resolve-RowBuild -Label $cells[0] -Map $patternMap
            if ($null -eq $build)
            {
                if ($currentTable -in @('TLS', 'SSL'))
                {
                    Write-Verbose "No build mapping for row label '$($cells[0])'; skipping."
                }
                continue
            }

            switch ($currentTable)
            {
                'TLS'
                {
                    # cells: Label, TLS10 C, TLS10 S, TLS11 C, TLS11 S, TLS12 C, TLS12 S, TLS13 C, TLS13 S
                    if ($cells.Count -ge 9)
                    {
                        Add-ProtocolDefault $byBuild $build $cells[0] 'TLS 1.0|Client' $cells[1]
                        Add-ProtocolDefault $byBuild $build $cells[0] 'TLS 1.0|Server' $cells[2]
                        Add-ProtocolDefault $byBuild $build $cells[0] 'TLS 1.1|Client' $cells[3]
                        Add-ProtocolDefault $byBuild $build $cells[0] 'TLS 1.1|Server' $cells[4]
                        Add-ProtocolDefault $byBuild $build $cells[0] 'TLS 1.2|Client' $cells[5]
                        Add-ProtocolDefault $byBuild $build $cells[0] 'TLS 1.2|Server' $cells[6]
                        Add-ProtocolDefault $byBuild $build $cells[0] 'TLS 1.3|Client' $cells[7]
                        Add-ProtocolDefault $byBuild $build $cells[0] 'TLS 1.3|Server' $cells[8]
                    }
                }
                'SSL'
                {
                    # cells: Label, PCT 1.0, SSL2 C, SSL2 S, SSL3 C, SSL3 S
                    if ($cells.Count -ge 6)
                    {
                        Add-ProtocolDefault $byBuild $build $cells[0] 'SSL 2.0|Client' $cells[2]
                        Add-ProtocolDefault $byBuild $build $cells[0] 'SSL 2.0|Server' $cells[3]
                        Add-ProtocolDefault $byBuild $build $cells[0] 'SSL 3.0|Client' $cells[4]
                        Add-ProtocolDefault $byBuild $build $cells[0] 'SSL 3.0|Server' $cells[5]
                    }
                }
            }
        }

        if ($byBuild.Count -eq 0)
        {
            throw "Parsed no protocol rows from $SourceUrl. The document layout may have changed."
        }

        $profiles = $byBuild.GetEnumerator() |
            Sort-Object { [int] $_.Key } -Descending |
            ForEach-Object {
                [pscustomobject]@{
                    MinBuild  = [int] $_.Key
                    Label     = $_.Value.Label
                    Protocols = $_.Value.Protocols
                }
            }

        $document = [pscustomobject]@{
            SourceUrl    = $SourceUrl
            GeneratedUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            ProfileCount = @($profiles).Count
            Profiles     = @($profiles)
        }

        $json = $document | ConvertTo-Json -Depth 6
        [System.IO.File]::WriteAllText($OutputPath, $json, (New-Object System.Text.UTF8Encoding($false)))

        Write-Host "Wrote $($document.ProfileCount) OS-default profiles to $OutputPath" -ForegroundColor Green
        Write-Host "Source: $SourceUrl" -ForegroundColor DarkGray
        Write-Host "Generated (UTC): $($document.GeneratedUtc)" -ForegroundColor DarkGray
    }

    function Import-TlsDefaultProfiles
    {
        <#
            .SYNOPSIS
                Loads OS-default profiles from a tls-defaults.json file, converting
                each profile's Protocols object into a hashtable. Returns $null if
                the file is missing or cannot be parsed.
        #>
        [CmdletBinding()]
        param ([string] $Path)

        if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path))
        {
            return $null
        }

        try
        {
            $raw = Get-Content -LiteralPath $Path -Raw
            $document = $raw | ConvertFrom-Json
        }
        catch
        {
            Write-Warning "Could not read defaults file '$Path': $($_.Exception.Message)"
            return $null
        }

        $sourceProfiles = if ($null -ne $document.PSObject.Properties['Profiles']) { $document.Profiles } else { $document }

        $profiles = foreach ($p in $sourceProfiles)
        {
            $map = @{}
            foreach ($prop in $p.Protocols.PSObject.Properties)
            {
                $map[$prop.Name] = [string] $prop.Value
            }

            [pscustomobject]@{
                MinBuild  = [int] $p.MinBuild
                Label     = [string] $p.Label
                Protocols = $map
            }
        }

        return @($profiles | Sort-Object MinBuild -Descending)
    }

    function Resolve-TlsDefaults
    {
        <#
            .SYNOPSIS
                Given an array of OS-default profiles and an OS build number,
                returns the profile with the greatest MinBuild not exceeding the
                build, or $null when the build is unknown/unparseable.
        #>
        [CmdletBinding()]
        param
        (
            [object[]] $Profiles,
            [string]   $BuildNumber
        )

        $build = 0
        if (-not [int]::TryParse($BuildNumber, [ref] $build) -or $null -eq $Profiles)
        {
            return $null
        }

        return $Profiles |
            Where-Object { $_.MinBuild -le $build } |
            Sort-Object MinBuild -Descending |
            Select-Object -First 1
    }


    # .NET Framework strong-crypto locations (64-bit view and WOW6432Node view).
    $dotNetKeys = @(
        [pscustomobject]@{ Label = '.NET v4.0.30319 (64-bit)'; Path = 'SOFTWARE\Microsoft\.NETFramework\v4.0.30319' }
        [pscustomobject]@{ Label = '.NET v4.0.30319 (32-bit)'; Path = 'SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319' }
        [pscustomobject]@{ Label = '.NET v2.0.50727 (64-bit)'; Path = 'SOFTWARE\Microsoft\.NETFramework\v2.0.50727' }
        [pscustomobject]@{ Label = '.NET v2.0.50727 (32-bit)'; Path = 'SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v2.0.50727' }
    )

    function Get-RegistryDword
    {
        <#
            .SYNOPSIS
                Reads a single DWORD value from an already-open registry base key.
                Returns $null when the sub-key or the value is absent.
        #>
        [CmdletBinding()]
        param
        (
            [Parameter(Mandatory = $true)]
            [Microsoft.Win32.RegistryKey] $BaseKey,

            [Parameter(Mandatory = $true)]
            [string] $SubKeyPath,

            [Parameter(Mandatory = $true)]
            [string] $ValueName
        )

        $subKey = $BaseKey.OpenSubKey($SubKeyPath)

        if ($null -eq $subKey)
        {
            return $null
        }

        try
        {
            $value = $subKey.GetValue($ValueName, $null)
        }
        finally
        {
            $subKey.Close()
        }

        if ($null -eq $value)
        {
            return $null
        }

        return [int64]([uint32] $value)
    }

    function Resolve-ProtocolState
    {
        <#
            .SYNOPSIS
                Interprets the Enabled / DisabledByDefault DWORD pair into a state string.
        #>
        [CmdletBinding()]
        param
        (
            [Nullable[int64]] $Enabled,
            [Nullable[int64]] $DisabledByDefault
        )

        if ($null -eq $Enabled -and $null -eq $DisabledByDefault)
        {
            return 'Not Configured (OS default)'
        }

        if ($null -ne $Enabled -and $Enabled -eq 0)
        {
            return 'Disabled'
        }

        # Enabled is absent (treated as on) or non-zero at this point.
        if ($null -ne $DisabledByDefault -and $DisabledByDefault -ne 0)
        {
            return 'Optional (enabled, not by default)'
        }

        return 'Enabled'
    }

    function Resolve-Compliance
    {
        <#
            .SYNOPSIS
                Returns a compliance verdict for a protocol given its role state,
                based on whether the protocol is weak/deprecated or strong.
        #>
        [CmdletBinding()]
        param
        (
            [Parameter(Mandatory = $true)]
            [string] $Protocol,

            [Parameter(Mandatory = $true)]
            [string] $EffectiveState,

            [Parameter(Mandatory = $true)]
            [string[]] $WeakProtocols
        )

        $isWeak = $WeakProtocols -contains $Protocol

        switch ($EffectiveState)
        {
            'Unknown'
            {
                return 'Review (OS default unknown)'
            }
            'Not Supported'
            {
                # A weak protocol that the OS cannot speak is fine; a strong one that
                # is unavailable is an OS limitation the auditor should note.
                if ($isWeak) { return 'Compliant' } else { return 'Review (not supported on this OS)' }
            }
            'Disabled'
            {
                if ($isWeak) { return 'Compliant' } else { return 'Non-Compliant' }
            }
            default
            {
                # Enabled (whether by explicit registry setting or OS default).
                if ($isWeak) { return 'Non-Compliant' } else { return 'Compliant' }
            }
        }
    }

    # --- Mode dispatch -----------------------------------------------------
    # Update mode: refresh the portable defaults file from Microsoft, then stop.
    if ($PSCmdlet.ParameterSetName -eq 'Update')
    {
        Update-TlsDefaultFile -SourceUrl $SourceUrl -OutputPath $DefaultsPath
        return
    }

    # Audit mode: prefer an external defaults file; fall back to the built-in table.
    $tlsProfiles = Import-TlsDefaultProfiles -Path $DefaultsPath

    if ($null -ne $tlsProfiles)
    {
        $defaultsSource = "external file: $DefaultsPath"
    }
    else
    {
        $tlsProfiles = Get-BuiltInTlsDefaultProfiles
        $defaultsSource = 'built-in table (snapshot)'
    }

    Write-Verbose "OS-default source: $defaultsSource"
}

process
{
    if ($PSCmdlet.ParameterSetName -eq 'Update')
    {
        return
    }

    foreach ($machine in $ComputerName)
    {
        Write-Verbose "Auditing $machine"

        $baseKey = $null
        $osCaption = 'Unknown'
        $osVersion = 'Unknown'
        $osBuild = 'Unknown'
        $collectedAt = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ssK')

        try
        {
            # OS context via CIM (DCOM fallback keeps this working without WinRM).
            try
            {
                if ($machine -eq $env:COMPUTERNAME -or $machine -eq 'localhost' -or $machine -eq '.')
                {
                    $os = Get-CimInstance -ClassName Win32_OperatingSystem
                }
                else
                {
                    $cimOptions = New-CimSessionOption -Protocol Dcom
                    $cimSession = New-CimSession -ComputerName $machine -SessionOption $cimOptions
                    $os = Get-CimInstance -CimSession $cimSession -ClassName Win32_OperatingSystem
                    Remove-CimSession -CimSession $cimSession
                }

                $osCaption = $os.Caption
                $osVersion = $os.Version
                $osBuild = $os.BuildNumber
            }
            catch
            {
                Write-Warning "Could not read OS info from ${machine}: $($_.Exception.Message)"
            }

            # Open the HKLM hive locally or remotely.
            if ($machine -eq $env:COMPUTERNAME -or $machine -eq 'localhost' -or $machine -eq '.')
            {
                $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
                    [Microsoft.Win32.RegistryHive]::LocalMachine,
                    [Microsoft.Win32.RegistryView]::Registry64)
            }
            else
            {
                $baseKey = [Microsoft.Win32.RegistryKey]::OpenRemoteBaseKey(
                    [Microsoft.Win32.RegistryHive]::LocalMachine,
                    $machine,
                    [Microsoft.Win32.RegistryView]::Registry64)
            }

            $selectedProfile = Resolve-TlsDefaults -Profiles $tlsProfiles -BuildNumber ([string] $osBuild)
            $osProfile = if ($null -ne $selectedProfile) { $selectedProfile.Label } else { 'Unknown OS' }
            $osDefaultsMap = if ($null -ne $selectedProfile) { $selectedProfile.Protocols } else { $null }

            Write-Host ''
            Write-Host "==== TLS audit: $machine ====" -ForegroundColor Cyan
            Write-Host ("  OS      : {0} (build {1}, {2})" -f $osCaption, $osBuild, $osVersion)
            Write-Host ("  Profile : {0}" -f $osProfile)

            $machineResults = foreach ($protocol in $protocols)
            {
                foreach ($role in $roles)
                {
                    $subKeyPath = Join-Path -Path $protocolKeyRoot -ChildPath (Join-Path -Path $protocol -ChildPath $role)

                    $enabledValue = Get-RegistryDword -BaseKey $baseKey -SubKeyPath $subKeyPath -ValueName 'Enabled'
                    $disabledValue = Get-RegistryDword -BaseKey $baseKey -SubKeyPath $subKeyPath -ValueName 'DisabledByDefault'

                    $state = Resolve-ProtocolState -Enabled $enabledValue -DisabledByDefault $disabledValue
                    $isConfigured = ($state -ne 'Not Configured (OS default)')

                    # The documented OS default for this protocol/role, if known.
                    $osDefault = 'Unknown'
                    if ($null -ne $osDefaultsMap -and $osDefaultsMap.ContainsKey("$protocol|$role"))
                    {
                        $osDefault = $osDefaultsMap["$protocol|$role"]
                    }

                    # Effective state: an explicit registry setting overrides the OS
                    # default; otherwise the OS default applies.
                    if ($isConfigured)
                    {
                        # Both 'Enabled' and 'Optional (enabled...)' mean the protocol is on.
                        $effective = if ($state -eq 'Disabled') { 'Disabled' } else { 'Enabled' }
                    }
                    else
                    {
                        $effective = $osDefault
                    }

                    $compliance = Resolve-Compliance -Protocol $protocol -EffectiveState $effective -WeakProtocols $weakProtocols

                    [pscustomobject]@{
                        PSTypeName        = 'Tls.Compliance.Protocol'
                        MachineName       = $machine
                        OSCaption         = $osCaption
                        OSVersion         = $osVersion
                        OSBuild           = $osBuild
                        OSProfile         = $osProfile
                        Protocol          = $protocol
                        Role              = $role
                        Enabled           = if ($null -eq $enabledValue) { '(absent)' } else { $enabledValue }
                        DisabledByDefault = if ($null -eq $disabledValue) { '(absent)' } else { $disabledValue }
                        State             = $state
                        OSDefault         = $osDefault
                        Effective         = $effective
                        Compliance        = $compliance
                        CollectedAt       = $collectedAt
                    }
                }
            }

            # Emit the per-protocol objects to the pipeline.
            $machineResults

            # Compliance rollup for a quick at-a-glance verdict.
            $nonCompliant = @($machineResults | Where-Object { $_.Compliance -eq 'Non-Compliant' })
            $reviewItems = @($machineResults | Where-Object { $_.Compliance -like 'Review*' })

            Write-Host ''
            if ($nonCompliant.Count -eq 0)
            {
                Write-Host ("  RESULT  : COMPLIANT - no non-compliant protocol/role settings ({0} reviewed)" -f @($machineResults).Count) -ForegroundColor Green
            }
            else
            {
                Write-Host ("  RESULT  : NON-COMPLIANT - {0} finding(s):" -f $nonCompliant.Count) -ForegroundColor Red
                foreach ($item in $nonCompliant)
                {
                    $shouldBe = if ($item.Protocol -in $weakProtocols) { 'Disabled' } else { 'Enabled' }
                    Write-Host ("            {0} {1} = {2} (should be {3})" -f `
                        $item.Protocol, $item.Role, $item.Effective, $shouldBe) -ForegroundColor Red
                }
            }

            if ($reviewItems.Count -gt 0)
            {
                Write-Host ("  REVIEW  : {0} item(s) need manual review (see Compliance column)." -f $reviewItems.Count) -ForegroundColor Yellow
            }

            # .NET Framework strong-crypto summary to the verbose stream and host.
            Write-Host ''
            Write-Host ".NET Framework TLS settings on $machine" -ForegroundColor Cyan

            foreach ($dotNet in $dotNetKeys)
            {
                $strongCrypto = Get-RegistryDword -BaseKey $baseKey -SubKeyPath $dotNet.Path -ValueName 'SchUseStrongCrypto'
                $sysDefault = Get-RegistryDword -BaseKey $baseKey -SubKeyPath $dotNet.Path -ValueName 'SystemDefaultTlsVersions'

                $strongText = if ($null -eq $strongCrypto) { '(absent)' } else { $strongCrypto }
                $defaultText = if ($null -eq $sysDefault) { '(absent)' } else { $sysDefault }

                Write-Host ("  {0,-26} SchUseStrongCrypto={1,-9} SystemDefaultTlsVersions={2}" -f $dotNet.Label, $strongText, $defaultText)
            }

            Write-Host ''
        }
        finally
        {
            if ($null -ne $baseKey)
            {
                $baseKey.Close()
            }
        }
    }
}

end
{
}
