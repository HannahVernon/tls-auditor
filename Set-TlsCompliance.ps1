<#
.SYNOPSIS
    Remediates the SCHANNEL TLS/SSL protocol configuration on a Windows machine
    to bring it into line with the baseline enforced by Test-TlsCompliance.ps1.
    Companion remediator to that auditor.

.DESCRIPTION
    Writes the SCHANNEL protocol registry keys under
    HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols
    (and, optionally, the .NET Framework strong-crypto values) to disable weak
    protocols and enable strong ones.

    The remediator is REPORT-ONLY by default: it prints the exact registry
    changes it would make (current value -> new value) and writes nothing.
    Pass -Apply to perform the changes. It also honours the standard -WhatIf and
    -Confirm risk-mitigation switches.

    Actions are selected with individual switches:

      -DisableWeakProtocols    Disable SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1
                               (Enabled=0, DisabledByDefault=1).
      -EnableStrongProtocols   Enable TLS 1.2 and TLS 1.3
                               (Enabled=1, DisabledByDefault=0). TLS 1.3 is only
                               written on operating systems whose Schannel
                               implementation supports it (Windows Server 2022 /
                               Windows 11, build 20348 and later).
      -EnableDotNetStrongCrypto  Set SchUseStrongCrypto=1 and
                               SystemDefaultTlsVersions=1 on the 64-bit and
                               32-bit v4.0.30319 and v2.0.50727 CLR keys.

    When NONE of the three action switches are supplied, the remediator reports
    what full hardening (all three actions) would change but still requires
    -Apply to write anything.

    Protocol changes apply to both the Client and Server roles by default.
    Use -ClientOnly or -ServerOnly to restrict protocol changes to a single
    role. These two switches are mutually exclusive and do not affect the .NET
    strong-crypto action.

    IMPORTANT: SCHANNEL protocol changes only take effect after a reboot. The
    remediator prints a reminder whenever it makes (or would make) protocol
    changes.

.PARAMETER ComputerName
    One or more machine names to remediate. Defaults to the local machine.
    Remote remediation requires the Remote Registry service to be running on the
    target and administrative permissions there.

.PARAMETER DisableWeakProtocols
    Disable the weak/deprecated protocols (SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1).

.PARAMETER EnableStrongProtocols
    Enable the strong protocols (TLS 1.2 and, where supported, TLS 1.3).

.PARAMETER EnableDotNetStrongCrypto
    Set the .NET Framework strong-crypto values (SchUseStrongCrypto,
    SystemDefaultTlsVersions) so managed applications negotiate modern TLS.

.PARAMETER ClientOnly
    Restrict protocol changes to the Client role. Mutually exclusive with
    -ServerOnly. Does not affect the .NET strong-crypto action.

.PARAMETER ServerOnly
    Restrict protocol changes to the Server role. Mutually exclusive with
    -ClientOnly. Does not affect the .NET strong-crypto action.

.PARAMETER Apply
    Actually write the registry changes. Without this switch the remediator is
    report-only and writes nothing.

.PARAMETER BackupPath
    Directory in which to write .reg backups of the affected registry keys
    before any change is made. Only honoured with -Apply. Backups are produced
    with the .NET registry API (not reg.exe), so they work for local and remote
    machines and are unaffected by the DisableRegistryTools policy. The
    directory is created if it does not exist.

.EXAMPLE
    .\Set-TlsCompliance.ps1

    Report-only. Shows every change that full hardening (disable weak, enable
    strong, .NET strong-crypto) would make on the local machine. Writes nothing.

.EXAMPLE
    .\Set-TlsCompliance.ps1 -DisableWeakProtocols -WhatIf

    Shows, via the standard -WhatIf channel, the changes that disabling the weak
    protocols would make.

.EXAMPLE
    .\Set-TlsCompliance.ps1 -DisableWeakProtocols -EnableStrongProtocols -Apply -BackupPath C:\tls-backups

    Backs up the affected keys to C:\tls-backups, then disables the weak
    protocols and enables the strong ones on the local machine. Reboot required.

.EXAMPLE
    .\Set-TlsCompliance.ps1 -ServerOnly -DisableWeakProtocols -Apply

    Disables the weak protocols for the Server role only. Reboot required.

.EXAMPLE
    .\Set-TlsCompliance.ps1 -ComputerName SERVER01 -EnableDotNetStrongCrypto -Apply

    Sets the .NET Framework strong-crypto values on a remote machine.

.NOTES
    Run Test-TlsCompliance.ps1 first to see the current state, and again after
    the reboot to confirm the machine is compliant.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param
(
    [Parameter(Position = 0, ValueFromPipeline = $true)]
    [string[]] $ComputerName = $env:COMPUTERNAME,

    [switch] $DisableWeakProtocols,

    [switch] $EnableStrongProtocols,

    [switch] $EnableDotNetStrongCrypto,

    [switch] $ClientOnly,

    [switch] $ServerOnly,

    [switch] $Apply,

    [string] $BackupPath
)

begin
{
    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'

    if ($ClientOnly -and $ServerOnly)
    {
        throw '-ClientOnly and -ServerOnly are mutually exclusive; specify at most one.'
    }

    $protocolKeyRoot = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'

    # Weak/deprecated protocols that hardening disables.
    $weakProtocols = @('SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1')

    # Strong protocols that hardening enables. TLS 1.3 is gated on OS support.
    $strongProtocols = @('TLS 1.2', 'TLS 1.3')

    # Minimum OS build whose Schannel supports TLS 1.3 (Server 2022 / Windows 11).
    $tls13MinBuild = 20348

    # Roles targeted by protocol changes.
    if ($ClientOnly)
    {
        $roles = @('Client')
    }
    elseif ($ServerOnly)
    {
        $roles = @('Server')
    }
    else
    {
        $roles = @('Client', 'Server')
    }

    # When no action switch is supplied, plan full hardening (report-only unless -Apply).
    $anyActionSelected = $DisableWeakProtocols -or $EnableStrongProtocols -or $EnableDotNetStrongCrypto
    $doDisableWeak = if ($anyActionSelected) { [bool] $DisableWeakProtocols } else { $true }
    $doEnableStrong = if ($anyActionSelected) { [bool] $EnableStrongProtocols } else { $true }
    $doDotNet = if ($anyActionSelected) { [bool] $EnableDotNetStrongCrypto } else { $true }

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

    function Set-RegistryDword
    {
        <#
            .SYNOPSIS
                Creates the sub-key if needed and writes a DWORD value. Requires a
                base key opened with write access. Honoured only when -Apply.
        #>
        [CmdletBinding()]
        param
        (
            [Parameter(Mandatory = $true)]
            [Microsoft.Win32.RegistryKey] $BaseKey,

            [Parameter(Mandatory = $true)]
            [string] $SubKeyPath,

            [Parameter(Mandatory = $true)]
            [string] $ValueName,

            [Parameter(Mandatory = $true)]
            [int] $Data
        )

        $subKey = $BaseKey.CreateSubKey($SubKeyPath)

        try
        {
            $subKey.SetValue($ValueName, $Data, [Microsoft.Win32.RegistryValueKind]::DWord)
        }
        finally
        {
            $subKey.Close()
        }
    }

    function Format-DwordDisplay
    {
        <#
            .SYNOPSIS
                Renders a nullable DWORD reading as '(absent)' or its numeric value.
        #>
        param ([Nullable[int64]] $Value)

        if ($null -eq $Value) { return '(absent)' }
        return [string] $Value
    }

    # Accumulates a plan of changes so we can report and (optionally) apply uniformly.
    function New-Change
    {
        param
        (
            [string] $Category,
            [string] $Target,
            [string] $SubKeyPath,
            [string] $ValueName,
            [Nullable[int64]] $Current,
            [int] $Desired
        )

        return [pscustomobject]@{
            Category   = $Category
            Target     = $Target
            SubKeyPath = $SubKeyPath
            ValueName  = $ValueName
            Current    = $Current
            Desired    = $Desired
            NeedsWrite = ($null -eq $Current -or [int64] $Current -ne [int64] $Desired)
        }
    }

    function ConvertTo-RegExportLine
    {
        <#
            .SYNOPSIS
                Formats a single registry value as a .reg-file line, matching the
                "Windows Registry Editor Version 5.00" export syntax.
        #>
        param
        (
            [Microsoft.Win32.RegistryKey] $Key,
            [string] $ValueName
        )

        $kind = $Key.GetValueKind($ValueName)
        # Read strings/expand-strings without environment expansion so the backup is faithful.
        $raw = $Key.GetValue($ValueName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)

        if ($ValueName -eq '')
        {
            $namePart = '@'
        }
        else
        {
            $escapedName = $ValueName.Replace('\', '\\').Replace('"', '\"')
            $namePart = '"' + $escapedName + '"'
        }

        switch ($kind)
        {
            'String'
            {
                $escaped = ([string] $raw).Replace('\', '\\').Replace('"', '\"')
                return "$namePart=`"$escaped`""
            }
            'DWord'
            {
                $dw = [uint32]([int64] $raw -band 0xFFFFFFFF)
                return ('{0}=dword:{1:x8}' -f $namePart, $dw)
            }
            'QWord'
            {
                $bytes = [BitConverter]::GetBytes([uint64] $raw)
                $hex = ($bytes | ForEach-Object { '{0:x2}' -f $_ }) -join ','
                return "$namePart=hex(b):$hex"
            }
            'ExpandString'
            {
                $bytes = [System.Text.Encoding]::Unicode.GetBytes(([string] $raw) + "`0")
                $hex = ($bytes | ForEach-Object { '{0:x2}' -f $_ }) -join ','
                return "$namePart=hex(2):$hex"
            }
            'MultiString'
            {
                $joined = (([string[]] $raw) -join "`0") + "`0`0"
                $bytes = [System.Text.Encoding]::Unicode.GetBytes($joined)
                $hex = ($bytes | ForEach-Object { '{0:x2}' -f $_ }) -join ','
                return "$namePart=hex(7):$hex"
            }
            'Binary'
            {
                $hex = ([byte[]] $raw | ForEach-Object { '{0:x2}' -f $_ }) -join ','
                return "$namePart=hex:$hex"
            }
            default
            {
                Write-Warning "Skipping value '$ValueName' of unsupported kind '$kind' in backup."
                return $null
            }
        }
    }

    function Get-RegExportBlock
    {
        <#
            .SYNOPSIS
                Recursively renders a registry key (and its descendants) as .reg
                key blocks. $HivePrefix is the full hive name used in .reg files
                (e.g. HKEY_LOCAL_MACHINE).
        #>
        param
        (
            [Microsoft.Win32.RegistryKey] $Key,
            [string] $FullKeyName
        )

        $lines = New-Object System.Collections.Generic.List[string]
        $lines.Add("[$FullKeyName]")

        foreach ($valueName in ($Key.GetValueNames() | Sort-Object))
        {
            $line = ConvertTo-RegExportLine -Key $Key -ValueName $valueName
            if ($null -ne $line)
            {
                $lines.Add($line)
            }
        }

        $lines.Add('')

        foreach ($childName in ($Key.GetSubKeyNames() | Sort-Object))
        {
            $child = $Key.OpenSubKey($childName)
            if ($null -ne $child)
            {
                try
                {
                    foreach ($childLine in (Get-RegExportBlock -Key $child -FullKeyName "$FullKeyName\$childName"))
                    {
                        $lines.Add($childLine)
                    }
                }
                finally
                {
                    $child.Close()
                }
            }
        }

        return $lines
    }

    function Backup-RegistryTree
    {
        <#
            .SYNOPSIS
                Exports an HKLM sub-tree to a .reg file using the .NET registry
                API (works locally and remotely, and does not depend on reg.exe,
                which may be blocked by the DisableRegistryTools policy).
        #>
        param
        (
            [Microsoft.Win32.RegistryKey] $BaseKey,
            [string] $HklmSubKeyPath,
            [string] $FilePath
        )

        $fullKey = "HKLM\$HklmSubKeyPath"
        $key = $BaseKey.OpenSubKey($HklmSubKeyPath)

        if ($null -eq $key)
        {
            Write-Warning "Backup skipped: $fullKey does not exist yet (nothing to back up)."
            return
        }

        try
        {
            $blockLines = Get-RegExportBlock -Key $key -FullKeyName "HKEY_LOCAL_MACHINE\$HklmSubKeyPath"
        }
        finally
        {
            $key.Close()
        }

        $content = @('Windows Registry Editor Version 5.00', '') + $blockLines
        # .reg files are UTF-16 LE with a BOM and CRLF line endings.
        [System.IO.File]::WriteAllText($FilePath, ($content -join "`r`n") + "`r`n", [System.Text.Encoding]::Unicode)
        Write-Host ("  Backed up {0} -> {1}" -f $fullKey, $FilePath) -ForegroundColor DarkGray
    }
}

process
{
    foreach ($machine in $ComputerName)
    {
        $isLocal = ($machine -eq $env:COMPUTERNAME -or $machine -eq 'localhost' -or $machine -eq '.')
        $baseKey = $null
        $osCaption = 'Unknown'
        $osBuild = 'Unknown'
        $osBuildNumber = 0

        try
        {
            # OS context via CIM (DCOM fallback keeps this working without WinRM).
            try
            {
                if ($isLocal)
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
                $osBuild = $os.BuildNumber
                [void][int]::TryParse([string] $osBuild, [ref] $osBuildNumber)
            }
            catch
            {
                Write-Warning "Could not read OS info from ${machine}: $($_.Exception.Message)"
            }

            # Open the HKLM hive. Writable only when applying; report-only reads suffice otherwise.
            if ($isLocal)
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

            $tls13Supported = ($osBuildNumber -ge $tls13MinBuild)

            Write-Host ''
            Write-Host "==== TLS remediation: $machine ====" -ForegroundColor Cyan
            Write-Host ("  OS      : {0} (build {1})" -f $osCaption, $osBuild)
            Write-Host ("  Mode    : {0}" -f $(if ($Apply) { 'APPLY (writing changes)' } else { 'REPORT-ONLY (no changes; pass -Apply to write)' }))
            Write-Host ("  Roles   : {0}" -f ($roles -join ', '))
            $plannedActions = @()
            if ($doDisableWeak) { $plannedActions += 'DisableWeakProtocols' }
            if ($doEnableStrong) { $plannedActions += 'EnableStrongProtocols' }
            if ($doDotNet) { $plannedActions += 'EnableDotNetStrongCrypto' }
            Write-Host ("  Actions : {0}{1}" -f ($plannedActions -join ', '), $(if (-not $anyActionSelected) { ' (default: full hardening)' } else { '' }))

            # Build the change plan.
            $changes = New-Object System.Collections.Generic.List[object]

            if ($doDisableWeak)
            {
                foreach ($protocol in $weakProtocols)
                {
                    foreach ($role in $roles)
                    {
                        $subKeyPath = Join-Path -Path $protocolKeyRoot -ChildPath (Join-Path -Path $protocol -ChildPath $role)
                        $curEnabled = Get-RegistryDword -BaseKey $baseKey -SubKeyPath $subKeyPath -ValueName 'Enabled'
                        $curDisabled = Get-RegistryDword -BaseKey $baseKey -SubKeyPath $subKeyPath -ValueName 'DisabledByDefault'

                        $changes.Add((New-Change -Category 'Disable weak' -Target "$protocol $role" -SubKeyPath $subKeyPath -ValueName 'Enabled' -Current $curEnabled -Desired 0))
                        $changes.Add((New-Change -Category 'Disable weak' -Target "$protocol $role" -SubKeyPath $subKeyPath -ValueName 'DisabledByDefault' -Current $curDisabled -Desired 1))
                    }
                }
            }

            if ($doEnableStrong)
            {
                foreach ($protocol in $strongProtocols)
                {
                    if ($protocol -eq 'TLS 1.3' -and -not $tls13Supported)
                    {
                        Write-Host ("  Note    : TLS 1.3 skipped - Schannel on build {0} does not support it (requires >= {1})." -f $osBuild, $tls13MinBuild) -ForegroundColor DarkYellow
                        continue
                    }

                    foreach ($role in $roles)
                    {
                        $subKeyPath = Join-Path -Path $protocolKeyRoot -ChildPath (Join-Path -Path $protocol -ChildPath $role)
                        $curEnabled = Get-RegistryDword -BaseKey $baseKey -SubKeyPath $subKeyPath -ValueName 'Enabled'
                        $curDisabled = Get-RegistryDword -BaseKey $baseKey -SubKeyPath $subKeyPath -ValueName 'DisabledByDefault'

                        $changes.Add((New-Change -Category 'Enable strong' -Target "$protocol $role" -SubKeyPath $subKeyPath -ValueName 'Enabled' -Current $curEnabled -Desired 1))
                        $changes.Add((New-Change -Category 'Enable strong' -Target "$protocol $role" -SubKeyPath $subKeyPath -ValueName 'DisabledByDefault' -Current $curDisabled -Desired 0))
                    }
                }
            }

            if ($doDotNet)
            {
                foreach ($dotNet in $dotNetKeys)
                {
                    $curStrong = Get-RegistryDword -BaseKey $baseKey -SubKeyPath $dotNet.Path -ValueName 'SchUseStrongCrypto'
                    $curSysDefault = Get-RegistryDword -BaseKey $baseKey -SubKeyPath $dotNet.Path -ValueName 'SystemDefaultTlsVersions'

                    $changes.Add((New-Change -Category '.NET strong-crypto' -Target $dotNet.Label -SubKeyPath $dotNet.Path -ValueName 'SchUseStrongCrypto' -Current $curStrong -Desired 1))
                    $changes.Add((New-Change -Category '.NET strong-crypto' -Target $dotNet.Label -SubKeyPath $dotNet.Path -ValueName 'SystemDefaultTlsVersions' -Current $curSysDefault -Desired 1))
                }
            }

            $pendingChanges = @($changes | Where-Object { $_.NeedsWrite })
            $protocolChangePending = @($pendingChanges | Where-Object { $_.Category -ne '.NET strong-crypto' }).Count -gt 0

            Write-Host ''
            if ($pendingChanges.Count -eq 0)
            {
                Write-Host "  No changes needed - the requested settings are already in place." -ForegroundColor Green
            }
            else
            {
                Write-Host ("  {0} change(s) to make:" -f $pendingChanges.Count) -ForegroundColor Yellow
                foreach ($change in $pendingChanges)
                {
                    Write-Host ("    [{0}] {1} : {2} = {3} -> {4}" -f `
                        $change.Category, $change.Target, $change.ValueName, (Format-DwordDisplay $change.Current), $change.Desired)
                }
            }

            # Optional backup before writing (local or remote), apply only.
            if ($Apply -and $PSBoundParameters.ContainsKey('BackupPath') -and $pendingChanges.Count -gt 0)
            {
                if (-not (Test-Path -LiteralPath $BackupPath))
                {
                    New-Item -ItemType Directory -Path $BackupPath -Force | Out-Null
                }

                $safeMachine = ($machine -replace '[^A-Za-z0-9._-]', '_')
                $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
                Write-Host ''
                Write-Host "  Backing up affected registry keys:" -ForegroundColor DarkGray

                if ($protocolChangePending)
                {
                    Backup-RegistryTree -BaseKey $baseKey -HklmSubKeyPath $protocolKeyRoot -FilePath (Join-Path $BackupPath "$safeMachine-schannel-protocols-$stamp.reg")
                }
                if (@($pendingChanges | Where-Object { $_.Category -eq '.NET strong-crypto' }).Count -gt 0)
                {
                    Backup-RegistryTree -BaseKey $baseKey -HklmSubKeyPath 'SOFTWARE\Microsoft\.NETFramework' -FilePath (Join-Path $BackupPath "$safeMachine-dotnet64-$stamp.reg")
                    Backup-RegistryTree -BaseKey $baseKey -HklmSubKeyPath 'SOFTWARE\WOW6432Node\Microsoft\.NETFramework' -FilePath (Join-Path $BackupPath "$safeMachine-dotnet32-$stamp.reg")
                }
            }

            # Apply the changes (respecting -WhatIf / -Confirm via ShouldProcess).
            if ($pendingChanges.Count -gt 0)
            {
                if (-not $Apply)
                {
                    Write-Host ''
                    Write-Host "  Report-only: no changes written. Re-run with -Apply to perform them." -ForegroundColor Cyan
                }
                else
                {
                    $written = 0
                    foreach ($change in $pendingChanges)
                    {
                        $target = "$machine : HKLM\$($change.SubKeyPath)\$($change.ValueName)"
                        $action = "Set DWORD to $($change.Desired)"

                        if ($PSCmdlet.ShouldProcess($target, $action))
                        {
                            Set-RegistryDword -BaseKey $baseKey -SubKeyPath $change.SubKeyPath -ValueName $change.ValueName -Data $change.Desired
                            $written++
                        }
                    }

                    Write-Host ''
                    Write-Host ("  Applied {0} change(s)." -f $written) -ForegroundColor Green

                    if ($protocolChangePending -and $written -gt 0)
                    {
                        Write-Host "  REBOOT REQUIRED: SCHANNEL protocol changes take effect only after a restart." -ForegroundColor Yellow
                    }
                }
            }
            elseif (-not $Apply)
            {
                # Nothing pending; still note the report-only posture for clarity.
            }
        }
        catch
        {
            Write-Warning "Remediation of ${machine} failed: $($_.Exception.Message)"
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
