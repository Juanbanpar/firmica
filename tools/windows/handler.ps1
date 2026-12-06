# Register the portable bundle for this user. Run again after moving the bundle.
[CmdletBinding()]
param(
    [ValidateSet('Install', 'Uninstall', 'Status')]
    [string] $Action = 'Install',
    [string] $TlsCertificate,
    [string] $TlsKey,
    [string] $Origin
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$applicationFile = Get-Item -LiteralPath (Join-Path $PSScriptRoot 'firmica.exe')
if ($applicationFile.PSIsContainer -or ($applicationFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'The application must be a regular file in a trusted installation directory.'
}
$scriptFile = Get-Item -LiteralPath (Join-Path $PSScriptRoot 'handler.ps1')
if ($scriptFile.PSIsContainer -or ($scriptFile.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'The registration script must be a regular file in a trusted installation directory.'
}
$application = $applicationFile.FullName
$classes = 'Software\Classes'
$providerPath = "$classes\Firmica.afirma"
$schemePath = "$classes\afirma"
$capabilityPath = 'Software\Firmica\Capabilities'
$registeredPath = 'Software\RegisteredApplications'
$uninstallPath = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\Firmica'
$ownerName = 'FirmicaExecutable'
$currentUser = [Microsoft.Win32.Registry]::CurrentUser
$localMachine = [Microsoft.Win32.Registry]::LocalMachine

function Read-Value([string] $Path, [string] $Name) {
    $registryKey = $currentUser.OpenSubKey($Path)
    if ($null -eq $registryKey) { return $null }
    try { return $registryKey.GetValue($Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }
    finally { $registryKey.Dispose() }
}

function Test-StaleFirmicaOwner([object] $Owner) {
    if ($null -eq $Owner -or $Owner -isnot [string]) { return $false }
    $trimmed = $Owner.Trim()
    if ($trimmed.Length -eq 0) { return $false }
    if (!$trimmed.EndsWith('\firmica.exe', [StringComparison]::OrdinalIgnoreCase)) { return $false }
    try { return !(Test-Path -LiteralPath $trimmed) }
    catch { return $false }
}

function Assert-Owned([string] $Path, [bool] $AllowRelocate = $false) {
    $registryKey = $currentUser.OpenSubKey($Path)
    if ($null -ne $registryKey) {
        try {
            $owner = $registryKey.GetValue($ownerName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($owner -cne $application -and !($AllowRelocate -and (Test-StaleFirmicaOwner $owner))) {
                throw "Registration at HKCU\$Path belongs to another installation; it was not changed."
            }
        } finally { $registryKey.Dispose() }
    }
}

function Write-Values([string] $Path, [hashtable] $Values) {
    $registryKey = $currentUser.CreateSubKey($Path)
    try {
        foreach ($entry in $Values.GetEnumerator()) {
            $registryKey.SetValue($entry.Key, $entry.Value, [Microsoft.Win32.RegistryValueKind]::String)
        }
    } finally { $registryKey.Dispose() }
}

function Write-DwordValues([string] $Path, [hashtable] $Values) {
    $registryKey = $currentUser.CreateSubKey($Path)
    try {
        foreach ($entry in $Values.GetEnumerator()) {
            $registryKey.SetValue($entry.Key, [int]$entry.Value, [Microsoft.Win32.RegistryValueKind]::DWord)
        }
    } finally { $registryKey.Dispose() }
}

function Quote-Argument([string] $Value) {
    # A registry launch command is parsed by Windows, never by cmd/PowerShell.
    # Reject shell association placeholders in static arguments.
    # Doubling trailing slashes preserves CRT argv.
    if ($Value.Contains('"') -or $Value.Contains('%') -or $Value.Contains([char]0)) { throw 'Invalid command argument.' }
    return '"' + [regex]::Replace($Value, '(\\+)$', '$1$1') + '"'
}

function Get-ShortcutPath {
    $programs = [Environment]::GetFolderPath('Programs')
    if ([string]::IsNullOrWhiteSpace($programs)) { return $null }
    return Join-Path $programs 'Firmica.lnk'
}

function Update-StartMenuShortcut([object] $PreviousOwner) {
    $shortcutPath = Get-ShortcutPath
    if ($null -eq $shortcutPath) { return }
    $parent = Split-Path -Parent $shortcutPath
    if (!(Test-Path -LiteralPath $parent)) { return }
    $shell = $null
    try {
        $shell = New-Object -ComObject WScript.Shell
        if (Test-Path -LiteralPath $shortcutPath) {
            $item = Get-Item -LiteralPath $shortcutPath
            if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return }
            $existing = $shell.CreateShortcut($shortcutPath)
            $target = $existing.TargetPath
            $owned = ($target -ieq $application) -or
                ($null -ne $PreviousOwner -and ($target -ieq [string]$PreviousOwner) -and (Test-StaleFirmicaOwner $PreviousOwner))
            if (!$owned) { return }
        }
        $shortcut = $shell.CreateShortcut($shortcutPath)
        $shortcut.TargetPath = $application
        $shortcut.WorkingDirectory = $PSScriptRoot
        $shortcut.IconLocation = "$application,0"
        $shortcut.Description = 'Firmica electronic-signature client'
        $shortcut.Save()
    } catch {
        Write-Output 'Start Menu shortcut skipped.'
    } finally {
        if ($null -ne $shell) {
            [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell)
        }
    }
}

function Remove-StartMenuShortcut {
    $shortcutPath = Get-ShortcutPath
    if ($null -eq $shortcutPath -or !(Test-Path -LiteralPath $shortcutPath)) { return }
    $item = Get-Item -LiteralPath $shortcutPath
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return }
    $shell = $null
    try {
        $shell = New-Object -ComObject WScript.Shell
        $existing = $shell.CreateShortcut($shortcutPath)
        if ($existing.TargetPath -ieq $application) {
            Remove-Item -LiteralPath $shortcutPath -Force
        }
    } catch {
        Write-Output 'Start Menu shortcut removal skipped.'
    } finally {
        if ($null -ne $shell) {
            [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell)
        }
    }
}

$allowRelocate = ($Action -eq 'Install')
$previousOwner = Read-Value $providerPath $ownerName
Assert-Owned $providerPath $allowRelocate
Assert-Owned $capabilityPath $allowRelocate
Assert-Owned $uninstallPath $allowRelocate
$registered = Read-Value $registeredPath 'Firmica'
if ($null -ne $registered -and $registered -cne $capabilityPath) {
    throw 'The Firmica application registration belongs to another application; it was not changed.'
}

if ($Action -eq 'Status') {
    if ((Read-Value $providerPath $ownerName) -cne $application) {
        Write-Output 'Firmica is not registered from this bundle.'
    } else {
        Write-Output "Registered executable: $application"
        Write-Output ('Launch command: ' + (Read-Value "$providerPath\shell\open\command" ''))
        Write-Output 'The active default is selected in Windows Settings > Apps > Default apps.'
    }
    exit 0
}

if ($Action -eq 'Install') {
    # A per-user ProgID shadows the machine ProgID, including existing defaults.
    $machineProvider = $localMachine.OpenSubKey('Software\Classes\Firmica.afirma')
    if ($null -ne $machineProvider) {
        try {
            $machineOwner = $machineProvider.GetValue($ownerName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($machineOwner -cne $application) {
                throw 'The Firmica protocol provider belongs to a machine-wide installation; it was not changed.'
            }
        } finally { $machineProvider.Dispose() }
    }
    if (!$TlsCertificate -and !$TlsKey -and !$Origin) {
        # Ensure a valid private TLS profile exists without opening a GUI or changing trust.
        # Packaged GUI executables do not reliably set PowerShell's LASTEXITCODE.
        $validation = New-Object System.Diagnostics.Process
        $validation.StartInfo = New-Object System.Diagnostics.ProcessStartInfo
        $validation.StartInfo.FileName = $application
        $validation.StartInfo.Arguments = 'tls ensure'
        $validation.StartInfo.UseShellExecute = $false
        $validation.StartInfo.RedirectStandardOutput = $true
        $validation.StartInfo.RedirectStandardError = $true
        try {
            if (!$validation.Start()) { throw 'Cannot start TLS profile setup.' }
            $validationOutput = $validation.StandardOutput.ReadToEndAsync()
            $validationError = $validation.StandardError.ReadToEndAsync()
            if (!$validation.WaitForExit(30000)) {
                $validation.Kill()
                $validation.WaitForExit()
                throw 'TLS profile setup timed out.'
            }
            Write-Output $validationOutput.GetAwaiter().GetResult()
            $validationFailure = $validationError.GetAwaiter().GetResult()
            if ($validation.ExitCode -ne 0) {
                throw "Cannot initialize or validate the private browser TLS profile. $validationFailure"
            }
        } finally { $validation.Dispose() }
        $command = (Quote-Argument $application) + ' -- "%1"'
    } else {
        if (!$TlsCertificate -or !$TlsKey -or !$Origin) {
            throw 'Supply all of -TlsCertificate, -TlsKey and -Origin, or omit all three to use the private profile.'
        }
        $browserOrigin = [uri] $Origin
        if (!$browserOrigin.IsAbsoluteUri -or $browserOrigin.Scheme -cnotin @('http', 'https') -or
            $browserOrigin.UserInfo -or $browserOrigin.Query -or $browserOrigin.Fragment -or
            $browserOrigin.GetLeftPart([UriPartial]::Authority) -cne $Origin) {
            throw 'Origin must be one exact HTTP(S) origin without a trailing slash, credentials, path, query or fragment.'
        }
        $certificateFile = Get-Item -LiteralPath $TlsCertificate
        $keyFile = Get-Item -LiteralPath $TlsKey
        foreach ($file in @($certificateFile, $keyFile)) {
            if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'TLS inputs must be regular files, not reparse points.'
            }
        }
        $command = (Quote-Argument $application) + ' --tls-cert ' + (Quote-Argument $certificateFile.FullName) +
            ' --tls-key ' + (Quote-Argument $keyFile.FullName) + ' --origin ' + (Quote-Argument $Origin) + ' -- "%1"'
    }

    # Never overwrite an existing protocol owner, including a machine registration.
    $machineScheme = $localMachine.OpenSubKey('Software\Classes\afirma')
    $hasMachineScheme = $null -ne $machineScheme
    if ($null -ne $machineScheme) { $machineScheme.Dispose() }
    $userScheme = $currentUser.OpenSubKey($schemePath)
    $claimScheme = !$hasMachineScheme -and ($null -eq $userScheme)
    if ($null -ne $userScheme) {
        try {
            if (!$hasMachineScheme) {
                $schemeOwner = $userScheme.GetValue($ownerName, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                $ownedByCurrent = ($schemeOwner -ceq $application)
                $ownedByStale = ($null -ne $previousOwner) -and ($schemeOwner -ceq $previousOwner) -and (Test-StaleFirmicaOwner $schemeOwner)
                $claimScheme = ($ownedByCurrent -or $ownedByStale) -and
                    ((Read-Value "$schemePath\shell\open\command" '') -ceq (Read-Value "$providerPath\shell\open\command" ''))
            }
        } finally { $userScheme.Dispose() }
    }
    Write-Values $providerPath @{ '' = 'Firmica signature request'; 'URL Protocol' = ''; $ownerName = $application }
    Write-Values "$providerPath\DefaultIcon" @{ '' = ((Quote-Argument $application) + ',0') }
    Write-Values "$providerPath\shell\open\command" @{ '' = $command }
    Write-Values $capabilityPath @{ ApplicationName = 'Firmica'; ApplicationDescription = 'Electronic document signing'; $ownerName = $application }
    Write-Values "$capabilityPath\URLAssociations" @{ afirma = 'Firmica.afirma' }
    Write-Values $registeredPath @{ Firmica = $capabilityPath }
    if ($claimScheme) {
        Write-Values $schemePath @{ '' = 'Firmica signature request'; 'URL Protocol' = ''; $ownerName = $application }
        Write-Values "$schemePath\shell\open\command" @{ '' = $command }
    }
    $powershellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $uninstallCommand = (Quote-Argument $powershellExe) + ' -NoProfile -ExecutionPolicy Bypass -File ' +
        (Quote-Argument $scriptFile.FullName) + ' -Action Uninstall'
    Write-Values $uninstallPath @{
        DisplayName = 'Firmica'
        Publisher = 'Firmica contributors'
        DisplayIcon = ((Quote-Argument $application) + ',0')
        InstallLocation = $PSScriptRoot
        UninstallString = $uninstallCommand
        $ownerName = $application
    }
    Write-DwordValues $uninstallPath @{ NoModify = 1; NoRepair = 1 }
    Update-StartMenuShortcut $previousOwner
    Write-Output "Registered Firmica from $application for this user."
    Write-Output 'Select Firmica for afirma in Windows Settings > Apps > Default apps if another handler is selected.'
    Write-Output 'Open Firmica > Settings > Browser signing to enable browser trust.'
} else {
    # Do not delete a scheme that another application has taken over since install.
    if ((Read-Value $schemePath $ownerName) -ceq $application) {
        $schemeCommand = Read-Value "$schemePath\shell\open\command" ''
        $providerCommand = Read-Value "$providerPath\shell\open\command" ''
        if ($schemeCommand -ceq $providerCommand) { $currentUser.DeleteSubKeyTree($schemePath, $false) }
    }
    $currentUser.DeleteSubKeyTree($providerPath, $false)
    $currentUser.DeleteSubKeyTree($capabilityPath, $false)
    $currentUser.DeleteSubKeyTree($uninstallPath, $false)
    $applications = $currentUser.OpenSubKey($registeredPath, $true)
    if ($null -ne $applications) {
        try { $applications.DeleteValue('Firmica', $false) }
        finally { $applications.Dispose() }
    }
    Remove-StartMenuShortcut
    Write-Output 'Removed this bundle registration. Windows default choices were not changed.'
}

# Notify the shell of association changes without resetting protected UserChoice.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class FirmicaAssociations {
    [DllImport("shell32.dll")]
    public static extern void SHChangeNotify(uint eventId, uint flags, IntPtr item1, IntPtr item2);
}
'@
[FirmicaAssociations]::SHChangeNotify(0x08000000, 0, [IntPtr]::Zero, [IntPtr]::Zero)
