[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Exe = 'C:\Program Files\certpull\certpull.exe',
    [string]$Config = 'C:\ProgramData\certpull\certpull.toml',
    [string]$TaskName = 'certpull',
    [switch]$Elevated
)

$ErrorActionPreference = 'Stop'

# IsPathRooted also accepts paths that depend on the current drive or directory.
foreach ($argument in ([ordered]@{ Exe = $Exe; Config = $Config }).GetEnumerator()) {
    if ($argument.Value -notmatch '\A(?:[A-Za-z]:[\\/]|[\\/]{2}(?![?.][\\/])[^\\/]+[\\/][^\\/]+(?:[\\/]|$))') {
        throw "-$($argument.Key) must be an absolute Windows path."
    }
}

$action = New-ScheduledTaskAction -Execute $Exe -Argument ('--config "{0}"' -f $Config)
$localStart = [datetime]::Today.AddHours(3)
$trigger = New-ScheduledTaskTrigger -Daily -At $localStart
# An offset-free boundary keeps the same local hour across DST changes.
$trigger.StartBoundary = $localStart.ToString('s', [Globalization.CultureInfo]::InvariantCulture)
$account = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
# -Elevated requests the highest run level without changing the account.
$runLevel = if ($Elevated) { 'Highest' } else { 'Limited' }
$principal = New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel $runLevel
$settings = New-ScheduledTaskSettingsSet -Disable -MultipleInstances IgnoreNew -StartWhenAvailable `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries

if ($PSCmdlet.ShouldProcess($TaskName, "Register disabled scheduled task (RunLevel: $runLevel)")) {
    $defaultRoot = 'C:\ProgramData\certpull'
    if ([IO.Path]::GetFullPath($Config) -eq (Join-Path $defaultRoot 'certpull.toml')) {
        . "$PSScriptRoot/protect-certpull-directory.ps1"
        Assert-CertpullPath $defaultRoot -Directory
        Assert-CertpullPath $Config
    }
    foreach ($path in @($Exe, $Config)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "File not found: $path"
        }
    }
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
        -Principal $principal -Settings $settings
}
