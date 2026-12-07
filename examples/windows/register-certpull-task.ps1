[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Exe = 'C:\Program Files\certpull\certpull.exe',
    [string]$Config = 'C:\ProgramData\certpull\certpull.toml',
    [string]$TaskName = 'certpull',
    [switch]$Elevated
)

$ErrorActionPreference = 'Stop'

$action = New-ScheduledTaskAction -Execute $Exe -Argument ('--config "{0}"' -f $Config)
$trigger = New-ScheduledTaskTrigger -Daily -At ([datetime]::Today.AddHours(3))
$account = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
# -Elevated はアカウントを変更せず、タスクに最高の実行レベルを要求します。
$runLevel = if ($Elevated) { 'Highest' } else { 'Limited' }
$principal = New-ScheduledTaskPrincipal -UserId $account -LogonType Interactive -RunLevel $runLevel
$settings = New-ScheduledTaskSettingsSet -Disable -MultipleInstances IgnoreNew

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
