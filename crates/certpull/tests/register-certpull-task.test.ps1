$ErrorActionPreference = 'Stop'
Import-Module ScheduledTasks
$register = Join-Path $PSScriptRoot '../../../examples/windows/register-certpull-task.ps1'
if ([IO.File]::ReadAllBytes($register).Where({ $_ -gt 127 }, 'First').Count -ne 0) {
    throw 'The registration script must be ASCII so that Windows PowerShell 5.1 can read it on any code page.'
}
$runLevels = [System.Collections.Generic.List[string]]::new()
$taskSettings = [System.Collections.Generic.List[object]]::new()
$triggers = [System.Collections.Generic.List[object]]::new()

function New-ScheduledTaskTrigger {
    param([switch]$Daily, [datetime]$At)
    $trigger = ScheduledTasks\New-ScheduledTaskTrigger @PSBoundParameters
    $triggers.Add($trigger)
    $trigger
}

function New-ScheduledTaskPrincipal {
    param([string]$UserId, [string]$LogonType, [string]$RunLevel)
    $runLevels.Add($RunLevel)
    ScheduledTasks\New-ScheduledTaskPrincipal @PSBoundParameters
}

function New-ScheduledTaskSettingsSet {
    param(
        [switch]$Disable, [string]$MultipleInstances, [switch]$StartWhenAvailable,
        [switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries
    )
    $settings = ScheduledTasks\New-ScheduledTaskSettingsSet @PSBoundParameters
    $taskSettings.Add($settings)
    $settings
}

function Register-ScheduledTask {
    throw 'WhatIf must not register a task.'
}

foreach ($parameter in 'Exe', 'Config') {
    foreach ($path in '.\examples\certpull.toml', 'C:certpull.toml', '\certpull.toml', '\\server',
        '\\?\C:\ProgramData\certpull\certpull.toml', '\\.\C:\ProgramData\certpull\certpull.toml') {
        $arguments = @{ $parameter = $path }
        $rejected = $false
        try {
            & $register @arguments -WhatIf
        } catch {
            if ($_.Exception.Message -ne "-$parameter must be an absolute Windows path.") { throw }
            $rejected = $true
        }
        if (-not $rejected) { throw "Expected -$parameter to reject '$path'." }
    }
}
if ($triggers.Count -ne 0 -or $runLevels.Count -ne 0 -or $taskSettings.Count -ne 0) {
    throw 'Path validation must occur before preparing the scheduled task.'
}
Write-Output 'Relative, drive-relative, root-relative, incomplete UNC and device paths rejected for Exe and Config.'

& $register -WhatIf
& $register -Elevated -WhatIf

if (($runLevels -join ',') -ne 'Limited,Highest') {
    throw "Expected Limited,Highest; got $($runLevels -join ',')."
}
Write-Output 'Run levels verified: Limited by default, Highest with -Elevated; no task registered.'
if ($taskSettings.Count -ne 2) {
    throw "Expected settings for both invocations; got $($taskSettings.Count)."
}
if ($triggers.Count -ne 2) {
    throw "Expected a trigger for both invocations; got $($triggers.Count)."
}
foreach ($trigger in $triggers) {
    if ($trigger.StartBoundary -cnotmatch '^\d{4}-\d{2}-\d{2}T03:00:00$' -or $trigger.DaysInterval -ne 1) {
        throw "Expected a daily trigger at 03:00 with no UTC offset; got $($trigger.StartBoundary)."
    }
}
foreach ($settings in $taskSettings) {
    if ($settings.Enabled -ne $false -or $settings.StartWhenAvailable -ne $true) {
        throw 'The task must be disabled at registration and allow missed starts once enabled.'
    }
    if ($settings.DisallowStartIfOnBatteries -ne $false -or $settings.StopIfGoingOnBatteries -ne $false) {
        throw 'The task must start and continue running on battery power.'
    }
}
Write-Output 'Task settings verified: disabled at registration, starts and runs on battery power, daily at 03:00 local time.'

& $register -Exe 'D:\Cert Utilities\certpull.exe' -Config 'D:/Cert Data/certpull.toml' -WhatIf
& $register -Exe '\\server\share\certpull.exe' -Config '\\server\share\certpull.toml' -WhatIf
Write-Output 'Custom drive and UNC paths accepted by WhatIf without checking file existence.'

. (Join-Path $PSScriptRoot '../../../examples/windows/protect-certpull-directory.ps1')
$acl = New-CertpullDirectoryAcl
$sidType = [Security.Principal.SecurityIdentifier]
if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner($sidType).Value -ne 'S-1-5-32-544') {
    throw 'Expected a protected ACL owned by Administrators.'
}
$rules = $acl.GetAccessRules($true, $true, $sidType)
if (($rules.IdentityReference.Value | Sort-Object) -join ',' -ne 'S-1-5-18,S-1-5-32-544') {
    throw 'Only SYSTEM and Administrators should have access by default.'
}
foreach ($rule in $rules) {
    if ($rule.AccessControlType -ne 'Allow' -or $rule.FileSystemRights -ne 'FullControl' -or
        $rule.InheritanceFlags -ne 'ContainerInherit, ObjectInherit' -or $rule.PropagationFlags -ne 'None') {
        throw 'Expected full control inherited by all subdirectories and files.'
    }
}
Write-Output 'Default deployment ACL restricted to SYSTEM and Administrators.'

$directory = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid()))
try {
    $rejected = $false
    try {
        Assert-CertpullPath $directory.FullName -Directory
    } catch {
        if ($_.Exception.Message -notlike '*protected ACL*') { throw }
        $rejected = $true
    }
    if (-not $rejected) { throw 'An unprotected deployment directory was accepted.' }
    Write-Output 'Unprotected deployment directory rejected.'
} finally {
    Remove-Item -LiteralPath $directory.FullName
}
