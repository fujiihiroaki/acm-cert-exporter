$ErrorActionPreference = 'Stop'
Import-Module ScheduledTasks
$register = Join-Path $PSScriptRoot '../../../examples/windows/register-certpull-task.ps1'
$runLevels = [System.Collections.Generic.List[string]]::new()

function New-ScheduledTaskPrincipal {
    param([string]$UserId, [string]$LogonType, [string]$RunLevel)
    $runLevels.Add($RunLevel)
    ScheduledTasks\New-ScheduledTaskPrincipal @PSBoundParameters
}

function Register-ScheduledTask {
    throw 'WhatIf must not register a task.'
}

& $register -WhatIf
& $register -Elevated -WhatIf

if (($runLevels -join ',') -ne 'Limited,Highest') {
    throw "Expected Limited,Highest; got $($runLevels -join ',')."
}
Write-Output 'Run levels verified: Limited by default, Highest with -Elevated; no task registered.'

. (Join-Path $PSScriptRoot '../../../examples/windows/protect-certpull-directory.ps1')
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
