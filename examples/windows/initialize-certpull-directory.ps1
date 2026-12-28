#Requires -Version 7.0
#Requires -RunAsAdministrator

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/protect-certpull-directory.ps1"

$root = 'C:\ProgramData\certpull'
if (Get-Item -LiteralPath $root -Force -ErrorAction SilentlyContinue) {
    throw "Directory already exists; verify its ownership and contents before migrating: $root"
}

# Apply the protected ACL at creation, not after creating an inherited directory.
$acl = New-CertpullDirectoryAcl
$null = [IO.FileSystemAclExtensions]::CreateDirectory($acl, $root)
Assert-CertpullPath $root -Directory
