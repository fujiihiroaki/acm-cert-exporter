#Requires -Version 7.0
#Requires -RunAsAdministrator

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/protect-certpull-directory.ps1"

$root = 'C:\ProgramData\certpull'
if (Get-Item -LiteralPath $root -Force -ErrorAction SilentlyContinue) {
    throw "Directory already exists; verify its ownership and contents before migrating: $root"
}

# Apply the protected ACL at creation, not after creating an inherited directory.
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)')
$null = [IO.FileSystemAclExtensions]::CreateDirectory($acl, $root)
Assert-CertpullPath $root -Directory
