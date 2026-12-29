# <h1 style="text-align: center">CertPull</h1>
<p style="text-align: center">
    <img src="https://img.shields.io/badge/Windows-11%20%7C%202022%20%7C%202025-green" alt="Windows 11, Windows Server 2022, 2025">
    <img src="https://img.shields.io/badge/Linux-Ubuntu-green" alt="Ubuntu">
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="AGPL-3.0"></a>
    <img src="https://img.shields.io/badge/Rust-1.101.0-orange" alt="Rust 1.101.0">
</p>

<p style="text-align: center">
<a href="README.md">[English]</a> | <a href="README.ja.md">[Japanese]</a>
</p>

Saves exportable public certificates from AWS Certificate Manager (ACM) for Apache/nginx on Windows or Linux.  
Each time it runs, it compares the serial numbers of the certificates in ACM with those in the saved file and saves them if there are changes or if any files are missing.  
If enabled in the configuration, it verifies the web server configuration after saving and reloads or restarts the service.

## 1. Configuration and Execution
------------------
Copy [`examples/certpull.toml`](examples/certpull.toml) and update the region, SSL/TLS certificate ARN, and destination path to match your environment.
The ARN in the example is a dummy value.

```toml
region = “ap-northeast-1”
certificate_arn = “arn:aws:acm:ap-northeast-1:000000000000:certificate/01234567-0123-0123-0123-0123456789ab”
output_dir = “./certificates”

# server_account = ‘NT AUTHORITY\SYSTEM’
```

| Item | Environment Variable | Description |
| --- | --- | --- |
| `region` | `CERTPULL_REGION` | **Required**. The AWS region where the certificate is located. |
| `certificate_arn` | `CERTPULL_CERTIFICATE_ARN` | **Required**. The ARN of the ACM public certificate issued as exportable. |
| `output_dir` | `CERTPULL_OUTPUT_DIR` | **Required**. The destination directory for saving PEM files. Since relative paths are based on the working directory at runtime, absolute paths are recommended for scheduled runs. |
| `server_account` | `CERTPULL_SERVER_ACCOUNT` | Windows only, optional. Specify this if the web server runs under a different account. If omitted, only the account running `certpull` is permitted to read the key. |

Environment variables take precedence over corresponding entries in the TOML file. With the exception of `[file_names]`, leading and trailing spaces around configuration values are removed.  
Do not include AWS credentials in the TOML file, as they are retrieved from the AWS SDK’s standard authentication chain.

If any unknown TOML keys or unknown `CERTPULL_` environment variables are encountered, the command will display their names and exit. As before, environment variable specifications for `[file_names]` are ignored.

#### Windows
------------------
On Windows, check the execution account under “Log On” in the service properties and specify that account as `server_account`. The example above assumes the web server runs as LocalSystem.  
If you specify a service SID such as `NT SERVICE\Apache2.4`, ensure that the configuration allows that SID to be included in the service process token. Access will not be granted if you specify only the service name.

If the specified `server_account` cannot be resolved, or if a group that is not recognized as a runtime account is specified, the process will exit with the reason printed to standard error output without querying ACM.

On Windows, after ACM returns that the certificate has been issued and is exportable, the system checks the ACLs of the private key in the current set and existing backups to ensure they match.  
When you add, modify, or delete a `server_account`, read permissions are granted or revoked to match the current configuration, even if the certificate has not been updated.
Merely applying the ACL changes does not trigger re-export from ACM, the creation of new backups, or service operations. The changes are not applied to key handles that are already open or to keys with old names that are no longer used due to configuration changes.

### Output File Names
----------- -------

By default, the following files are saved: `cert.pem`, `chain.pem`, `fullchain.pem`, and `privkey.pem`. To rename them, add the following table to the TOML file. Omitted items will use their default names. These cannot be specified via environment variables.  
The root certificate cannot be exported from AWS Certificate Manager via this specification.

```toml
[file_names]
cert = “server.crt”
chain = “ca.crt”
fullchain = “bundle.crt”
privkey = “server.key”
```

| Item | Environment Variable | Description |
| --- | --- | --- |
| `cert` | -| **Required**. The name of the server certificate file. |
| `chain` | - | **Required**. The name of the intermediate certificate file. |
| `fullchain` | - | **Required**. The name of the file containing both the server certificate and the intermediate certificate. |
| `privkey` | - | **Required**. The name of the private key file. |

Specify only filenames located directly under the `output_dir` directory. Paths, duplicate names, and internal names starting with `backup` or `.certpull-` cannot be used. On Windows, names that differ only in uppercase/lowercase letters are also considered duplicates, and device-reserved names cannot be used.

Values in `[file_names]` are validated without removing leading or trailing spaces. Empty strings or names consisting solely of spaces cannot be used. On Windows, names ending with a half-width space or period also cannot be used.

If there are no files with the specified names, if the certificate and private key do not match, or if the full chain does not match the certificate and chain concatenation, the set will be saved again even if the serial numbers are the same. Old files with names that are no longer in use are not automatically moved or deleted. Please verify that the web server is referencing the new files before manually deleting the old files that are no longer needed (especially the private keys).

Private keys are not encrypted. Ensure that users who cannot be trusted cannot overwrite the storage location. On Linux, keys are created with permissions set to `0600`, so run `certpull` under the same account as the web server that reads the keys. If the file system where the keys are stored does not support permissions of `0600` or lower, the process will exit with an error before writing the key contents.

### Logs
----------- -------

By default, logs with a level of `info` or higher are written to standard error output. To save them to a text file, specify `--log` or add `log_file` at the top level of your TOML file.

```sh
certpull --config certpull.toml --log ./certpull.log
```

```toml
log_file = “./certpull.log”
log_level = “warn”
```

| Item | Environment Variable | Description |
| --- | --- | --- |
| `log_file` | `CERTPULL_LOG_FILE` | Optional. The file to which output is written. If empty or contains only spaces, it is treated as unspecified. |
| `log_level` | `CERTPULL_LOG_LEVEL` | Optional. Must be one of `error`, `warn`, `info` (default), `debug`, or `trace`. Case-insensitive; logs at or above the specified level are output. |

- `debug`: Outputs valid settings, the status of ACM certificates, exportability, serial numbers, renewal requirements, and the progress of saving and service operations.
- `trace`: In addition to the content of `debug`, outputs file-specific save and backup operations, as well as retries of file operations on Windows. If processing fails after the log is initialized, a stack trace is output once. No `RUST_BACKTRACE` configuration is required. The stack trace may include the build environment path (which may contain the user name). Since this increases log volume, please use it only for troubleshooting.

At either level, logs from external libraries such as the AWS SDK, private keys, passphrases, and AWS credentials are not output.

When creating and distributing a Windows (MSVC) release using `cargo build --release -p certpull`, distribute the `target/release/certpull.pdb` file from the same build as `target/release/certpull.exe`, and place it in the same directory at the deployment location. The PDB file is used to resolve function names in the call stack trace.

The output destination priority is `--log`, `CERTPULL_LOG_FILE`, and the `log_file` in the TOML configuration file, in that order. Relative paths are based on the working directory at startup, not the location of the configuration file.

The date and time at the beginning of each line are in RFC 3339 format, representing the local time zone of the execution environment with an offset from UTC. This applies to both standard error output and log files.

```text
2026-12-13T10:02:03.123456+09:00  INFO Certificate set saved
```

If the local time zone offset cannot be obtained, or if the offset includes seconds and cannot be represented in RFC 3339, the UTC time is output with a trailing `Z` (e.g., `2026-12-13T01:02:03.123456Z`). In environments where the local time zone is UTC, `Z` is used to denote an offset of 0. Since the offset is retrieved only once at startup, it remains unchanged for the duration of the execution even if daylight saving time changes during that time. Previous versions always used UTC (`Z`), so if you are parsing dates and times programmatically, please verify that you can read the format with the offset.

If a file is specified, the execution log will be appended only to that file. If there are errors in the arguments or settings, or if the log file cannot be opened, the tool will output the reason to standard error before beginning certificate verification and exit with a non-zero status. Even if writing to the log file fails, subsequent logs will attempt to write to the same file. Upon termination, only the reason for the write failure will be output to standard error, and the tool will exit with a non-zero status. The log destination will not be changed, and saved certificates will not be reverted.

The parent directory will not be created. Prepare a location separate from the certificate storage directory and ensure the executing account has write permission. Since log permissions follow the OS defaults, the operations team must manage umask and ACLs. The tool does not perform rotation, size limits, or deletion of old logs. If necessary, manage these using external tools.

### Applying Changes to the Web Server After Saving
------------------

By default, the tool only saves the changes. To enable this, add `[web_server]`. The following is an example for nginx on Linux.

```toml
[web_server]
kind = “nginx”
service = “nginx.service”
# action = “reload”
# binary = “/usr/sbin/nginx”
```

| Item | Environment Variable | Description |
| --- | --- | --- |
| `web_server.kind` | `CERTPULL_WEB_SERVER__KIND` | **Required**. `nginx` or `apache`. |
| `web_server.service` | `CERTPULL_WEB_SERVER__SERVICE` | **Required**. The systemd service name on Linux, or the internal service name on Windows (not the display name). |
| `web_server.action` | `CERTPULL_WEB_SERVER__ACTION` | On Linux, `reload` (default) or `restart`. On Windows, `restart` only. |
| `web_server.binary` | `CERTPULL_WEB_SERVER__BINARY` | Executable file for configuration validation. If omitted on Linux, it will search for `nginx` or `apachectl` in the `PATH`. On Windows, an absolute path to `nginx.exe` or `httpd.exe` is required. |

Verify that the configuration actually used by the web server references the PEM files in `output_dir` for the certificate and key. On Linux, run `nginx -t` or `apachectl configtest`; on Windows, run `nginx.exe -t` or `httpd.exe -t`. On Windows, verify Nginx in the parent directory of the executable file. For services that use a configuration file different from the standard one, verify in advance that this validation command reads the correct configuration.

Being able to run configuration validation and being able to operate the service are two separate requirements. Before enabling scheduled execution, verify that the configuration validation command succeeds using the actual account and permissions that will be used. In addition to reading the configuration and PEM files, validation may also require access to log files and PID files, depending on the server.

On Linux, you need permissions to manage the target system service non-interactively using `systemctl`; on Windows, you need permissions to query the status, stop, and start the service. If delegating permissions, limit them to the target service and the necessary operations. On Windows, Nginx must be registered as a Windows service in advance. Ensure that configuration files, the environment, the verification executable, and the Linux `PATH` cannot be modified by untrusted users.

The time limit for configuration verification is 30 seconds; the standard time limit for service operations is 120 seconds. If more than 120 seconds elapse after a stop request is sent on Windows, processing will continue for up to 30 seconds to attempt a restart. Even if the service starts successfully, the exit code will be non-zero.

Even if verification or service operations fail, saved PEM files will not be reverted. If the serial number matches on the next attempt, the exit code will be `0`, and the system will not automatically retry. Configure the scheduler to notify you of failed executions; once you have corrected the cause, manually verify the configuration before performing service operations. For example, for nginx on Linux, run `nginx -t` followed by `systemctl reload nginx.service`; on Windows, verify the target service and then run `Restart-Service -Name ‘Apache2.4’`. To start a stopped Windows service, use `Start-Service`. The output of the verification command is not included in the `certpull` log.

Normally, you should manually restore the system while retaining the PEM file. If you absolutely must re-obtain the certificates from ACM, pause the scheduled task during maintenance hours and back up the current set to a secure location. Afterward, move the certificate files specified by `[file_names].cert` in `output_dir` (default: `cert.pem`) out of the destination directory, and rerun `certpull` with the same configuration. If even one of the four configured files is missing, the entire set will be reacquired even if the serial numbers match. The moved files will remain outside the destination directory until the save is successful, and the number of `ExportCertificate` calls will increase.

On Windows, if another service dependent on the target service is running, the request to stop `certpull` will fail with OS error `1051`. `certpull` does not stop dependent services. Use `Get-Service -Name ‘Apache2.4’ -DependentServices` to verify the scope of impact. Either stop the dependent services first during a maintenance window, or, after assessing the impact, manually restore them using `Restart-Service -Name ‘Apache2.4’ -Force`. After completing the task, verify the status of the target service and its dependent services.

### IAM Least Privilege
------------------

Create a dedicated IAM user for `certpull` and configure the following permission policy. Replace the dummy `Resource` ARN with the ARN of the certificate specified in `certificate_arn` (or `CERTPULL_CERTIFICATE_ARN` if overridden by an environment variable).

```json
{
  “Version”: “2012-10-17”,
  “Statement”: [
    {
      “Effect”: “Allow”,
      “Action”: [
        “acm:DescribeCertificate”,
        “acm:ExportCertificate”
      ],
      “Resource”: “arn:aws:acm:ap-northeast-1:000000000000:certificate/01234567-0123-0123-0123-0123456789ab”
    }
  ]
}
```

`DescribeCertificate` is used to check the certificate’s status and serial number, while `ExportCertificate` is used to save the certificate for the first time and to retrieve it during updates. Both can be [restricted by certificate ARN](https://docs.aws.amazon.com/service-authorization/latest/reference/list_acm.html#list_acm-resource-certificate).

### AWS Credentials on the Server
------------------

`certpull` uses the standard AWS SDK authentication chain. Instead of specifying credentials in TOML or as command-line arguments, it allows the AWS CLI credentials from the OS account running `certpull` to be used. When configuring or verifying credentials, do not leave secret access keys or session tokens in screen shares, logs, or shell history.

For unattended operations, prioritize automatically renewing temporary credentials—such as IAM Roles Anywhere—if available in your organization. IAM Identity Center profiles require `aws sso login`, and login sessions have an expiration time. If you must use a long-term access key, attach a policy containing only the applicable certificate ARN mentioned above to a dedicated IAM principal, do not share it with other purposes, and rotate it regularly.

#### Linux

Install AWS CLI v2 and create a profile in the account that will run `certpull`. If using IAM Identity Center, run the following commands and enter the SSO URL, SSO region, account, and role provided by your organization.

```sh
aws configure sso --profile certpull
aws sso login --profile certpull
```

If you are using keys from a long-term IAM user, run the following in the same execution account. Enter the key when prompted; do not pass the credentials as command arguments.

```sh
aws configure --profile certpull
```

The default storage locations for the CLI are `$HOME/.aws/config` and `$HOME/.aws/credentials`. The `config` file stores region settings and other information, while the `credentials` file stores the long-term key or temporary key. Especially if the latter exists, ensure that only the execution account can read it.

```sh
install -d -m 0700 “$HOME/.aws”
chmod 0600 “$HOME/.aws/config”
if [ -e “$HOME/.aws/credentials” ]; then
    chmod 0600 “$HOME/.aws/credentials”
fi
```

When using IAM Identity Center, the SSO cache is also stored in the same user’s home directory. Ensure that the home directory and `$HOME/.aws` are protected from other users. Since the `User=` and `HOME` settings for systemd services may differ from those in an interactive shell, place the profile in the home directory of the service’s execution account and set `AWS_PROFILE=certpull` in the unit’s environment. If you place long-term keys in the root profile, ensure that only root can read them.

#### Windows

Install AWS CLI v2, launch PowerShell using the same Windows account you’ll use for the task, and create a profile. For IAM Identity Center:

```powershell
aws configure sso --profile certpull
aws sso login --profile certpull
```

If using a long-term IAM user’s keys:

```powershell
aws configure --profile certpull
```

The default storage locations for the CLI are `$HOME\.aws\config` and `$HOME\.aws\credentials`. The IAM Identity Center cache is also stored under the user’s profile. Use Windows ACLs to ensure that only the task execution account and administrators can read the `.aws` directory and its contents. When running tasks using a service account or `SYSTEM`, the interactive user’s profile is not typically used. Configure the task execution account’s profile and authentication cache, and verify them in the environment where the task will run.

#### Verifying the Authentication Entity and Execution
------------------

Using the task or service’s execution account, and the same environment, home directory, and profile as the actual scheduled execution, run the following commands. Verify that the displayed `Account` and `Arn` correspond to the intended AWS account and IAM user/role.

```sh
AWS_PROFILE=certpull aws sts get-caller-identity
AWS_PROFILE=certpull aws configure list --profile certpull
AWS_PROFILE=certpull certpull --config /etc/certpull/certpull.toml
```

In Windows PowerShell:

```powershell
$env:AWS_PROFILE = ‘certpull’
aws sts get-caller-identity
aws configure list --profile certpull
certpull --config ‘C:\ProgramData\certpull\certpull.toml’
```

`get-caller-identity` checks the currently used identity. `configure list` also shows the source of the credentials, but the key values are masked so they are not displayed. If credentials are set via environment variables, they take precedence over the profile and may result in a different identity. If necessary, use `aws configure list` to verify the source, and remove any unintended `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, etc., from the task environment. Since these checks do not verify ACM permissions, be sure to run `certpull` in the same execution environment at the end.

### Build Instructions
------ ------------
This assumes you have a basic Rust build environment installed.
Build as follows:
```sh
cargo build --release -p certpull
```
To run the `certpull` command, place the built `target/release/certpull` (or `certpull.exe` on Windows) in your `PATH`.

If you are creating and distributing a Windows (MSVC) release using `cargo build --release -p certpull`, distribute the `target/release/certpull.pdb` file from the same build as `target/release/certpull.exe`, and place it in the same directory at the deployment location. The PDB file is used to resolve function names in the call stack.

### Execution
------------------
The current key and the backup key are processed independently. Even if the backup key processing fails and exits with a non-zero status, any permissions successfully applied to the current key will not be reverted.

On Windows, if there is no published backup, the system will restore from the backup location, verify the backup key’s ACL, and then clean up the legacy and working folders. Even if cleanup fails, permissions that have already been applied will not be reverted.

If the ACM serial number changes, or if the current PEM file is missing or inconsistent, or if resaving is required due to an interruption in the saving process, the system will issue a warning regarding a failure on the backup side during the update verification and continue with the reacquisition. The restoration and verification steps required during saving will not be omitted. Failures on the backup side when no update is required, as well as failures when reading the current key or processing the ACL, will result in a non-zero exit code.

When opening a key to verify its integrity or check the ACL, the program will retry up to four times if a sharing violation occurs. Upon failure, it logs the target key, the operation, the error type, and any OS error codes that were obtained. Use `error` to abort execution, or `warn` to continue retrying. If the sharing lock persists, identify the program that has the key open and re-run the command after the lock is released.


Save the configuration file in UTF-8 and specify the exact filename with the `--config` option.
If the specified file does not exist, the program will not search for another file by appending the file extension.
Execute the command as follows:

```sh
certpull --config certpull.toml
```
If there are no changes or all required operations succeed, an exit code of `0` is returned; otherwise, a non-zero value is returned.

### Backup Before Update
------------------

If all four current files are present, after obtaining the new certificate set from ACM, save them to `output_dir/backup/` before replacing them. Typically, only the most recent generation is retained. A backup is not created for the initial save or when no changes have been made. The backup also contains an unencrypted private key, which is protected with the same permissions as the current key.

The backup uses the configuration name from the time it was created. If the current PEM file is missing or its contents are inconsistent, a new backup will not be created; instead, the existing backup will be retained and the update will proceed. If the backup cannot be created or published due to a read error or an invalid file type, the current PEM file will remain unchanged and the process will exit with a non-zero status code.

If a new backup has been successfully published but the deletion of the archived previous generation fails, a warning is issued and the update continues. In this case, or if the backup replacement is interrupted, files from the previous generation may remain in `.certpull-backup-previous/`. Do not manually modify this directory or `.certpull-backup-staging/`, as restoration and cleanup will be performed during the next certificate update (or when Windows checks for updates). Do not run `certpull` simultaneously for the same destination.

Even if the “Saving…” indicator remains, if the current set of four files is complete and consistent, the system will back them up before replacing them—unless a backup with the same filenames and serial numbers already exists. Since there may be a mix of old and new files, even when applying changes manually to the web server, please wait until the entire set has been successfully saved.

Temporary backup files left in the root directory of the destination folder due to a forced termination will be deleted during the next update check. They will also be deleted if the certificates have not changed. On Windows, if the deletion of temporary files or the “Saving…” indicator is prevented by a share lock, the system will retry up to four times at short intervals. If deletion is still not possible, an error will be reported and the process will be terminated.

## 2. Daily Execution
------------------

Ensure that the standard AWS SDK authentication chain is available for the account used to run the scheduler. Environment variables set in an interactive shell may not be carried over to scheduled executions. Specify an absolute path for `output_dir` in the configuration file.

If you want to save logs to a file, set an absolute path for `log_file`. There is no need to modify the included systemd unit or the Windows task registration command. Since configuration and log initialization failures are output to standard error, monitor the failure exit code not only in the log file but also on the scheduler side.

### Linux: systemd timer
------------------

#### Certificate Storage Only: Per User

[`certpull.service`](examples/systemd/certpull.service) and [`certpull.timer`](examples/systemd/certpull.timer) are examples that run daily at 3:00 AM (host local time) on a per-user basis, without configuring `web_server`. Place `certpull` in `/usr/local/bin/certpull` and the edited TOML file in `$HOME/.config/certpull/certpull.toml`. If you place them elsewhere, modify the `ExecStart` in `certpull.service`.

At the repository root, run the following command as the execution account:

```sh
unit_dir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
install -d “$unit_dir”
install -m 0644 examples/systemd/certpull.service examples/systemd/certpull.timer “$unit_dir/”
systemctl --user enable “$unit_dir/certpull.timer”
systemctl --user is-enabled certpull.timer
```

Check the start time, then start the timer with `systemctl --user start certpull.timer`. Because `Persistent=true`, if the timer is restarted after the previous scheduled time has passed, it may run immediately. You can view the logs using `journalctl --user -u certpull.service`. If you want the timer to run even while logged out, ask your administrator to check the `linger` setting for the execution account.

In case the network is unavailable immediately after startup, the process will retry after 5 minutes if it fails. The systemd startup limit is 3 attempts within 30 minutes, including the initial startup. This configuration requires systemd 244 or later.

#### Apply Changes to the Web Server: System-Wide

[`system/certpull.service`](examples/systemd/system/certpull.service) and [`system/certpull.timer`](examples/systemd/system/certpull.timer) are examples that run as root every day at 3:00 AM. They use `/usr/local/bin/certpull` and `/etc/certpull/certpull.toml`, which are managed by root. In the TOML file, configure `[web_server]` and set `output_dir` to an absolute path; set the owner to root and the permissions to `0600`. If you specify `web_server.binary`, use the absolute path to the executable file managed by root.

To switch, first run `systemctl --user disable --now certpull.timer` under the original user account to ensure that the user-specific `certpull.service` is not running. Do not enable both timers simultaneously.

```sh
# To place a new, edited `certpull.toml` file
sudo install -d -m 0755 -o root -g root /etc/certpull
sudo install -m 0600 -o root -g root certpull.toml /etc/certpull/certpull.toml

# From the repository root, place the system-wide examples
sudo install -m 0644 -o root -g root examples/systemd/system/certpull.service examples/systemd/system/certpull.timer /etc/systemd/system/
sudo systemctl daemon-reload
```

Before enabling the service, verify as root that the configuration checks succeed, that the system service can authenticate with AWS, and that it can write to the storage location. Also verify that the web server can read the stored PEM file. Once ready, enable the service with `sudo systemctl enable certpull.timer` and start it with `sudo systemctl start certpull.timer`. Since this service also has `Persistent=true`, it may run immediately after startup. Check the results with `sudo journalctl -u certpull.service`.

### Windows: Task Scheduler
------------------

During the initial deployment, **before** copying the TOML file, run `.\examples\windows\initialize-certpull-directory.ps1` in PowerShell 7 opened as an administrator. This script creates `C:\ProgramData\certpull` with an ACL that breaks inheritance from the parent directory and grants full control only to SYSTEM and Administrators. Even for public certificates, leaving them open for reading can sometimes prevent updates, so read access is not granted to regular users.

If the folder already exists, the script will stop without making any changes. Do not blindly trust existing configurations or PEM files; an administrator must verify the owner, ACLs, presence of links, and contents. If they cannot be trusted, disable existing tasks, do not reuse the unverified folder, and redeploy from trusted configurations to a new, protected location.

As an administrator, copy [`examples/windows/certpull.toml`](examples/windows/certpull.toml) to the protected folder as `certpull.toml`, and edit the region, ARN, and storage location. To register from the default location, the TOML file must also be owned by SYSTEM or Administrators. The default location for `certpull.exe` is `C:\Program Files\certpull\certpull.exe`.

An administrator should create the storage location (the default is `certificates`) and grant the following permissions only to the necessary accounts. If you change the storage location, ensure that regular users cannot read or replace files in the parent folder or the storage location itself.

- For the `Limited` task execution account, grant “Read and Execute” permissions for the parent folder (this folder only) and the TOML file, and “Modify” permissions for the storage directory and its subdirectories. If using logs, also configure write permissions for the log files separately.
- For another web server execution account, grant permission to pass through the parent folder and to read the storage location and the public PEM. To ensure these permissions are inherited by the updated public PEM, set “Read & Execute” to “Only this folder and its files” in the storage location. Specify `server_account` for reading the private key. Since this alone does not change the permissions for the public PEM, be sure to update the permissions listed above when changing accounts.

**Migration from Previous Versions:** Pause the task, set the individual permissions described above, and then remove the permissions for `BUILTIN\Users` (`S-1-5-32-545`) in the advanced security settings for `C:\ProgramData\certpull`. Verify that no permissions for this group remain on the save location, the existing public PEM, the backup, or the TOML file. Do not use bulk replacement of permissions on child objects to avoid overwriting the protected ACL of the private key. Verify that the task and the web server’s execution account have the necessary access, then resume the task.

[`register-certpull-task.ps1`](examples/windows/register-certpull-task.ps1) registers a task to run under the current account at 3:00 AM every day (based on the host’s local time, even after the switch to daylight saving time), with the task set to disabled. The task can start while the system is running on battery power and will not stop if the system switches to battery power during execution. The default execution level is `Limited`. If you place the script in a different location, specify absolute paths for `-Exe` and `-Config`. Paths that depend on the current drive or working directory (such as `C:certpull.toml` or `\certpull.toml`) and device paths beginning with `\\?\` or `\\.\` are rejected even when using `-WhatIf`. The following commands are run from the root of the repository.

```powershell
# Verify operation without registering
.\examples\windows\register-certpull-task.ps1 -WhatIf

# Register as an invalid task and verify the contents
.\examples\windows\register-certpull-task.ps1
Get-ScheduledTask -TaskName certpull
```

If you are using `[web_server]` to verify settings or manage services with administrator privileges, run PowerShell “as an administrator” under the execution account and register the task using the following command instead. The `-Elevated` parameter sets the task execution level to `Highest`; it does not grant administrator privileges to the account itself. If the necessary permissions—including the ability to query, stop, and start the target service, as well as verify settings—have already been delegated to the execution account, you can continue using the `Limited` level.

```powershell
.\examples\windows\register-certpull-task.ps1 -Elevated -WhatIf
.\examples\windows\register-certpull-task.ps1 -Elevated
(Get-ScheduledTask -TaskName certpull).Principal.RunLevel
```

For promoted tasks, ensure that regular users cannot modify `certpull.exe`, TOML, or the verification executable. Before enabling the task, verify the configuration, AWS authentication, and the ability to write to the storage location using the same account and execution level as the task.

Review the configuration details, then enable the task using `Enable-ScheduledTask -TaskName certpull`. Because `StartWhenAvailable` is set, even if the scheduled time is missed due to the system being asleep or powered off after enablement, the task can still run later as long as the execution conditions are met. In this example, the task runs only while the execution account is logged on. If you want the task to run even when the user is logged off, set “Run whether the user is logged on or not” in the task properties, and verify that the execution environment has access to AWS authentication and the storage location. You can check the exit code using `(Get-ScheduledTaskInfo -TaskName certpull).LastTaskResult`.
