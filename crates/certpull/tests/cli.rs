use std::{
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Output},
    thread,
    time::{Duration, Instant, SystemTime},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use pkcs8::{
    LineEnding, PrivateKeyInfoRef,
    der::{Decode, SecretDocument},
    pkcs5::pbes2::Parameters,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

#[path = "fixtures/key.rs"]
mod test_key;
use test_key::synthetic_key;

// 保存内容を区別するための合成データ。署名の検証には使わない。
#[derive(Clone, Copy)]
struct Generation {
    serial: &'static str,
    leaf: &'static str,
    chain: &'static str,
    key_byte: u8,
}

const ORIGINAL: Generation = Generation {
    serial: "80:01",
    leaf: include_str!("fixtures/leaf.pem"),
    chain: include_str!("fixtures/chain-original.pem"),
    key_byte: 0x11,
};
const RENEWED: Generation = Generation {
    serial: "80:02",
    leaf: include_str!("fixtures/renewed.pem"),
    chain: include_str!("fixtures/chain-renewed.pem"),
    key_byte: 0x22,
};
const PEM_FILES: [&str; 4] = ["cert.pem", "chain.pem", "fullchain.pem", "privkey.pem"];

#[test]
fn help_prints_usage_and_exits_successfully() {
    for option in ["--help", "-h"] {
        let output = Command::new(env!("CARGO_BIN_EXE_certpull"))
            .arg(option)
            .output()
            .unwrap();
        assert!(output.status.success(), "{option}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("certpull --config <TOML"));
        assert!(output.stderr.is_empty(), "{option}");
    }
}

#[test]
fn invalid_arguments_print_usage_and_exit_nonzero() {
    for args in [
        vec![],
        vec!["--help", "extra"],
        vec!["-h", "extra"],
        vec!["--unknown"],
        vec!["--config"],
        vec!["--config", "unused.toml", "extra"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_certpull"))
            .args(&args)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{args:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("certpull --config <TOML"),
            "{args:?}"
        );
        assert!(output.stdout.is_empty(), "{args:?}");
    }
}

fn command(directory: &Path) -> Command {
    let example = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/certpull.toml");
    command_with_config(directory, &example)
}

fn command_with_config(directory: &Path, config: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_certpull"));
    cmd.current_dir(directory)
        .env_clear()
        .env("HOME", directory)
        .env("USERPROFILE", directory)
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .env("AWS_MAX_ATTEMPTS", "1")
        .env("AWS_CONFIG_FILE", directory.join("no-aws-config"))
        .env(
            "AWS_SHARED_CREDENTIALS_FILE",
            directory.join("no-aws-credentials"),
        )
        .env("AWS_ACCESS_KEY_ID", "FAKEACCESSKEYFORTESTS")
        .env(
            "AWS_SECRET_ACCESS_KEY",
            "synthetic-credential-for-local-mock-only",
        )
        .arg("--config")
        .arg(config);
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        cmd.env("SystemRoot", root);
    }
    cmd
}

#[derive(Clone, Copy)]
enum Reply {
    Issued(Generation),
    DescribeDenied,
    NotExportable,
    Pending,
    Export(Generation),
    ExportDenied,
}

fn run_mock(directory: &Path, replies: &[Reply]) -> (Output, Option<Zeroizing<Vec<u8>>>) {
    run_mock_with(directory, replies, |_| {})
}

fn run_mock_with(
    directory: &Path,
    replies: &[Reply],
    configure: impl FnOnce(&mut Command),
) -> (Output, Option<Zeroizing<Vec<u8>>>) {
    let mut cmd = command(directory);
    configure(&mut cmd);
    run_mock_command(cmd, replies)
}

fn run_mock_command(cmd: Command, replies: &[Reply]) -> (Output, Option<Zeroizing<Vec<u8>>>) {
    run_mock_command_with_export_hook(cmd, replies, || {})
}

fn run_mock_command_with_export_hook(
    mut cmd: Command,
    replies: &[Reply],
    before_export_reply: impl FnOnce() + Send + 'static,
) -> (Output, Option<Zeroizing<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let replies = replies.to_vec();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut exported_passphrase = None;
        let mut before_export_reply = Some(before_export_reply);
        for reply in replies {
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e)
                        if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("モックが予定した HTTP リクエストを受信できませんでした: {e}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let (target, body) = read_request(&mut stream);
            let status = match reply {
                Reply::DescribeDenied | Reply::ExportDenied => "403 Forbidden",
                _ => "200 OK",
            };
            let response = match reply {
                Reply::Issued(generation) => {
                    assert_eq!(target, "CertificateManager.DescribeCertificate");
                    json!({"Certificate": {"Serial": generation.serial, "Status": "ISSUED", "Type": "AMAZON_ISSUED", "Options": {"Export": "ENABLED"}}})
                }
                Reply::DescribeDenied => {
                    assert_eq!(target, "CertificateManager.DescribeCertificate");
                    json!({"__type": "AccessDeniedException", "message": "DescribeCertificate is not authorized"})
                }
                Reply::NotExportable => {
                    assert_eq!(target, "CertificateManager.DescribeCertificate");
                    json!({"Certificate": {"Status": "ISSUED", "Type": "AMAZON_ISSUED", "Options": {"Export": "DISABLED"}}})
                }
                Reply::Pending => {
                    assert_eq!(target, "CertificateManager.DescribeCertificate");
                    json!({"Certificate": {"Status": "PENDING_VALIDATION", "Type": "AMAZON_ISSUED", "Options": {"Export": "ENABLED"}}})
                }
                Reply::Export(generation) => {
                    assert_eq!(target, "CertificateManager.ExportCertificate");
                    if let Some(hook) = before_export_reply.take() {
                        hook();
                    }
                    let passphrase = Zeroizing::new(
                        STANDARD
                            .decode(body["Passphrase"].as_str().unwrap())
                            .unwrap(),
                    );
                    let encrypted = encrypted_key(&passphrase, generation.key_byte);
                    let response = json!({"Certificate": generation.leaf, "CertificateChain": generation.chain, "PrivateKey": encrypted.as_str()});
                    exported_passphrase = Some(passphrase);
                    response
                }
                Reply::ExportDenied => {
                    assert_eq!(target, "CertificateManager.ExportCertificate");
                    json!({"__type": "AccessDeniedException", "message": "ExportCertificate is not authorized"})
                }
            };
            let body = response.to_string();
            write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Type: application/x-amz-json-1.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ).unwrap();
        }
        exported_passphrase
    });
    cmd.env("AWS_ENDPOINT_URL", &endpoint)
        .env("AWS_ENDPOINT_URL_ACM", &endpoint);
    let output = cmd.output().unwrap();
    (output, server.join().unwrap())
}

fn read_request(stream: &mut TcpStream) -> (String, Value) {
    let mut reader = BufReader::new(stream);
    let mut length = None;
    let mut target = None;
    loop {
        let mut line = String::new();
        assert_ne!(reader.read_line(&mut line).unwrap(), 0);
        if line == "\r\n" {
            break;
        }
        if let Some((key, value)) = line.split_once(':') {
            if key.eq_ignore_ascii_case("content-length") {
                length = Some(value.trim().parse::<usize>().unwrap());
            } else if key.eq_ignore_ascii_case("x-amz-target") {
                target = Some(value.trim().to_owned());
            }
        }
    }
    let mut bytes = Zeroizing::new(vec![0; length.unwrap()]);
    reader.read_exact(&mut bytes).unwrap();
    (target.unwrap(), serde_json::from_slice(&bytes).unwrap())
}

fn encrypted_key(passphrase: &[u8], key_byte: u8) -> Zeroizing<String> {
    let der = synthetic_key(key_byte);
    let parameters =
        Parameters::generate_pbkdf2_sha256_aes256cbc(2_048, &[0; 16], [0; 16]).unwrap();
    PrivateKeyInfoRef::from_der(&der)
        .unwrap()
        .encrypt_with_params(parameters, passphrase)
        .unwrap()
        .to_pem("ENCRYPTED PRIVATE KEY", LineEnding::LF)
        .unwrap()
}

fn assert_export(directory: &Path, generation: Generation) {
    let (output, passphrase) = run_mock(
        directory,
        &[Reply::Issued(generation), Reply::Export(generation)],
    );
    assert_eq!(output.status.code(), Some(0));
    let log = std::str::from_utf8(&output.stderr).unwrap();
    assert!(log.contains("証明書一式を保存しました"));
    assert!(output.stdout.is_empty());
    let passphrase = passphrase.unwrap();
    assert_no_export_secrets(log, &passphrase, generation);

    assert_files(&directory.join("certificates"), generation);
}

fn assert_no_export_secrets(log: &str, passphrase: &[u8], generation: Generation) {
    assert!(!log.contains(std::str::from_utf8(passphrase).unwrap()));
    assert!(!log.contains(&STANDARD.encode(passphrase)));
    assert!(!log.contains("PRIVATE KEY"));
    assert!(!log.contains(&STANDARD.encode(synthetic_key(generation.key_byte))));
}

fn assert_files(saved: &Path, generation: Generation) {
    assert_files_with_certificate_name(saved, generation, "cert.pem");
}

fn assert_files_with_certificate_name(saved: &Path, generation: Generation, cert_name: &str) {
    assert_eq!(
        fs::read(saved.join(cert_name)).unwrap(),
        generation.leaf.as_bytes()
    );
    assert_eq!(
        fs::read(saved.join("chain.pem")).unwrap(),
        generation.chain.as_bytes()
    );
    assert_eq!(
        fs::read(saved.join("fullchain.pem")).unwrap(),
        [generation.leaf.as_bytes(), generation.chain.as_bytes()].concat()
    );
    let key = Zeroizing::new(fs::read_to_string(saved.join("privkey.pem")).unwrap());
    let (label, der) = SecretDocument::from_pem(&key).unwrap();
    assert_eq!(label, "PRIVATE KEY");
    assert!(der.as_bytes() == synthetic_key(generation.key_byte));
}

fn assert_layout(saved: &Path, has_backup: bool) {
    assert_eq!(
        saved.read_dir().unwrap().count(),
        PEM_FILES.len() + usize::from(has_backup)
    );
    assert_eq!(saved.join("backup").is_dir(), has_backup);
}

struct SavedFile {
    bytes: Zeroizing<Vec<u8>>,
    modified: SystemTime,
}

fn snapshot_saved_files(saved: &Path) -> [SavedFile; PEM_FILES.len()] {
    // 同じ内容で書き直す回帰も、十分古い更新日時を付けて検出する。
    let sentinel = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    PEM_FILES.map(|name| {
        let path = saved.join(name);
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(sentinel)
            .unwrap();
        SavedFile {
            bytes: Zeroizing::new(fs::read(&path).unwrap()),
            modified: fs::metadata(path).unwrap().modified().unwrap(),
        }
    })
}

fn assert_saved_files_unchanged(saved: &Path, before: [SavedFile; PEM_FILES.len()]) {
    for (name, original) in PEM_FILES.into_iter().zip(before) {
        let path = saved.join(name);
        let bytes = Zeroizing::new(fs::read(&path).unwrap());
        assert!(bytes.as_slice() == original.bytes.as_slice(), "{name}");
        assert_eq!(
            fs::metadata(path).unwrap().modified().unwrap(),
            original.modified,
            "{name}"
        );
    }
}

#[test]
fn example_config_exports_skips_unchanged_and_replaces_all_four_files_on_renewal() {
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("certificates");
    assert_export(directory.path(), ORIGINAL);
    assert_layout(&saved, false);
    let before = snapshot_saved_files(&saved);

    // モックは Describe にだけ応答する。Export まで進むと起動は成功しない。
    let (output, passphrase) = run_mock(directory.path(), &[Reply::Issued(ORIGINAL)]);
    assert_eq!(output.status.code(), Some(0));
    assert!(passphrase.is_none());
    assert!(
        std::str::from_utf8(&output.stderr)
            .unwrap()
            .contains("証明書に変更はありません")
    );
    assert_saved_files_unchanged(&saved, before);
    assert_layout(&saved, false);

    assert_export(directory.path(), RENEWED);
    assert_layout(&saved, true);
    let backup = saved.join("backup");
    assert_files(&backup, ORIGINAL);
    assert_layout(&backup, false);
    let before = snapshot_saved_files(&backup);
    let (output, _) = run_mock(directory.path(), &[Reply::Issued(RENEWED)]);
    assert_eq!(output.status.code(), Some(0));
    assert_saved_files_unchanged(&backup, before);

    // 次のシリアル変更では、直前の1世代だけが残る。
    assert_export(directory.path(), ORIGINAL);
    assert_layout(&saved, true);
    assert_files(&backup, RENEWED);
    assert_layout(&backup, false);
}

#[cfg(windows)]
#[test]
fn changing_server_account_reports_acl_failure_and_retries_without_exporting() {
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;

    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("certificates");
    let (output, _) = run_mock_with(
        directory.path(),
        &[Reply::Issued(ORIGINAL), Reply::Export(ORIGINAL)],
        |cmd| {
            cmd.env("CERTPULL_SERVER_ACCOUNT", "NT AUTHORITY\\LOCAL SERVICE");
        },
    );
    assert_eq!(output.status.code(), Some(0));

    let update = || {
        run_mock_with(directory.path(), &[Reply::Issued(ORIGINAL)], |cmd| {
            cmd.env("CERTPULL_SERVER_ACCOUNT", "NT AUTHORITY\\NETWORK SERVICE");
        })
        .0
    };
    let before = snapshot_saved_files(&saved);
    let lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .open(saved.join("privkey.pem"))
        .unwrap();
    let failed = update();
    assert_eq!(failed.status.code(), Some(1));
    let log = std::str::from_utf8(&failed.stderr).unwrap();
    assert!(log.contains("秘密鍵の権限の制限に失敗しました"), "{log}");
    assert!(log.contains("key_role=\"active\""), "{log}");
    assert!(log.contains("os_error_code="), "{log}");
    assert!(!log.contains("証明書に変更はありません"), "{log}");
    assert_saved_files_unchanged(&saved, before);
    drop(lock);

    let updated = update();
    assert_eq!(updated.status.code(), Some(0));
    let log = std::str::from_utf8(&updated.stderr).unwrap();
    assert!(log.contains("現行の秘密鍵の ACL を更新しました"), "{log}");
    assert_files(&saved, ORIGINAL);
    assert_layout(&saved, false);

    let before = snapshot_saved_files(&saved);
    let unchanged = update();
    assert_eq!(unchanged.status.code(), Some(0));
    let log = std::str::from_utf8(&unchanged.stderr).unwrap();
    assert!(!log.contains("ACL を更新しました"), "{log}");
    assert_saved_files_unchanged(&saved, before);
}

#[test]
#[cfg(windows)]
fn matching_serial_reports_the_backup_key_and_os_code_when_its_acl_cannot_be_checked() {
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Foundation::ERROR_SHARING_VIOLATION;

    let directory = tempfile::tempdir().unwrap();
    let backup = directory.path().join("certificates/backup");
    assert_export(directory.path(), ORIGINAL);
    assert_export(directory.path(), RENEWED);
    let _lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(backup.join("privkey.pem"))
        .unwrap();

    let (output, _) = run_mock_with(directory.path(), &[Reply::Issued(RENEWED)], |cmd| {
        cmd.env("CERTPULL_LOG_LEVEL", "error");
    });
    assert_eq!(output.status.code(), Some(1));
    let log = std::str::from_utf8(&output.stderr).unwrap();
    assert!(log.contains("key_role=\"backup\""), "{log}");
    assert!(
        log.contains(&format!("os_error_code={}", ERROR_SHARING_VIOLATION.0)),
        "{log}"
    );
}

#[cfg(windows)]
#[test]
fn renewal_after_rollback_warns_about_locked_backup_and_exports() {
    use std::os::windows::fs::OpenOptionsExt;
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("certificates");
    assert_export(directory.path(), ORIGINAL);
    assert_export(directory.path(), RENEWED);
    for name in PEM_FILES {
        fs::copy(saved.join("backup").join(name), saved.join(name)).unwrap();
    }
    let lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(saved.join("backup/privkey.pem"))
        .unwrap();
    let (output, _) = run_mock_with(
        directory.path(),
        &[Reply::Issued(RENEWED), Reply::Export(RENEWED)],
        |cmd| {
            cmd.env("CERTPULL_LOG_LEVEL", "trace");
        },
    );
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{log}");
    assert!(
        log.contains("WARN")
            && log.contains("key_role=\"backup\"")
            && log.contains("os_error_code=32"),
        "{log}"
    );
    assert!(!log.contains("TRACE エラー時の呼び出し履歴"), "{log}");
    drop(lock);
    assert_files(&saved, RENEWED);
    assert_files(&saved.join("backup"), ORIGINAL);
}

#[cfg(windows)]
#[test]
fn exclusive_active_lock_still_reports_both_errors_at_error_level() {
    use std::os::windows::fs::OpenOptionsExt;
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("certificates");
    assert_export(directory.path(), ORIGINAL);
    assert_export(directory.path(), RENEWED);
    fs::write(saved.join("backup/extra"), b"keep").unwrap();
    let _lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(saved.join("privkey.pem"))
        .unwrap();
    let (output, _) = run_mock_with(directory.path(), &[Reply::Issued(RENEWED)], |cmd| {
        cmd.env("CERTPULL_LOG_LEVEL", "error");
    });
    assert_eq!(output.status.code(), Some(1));
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(
        log.lines()
            .any(|l| l.contains("key_role=\"active\"") && l.contains("os_error_code=32")),
        "{log}"
    );
    assert!(
        log.lines()
            .any(|l| l.contains("key_role=\"backup\"") && l.contains("InvalidData")),
        "{log}"
    );
}

#[test]
fn corrupt_current_certificate_warns_and_preserves_any_existing_backup() {
    for had_backup in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let saved = root.join("certificates");
        let backup = saved.join("backup");
        assert_export(root, ORIGINAL);
        let (generation, backup_before) = if had_backup {
            assert_export(root, RENEWED);
            (RENEWED, Some(snapshot_saved_files(&backup)))
        } else {
            (ORIGINAL, None)
        };
        let corrupt = "unparseable-certificate-fixture\n";
        fs::write(saved.join("cert.pem"), corrupt).unwrap();
        fs::write(
            saved.join("fullchain.pem"),
            [corrupt, generation.chain].concat(),
        )
        .unwrap();

        let (output, _) = run_mock(
            root,
            &[Reply::Issued(generation), Reply::Export(generation)],
        );
        let log = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{log}");
        assert!(
            log.contains("WARN")
                && log.contains(
                    "現行の証明書のシリアル番号を読み取れないためバックアップを作成しません"
                ),
            "{log}"
        );
        assert!(!log.contains(corrupt.trim_end()));
        assert_files(&saved, generation);
        assert_layout(&saved, had_backup);
        if let Some(before) = backup_before {
            assert_saved_files_unchanged(&backup, before);
        }
    }
}

#[test]
fn malformed_private_key_is_replaced_even_when_the_serial_matches() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let saved = root.join("certificates");
    assert_export(root, ORIGINAL);
    fs::write(
        saved.join("privkey.pem"),
        "-----BEGIN PRIVATE KEY-----\nAAAA\nAA!A\n-----END PRIVATE KEY-----\n",
    )
    .unwrap();

    let (output, _) = run_mock(root, &[Reply::Issued(ORIGINAL), Reply::Export(ORIGINAL)]);
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{log}");
    assert!(
        log.contains("現行の PEM が整合しないためバックアップを作成しません"),
        "{log}"
    );
    assert!(!log.contains("AA!A"));
    assert_files(&saved, ORIGINAL);
    assert_layout(&saved, false);
}

#[test]
fn failed_replacement_is_retried_on_the_next_run() {
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("certificates");
    assert_export(directory.path(), ORIGINAL);

    let backup = saved.join("backup");
    #[cfg(windows)]
    let lock = {
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;
        // 読み取りを許可し、バックアップ完了後の cert.pem の置換を妨げる。
        fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .open(saved.join("cert.pem"))
            .unwrap()
    };
    #[cfg(unix)]
    let blocked = {
        // 既存のバックアップを再利用させ、入れ替えの段階まで進める。
        fs::create_dir(&backup).unwrap();
        for name in PEM_FILES {
            fs::copy(saved.join(name), backup.join(name)).unwrap();
        }
        saved.join("fullchain.pem")
    };
    let replies = [Reply::Issued(RENEWED), Reply::Export(RENEWED)];
    #[cfg(unix)]
    let (output, _) = {
        let path = blocked.clone();
        run_mock_command_with_export_hook(command(directory.path()), &replies, move || {
            // 現行 PEM の事前検査を通過した後で、置換だけを妨げる。
            fs::remove_file(&path).unwrap();
            fs::create_dir(&path).unwrap();
        })
    };
    #[cfg(windows)]
    let (output, _) = run_mock(directory.path(), &replies);
    assert!(matches!(output.status.code(), Some(code) if code != 0));
    let log = std::str::from_utf8(&output.stderr).unwrap();
    assert!(log.contains("ERROR"));
    assert!(log.contains("証明書ファイルの書き込みに失敗しました"));
    assert_eq!(
        fs::read(saved.join("chain.pem")).unwrap(),
        RENEWED.chain.as_bytes()
    );
    assert_eq!(
        fs::read(saved.join("cert.pem")).unwrap(),
        ORIGINAL.leaf.as_bytes()
    );
    assert!(saved.join(".certpull-save-in-progress").is_file());
    assert_eq!(saved.read_dir().unwrap().count(), PEM_FILES.len() + 2);
    assert_files(&backup, ORIGINAL);
    let before = snapshot_saved_files(&backup);

    // 古い cert.pem は残したまま、同じ保存先で再実行する。
    #[cfg(windows)]
    drop(lock);
    #[cfg(unix)]
    fs::remove_dir(&blocked).unwrap();
    assert_export(directory.path(), RENEWED);
    assert_saved_files_unchanged(&backup, before);
    assert_layout(&saved, true);
    assert_layout(&backup, false);
}

#[test]
fn recovery_backs_up_a_complete_generation_with_a_leftover_save_marker() {
    for had_older_backup in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let saved = root.join("certificates");
        let backup = saved.join("backup");
        if had_older_backup {
            assert_export(root, ORIGINAL);
        }
        assert_export(root, RENEWED);
        assert_eq!(backup.exists(), had_older_backup);
        let marker = saved.join(".certpull-save-in-progress");
        fs::write(&marker, []).unwrap();

        assert_export(root, ORIGINAL);

        assert_files(&saved, ORIGINAL);
        assert_files(&backup, RENEWED);
        assert_layout(&saved, true);
    }
}

#[test]
fn recovery_reuses_a_same_serial_backup_with_a_leftover_save_marker() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let saved = root.join("certificates");
    let backup = saved.join("backup");
    assert_export(root, ORIGINAL);
    assert_export(root, RENEWED);
    assert_files(&backup, ORIGINAL);
    for name in PEM_FILES {
        fs::copy(backup.join(name), saved.join(name)).unwrap();
    }
    let before = snapshot_saved_files(&backup);
    fs::write(saved.join(".certpull-save-in-progress"), []).unwrap();

    assert_export(root, RENEWED);

    assert_files(&saved, RENEWED);
    assert_saved_files_unchanged(&backup, before);
    assert_layout(&saved, true);
}

#[test]
fn renewal_restores_missing_pem_without_overwriting_an_existing_backup() {
    for had_backup in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let saved = directory.path().join("certificates");
        let backup = saved.join("backup");
        assert_export(directory.path(), ORIGINAL);
        let (next, before) = if had_backup {
            assert_export(directory.path(), RENEWED);
            (ORIGINAL, Some(snapshot_saved_files(&backup)))
        } else {
            (RENEWED, None)
        };
        fs::remove_file(saved.join("chain.pem")).unwrap();

        let (output, _) = run_mock(
            directory.path(),
            &[Reply::Issued(next), Reply::Export(next)],
        );
        let log = std::str::from_utf8(&output.stderr).unwrap();
        assert!(output.status.success(), "{log}");
        assert!(log.contains("現行の PEM が不足しているためバックアップを作成しません"));
        assert_files(&saved, next);
        assert_layout(&saved, had_backup);
        if let Some(before) = before {
            assert_saved_files_unchanged(&backup, before);
        }

        if had_backup {
            // 保存済みのバックアップが現行と同じ世代なら、次は再利用する。
            assert_export(directory.path(), RENEWED);
        }
        assert_export(directory.path(), ORIGINAL);
        assert_files(&backup, RENEWED);
    }
}

#[test]
fn renewal_rejects_an_invalid_pem_path_before_export_even_during_recovery() {
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("certificates");
    assert_export(directory.path(), ORIGINAL);
    fs::remove_file(saved.join("chain.pem")).unwrap();
    fs::remove_file(saved.join("fullchain.pem")).unwrap();
    fs::create_dir(saved.join("fullchain.pem")).unwrap();

    let marker = saved.join(".certpull-save-in-progress");
    for interrupted in [false, true] {
        if interrupted {
            fs::write(&marker, []).unwrap();
        }
        let (output, _) = run_mock(directory.path(), &[Reply::Issued(RENEWED)]);
        assert!(!output.status.success());
        let log = std::str::from_utf8(&output.stderr).unwrap();
        assert!(
            log.contains("保存済みの証明書の読み取りに失敗しました"),
            "{log}"
        );
        assert!(!saved.join("chain.pem").exists());
        assert!(saved.join("fullchain.pem").is_dir());
        assert!(!saved.join("backup").exists());
        assert_eq!(marker.exists(), interrupted);
        assert_eq!(
            fs::read(saved.join("cert.pem")).unwrap(),
            ORIGINAL.leaf.as_bytes()
        );
    }
}

#[cfg(unix)]
#[test]
fn matching_serial_with_a_symlinked_pem_is_rejected_before_export() {
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("certificates");
    assert_export(directory.path(), ORIGINAL);
    let chain = saved.join("chain.pem");
    let target = directory.path().join("chain-target.pem");
    fs::rename(&chain, &target).unwrap();
    std::os::unix::fs::symlink(&target, &chain).unwrap();

    let (output, _) = run_mock(directory.path(), &[Reply::Issued(ORIGINAL)]);
    assert!(!output.status.success());
    let log = std::str::from_utf8(&output.stderr).unwrap();
    assert!(
        log.contains("保存済みの証明書の読み取りに失敗しました"),
        "{log}"
    );
    assert_eq!(fs::read_link(chain).unwrap(), target);
    assert_eq!(fs::read(target).unwrap(), ORIGINAL.chain.as_bytes());
    assert!(!saved.join("backup").exists());
}

#[test]
#[cfg(windows)]
fn pem_junction_is_rejected_before_export_even_during_recovery() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let saved = root.join("certificates");
    assert_export(root, ORIGINAL);
    let target = root.join("junction-target");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("sentinel"), b"keep").unwrap();
    fs::remove_file(saved.join("chain.pem")).unwrap();
    fs::remove_file(saved.join("fullchain.pem")).unwrap();
    let junction = Command::new("cmd.exe")
        .current_dir(root)
        .args([
            "/d",
            "/c",
            "mklink",
            "/j",
            r"certificates\fullchain.pem",
            "junction-target",
        ])
        .output()
        .unwrap();
    assert!(junction.status.success(), "{junction:?}");
    let marker = saved.join(".certpull-save-in-progress");
    fs::write(&marker, []).unwrap();

    let (output, _) = run_mock(root, &[Reply::Issued(RENEWED)]);

    assert_eq!(output.status.code(), Some(1));
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(
        log.contains("保存済みの証明書の読み取りに失敗しました"),
        "{log}"
    );
    assert_eq!(
        fs::read(saved.join("cert.pem")).unwrap(),
        ORIGINAL.leaf.as_bytes()
    );
    assert!(!saved.join("chain.pem").exists());
    assert!(!saved.join("backup").exists());
    assert!(marker.is_file());
    assert_eq!(
        fs::read(saved.join("fullchain.pem").join("sentinel")).unwrap(),
        b"keep"
    );
}

#[test]
fn first_save_ignores_an_unused_invalid_backup() {
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("certificates");
    assert_export(directory.path(), ORIGINAL);
    assert_export(directory.path(), RENEWED);
    let backup = saved.join("backup");
    let before = snapshot_saved_files(&backup);
    fs::write(backup.join("extra"), b"keep").unwrap();
    fs::remove_file(saved.join("cert.pem")).unwrap();

    assert_export(directory.path(), RENEWED);

    assert_saved_files_unchanged(&backup, before);
    assert_eq!(fs::read(backup.join("extra")).unwrap(), b"keep");
    assert_eq!(backup.read_dir().unwrap().count(), PEM_FILES.len() + 1);
}

#[test]
fn interrupted_save_with_mixed_pems_ignores_an_unused_invalid_backup() {
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("certificates");
    assert_export(directory.path(), ORIGINAL);
    assert_export(directory.path(), RENEWED);
    let backup = saved.join("backup");
    let before = snapshot_saved_files(&backup);
    fs::write(backup.join("extra"), b"keep").unwrap();
    fs::write(saved.join("chain.pem"), ORIGINAL.chain).unwrap();
    let marker = saved.join(".certpull-save-in-progress");
    fs::write(&marker, []).unwrap();

    assert_export(directory.path(), RENEWED);

    assert!(!marker.exists());
    assert_saved_files_unchanged(&backup, before);
    assert_eq!(fs::read(backup.join("extra")).unwrap(), b"keep");
    assert_eq!(backup.read_dir().unwrap().count(), PEM_FILES.len() + 1);
}

#[test]
fn backup_failure_leaves_both_existing_generations_unchanged() {
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("certificates");
    assert_export(directory.path(), ORIGINAL);
    assert_export(directory.path(), RENEWED);
    let backup = saved.join("backup");
    let current_before = snapshot_saved_files(&saved);
    let backup_before = snapshot_saved_files(&backup);
    let blocked = saved.join(".certpull-backup-staging");
    fs::write(&blocked, b"not a directory").unwrap();

    let (output, _) = run_mock(
        directory.path(),
        &[Reply::Issued(ORIGINAL), Reply::Export(ORIGINAL)],
    );
    assert!(matches!(output.status.code(), Some(code) if code != 0));
    let log = std::str::from_utf8(&output.stderr).unwrap();
    assert!(log.contains("ERROR"));
    assert!(log.contains("証明書のバックアップに失敗しました"));
    assert_saved_files_unchanged(&saved, current_before);
    assert_saved_files_unchanged(&backup, backup_before);
    assert_eq!(fs::read(&blocked).unwrap(), b"not a directory");
    assert_eq!(saved.read_dir().unwrap().count(), PEM_FILES.len() + 2);
    assert_layout(&backup, false);
}

#[test]
fn next_update_restores_an_interrupted_backup_before_reusing_it() {
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("certificates");
    assert_export(directory.path(), ORIGINAL);
    assert_export(directory.path(), RENEWED);
    let backup = saved.join("backup");
    let previous = saved.join(".certpull-backup-previous");
    let before = snapshot_saved_files(&backup);

    // 前回の証明書置換も中断しており、cert.pem はバックアップと同じ世代。
    fs::write(saved.join("cert.pem"), ORIGINAL.leaf).unwrap();
    fs::rename(&backup, &previous).unwrap();
    fs::create_dir(saved.join(".certpull-backup-staging")).unwrap();
    assert_export(directory.path(), RENEWED);

    assert_saved_files_unchanged(&backup, before);
    assert_layout(&saved, true);
    assert_layout(&backup, false);
}

#[test]
fn denied_export_logs_error_and_leaves_existing_files_unchanged() {
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("certificates");
    assert_export(directory.path(), ORIGINAL);
    let before = snapshot_saved_files(&saved);

    let (output, _) = run_mock(
        directory.path(),
        &[Reply::Issued(RENEWED), Reply::ExportDenied],
    );
    assert!(matches!(output.status.code(), Some(code) if code != 0));
    let log = std::str::from_utf8(&output.stderr).unwrap();
    assert!(log.contains("ERROR"));
    assert!(log.contains("AWS リクエストに失敗しました"));
    assert!(log.contains("ExportCertificate: アクセスが拒否されました"));
    assert!(!log.contains("ExportCertificate is not authorized"));
    assert!(output.stdout.is_empty());
    assert_saved_files_unchanged(&saved, before);
    assert_layout(&saved, false);
}

#[test]
fn unchanged_certificate_with_a_padded_acm_serial_exits_zero_without_writing() {
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("certificates");
    assert_export(directory.path(), ORIGINAL);
    let (output, _) = run_mock(
        directory.path(),
        &[Reply::Issued(Generation {
            serial: "00:80:01",
            ..ORIGINAL
        })],
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(
        std::str::from_utf8(&output.stderr)
            .unwrap()
            .contains("証明書に変更はありません")
    );
    assert_eq!(
        fs::read_to_string(saved.join("cert.pem")).unwrap(),
        ORIGINAL.leaf
    );
    assert_layout(&saved, false);
}

fn config_with_names(directory: &Path, names: &str) -> PathBuf {
    let path = directory.join("custom.toml");
    fs::write(&path, format!(
        "region = 'ap-northeast-1'\ncertificate_arn = 'arn:aws:acm:ap-northeast-1:000000000000:certificate/01234567-0123-0123-0123-0123456789ab'\noutput_dir = './certificates'\n[file_names]\n{names}"
    )).unwrap();
    path
}

#[test]
fn invalid_file_names_fail_before_acm_and_output_access() {
    let dir = tempfile::tempdir().unwrap();
    let config = config_with_names(dir.path(), "privkey = '../outside.key'");
    let (output, _) = run_mock_command(command_with_config(dir.path(), &config), &[]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("file_names.privkey"));
    assert!(!dir.path().join("certificates").exists());
    assert!(!dir.path().join("outside.key").exists());
}

#[test]
fn renaming_only_the_certificate_rewrites_the_other_pems_and_keeps_the_old_name() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let saved = root.join("certificates");
    assert_export(root, ORIGINAL);
    let [old_cert, ..] = snapshot_saved_files(&saved);
    let config = config_with_names(root, "cert = 'server.crt'");

    let (output, _) = run_mock_command(
        command_with_config(root, &config),
        &[Reply::Issued(ORIGINAL), Reply::Export(ORIGINAL)],
    );

    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(!saved.join("backup").exists());
    let old_path = saved.join("cert.pem");
    assert_eq!(
        fs::read(&old_path).unwrap().as_slice(),
        old_cert.bytes.as_slice()
    );
    assert_eq!(
        fs::metadata(&old_path).unwrap().modified().unwrap(),
        old_cert.modified
    );
    for name in ["chain.pem", "fullchain.pem", "privkey.pem"] {
        assert_ne!(
            fs::metadata(saved.join(name)).unwrap().modified().unwrap(),
            old_cert.modified,
            "{name}"
        );
    }
    assert_files_with_certificate_name(&saved, ORIGINAL, "server.crt");
}

#[test]
fn custom_names_survive_renewal_and_old_backup_recovery_after_a_rename() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let saved = root.join("certificates");
    assert_export(root, ORIGINAL);
    let names = "cert = 'server.crt'\nchain = 'ca.crt'\nfullchain = 'bundle.crt'\n";
    let mut config = config_with_names(root, &format!("{names}privkey = 'server.key'"));
    let renew = |config: &Path, generation| {
        let (output, _) = run_mock_command(
            command_with_config(root, config),
            &[Reply::Issued(generation), Reply::Export(generation)],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    renew(&config, ORIGINAL);
    assert_files(&saved, ORIGINAL);
    assert!(!saved.join("backup").exists());
    let custom = ["server.crt", "ca.crt", "bundle.crt", "server.key"];
    let original = custom.map(|name| Zeroizing::new(fs::read(saved.join(name)).unwrap()));
    assert_eq!(&*original[0], ORIGINAL.leaf.as_bytes());
    assert_eq!(&*original[1], ORIGINAL.chain.as_bytes());
    assert_eq!(
        &*original[2],
        [ORIGINAL.leaf.as_bytes(), ORIGINAL.chain.as_bytes()]
            .concat()
            .as_slice()
    );
    assert!(*original[3] == fs::read(saved.join("privkey.pem")).unwrap());
    renew(&config, RENEWED);
    let backup = saved.join("backup");
    assert_eq!(
        fs::read_to_string(backup.join(".certpull-backup-layout")).unwrap(),
        "ca.crt\nbundle.crt\nserver.key\nserver.crt\n"
    );
    for (name, contents) in custom.into_iter().zip(&original) {
        assert!(fs::read(backup.join(name)).unwrap() == **contents);
    }

    let previous = saved.join(".certpull-backup-previous");
    fs::rename(&backup, &previous).unwrap();
    config = config_with_names(root, &format!("{names}privkey = 'renamed.key'"));
    renew(&config, RENEWED);
    assert!(!previous.exists());
    assert!(
        fs::read(saved.join("renamed.key")).unwrap() == fs::read(saved.join("server.key")).unwrap()
    );
    for (name, contents) in custom.into_iter().zip(&original) {
        assert!(fs::read(backup.join(name)).unwrap() == **contents);
    }
    let (output, _) = run_mock_command(
        command_with_config(root, &config),
        &[Reply::Issued(RENEWED)],
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("証明書に変更はありません"));
}

#[test]
fn reverting_the_key_name_repairs_the_generation_without_replacing_the_backup() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let saved = root.join("certificates");
    assert_export(root, ORIGINAL);

    let custom = config_with_names(root, "privkey = 'server.key'");
    for generation in [ORIGINAL, RENEWED] {
        let (output, _) = run_mock_command(
            command_with_config(root, &custom),
            &[Reply::Issued(generation), Reply::Export(generation)],
        );
        assert!(output.status.success(), "{output:?}");
    }
    let backup = saved.join("backup");
    let original_key = Zeroizing::new(fs::read(backup.join("server.key")).unwrap());
    let renewed_key = Zeroizing::new(fs::read(saved.join("server.key")).unwrap());
    assert!(*original_key != *renewed_key);
    assert!(fs::read(saved.join("privkey.pem")).unwrap() == *original_key);

    assert_export(root, RENEWED);
    assert!(fs::read(saved.join("server.key")).unwrap() == *renewed_key);
    assert!(fs::read(backup.join("server.key")).unwrap() == *original_key);
    assert_eq!(
        fs::read(backup.join("cert.pem")).unwrap(),
        ORIGINAL.leaf.as_bytes()
    );

    let (output, _) = run_mock(root, &[Reply::Issued(RENEWED)]);
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("証明書に変更はありません"));
}

#[test]
fn swapping_chain_names_rewrites_both_files_even_when_the_serial_matches() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let saved = root.join("certificates");
    assert_export(root, ORIGINAL);
    let config = config_with_names(root, "chain = 'fullchain.pem'\nfullchain = 'chain.pem'");
    let (output, _) = run_mock_command(
        command_with_config(root, &config),
        &[Reply::Issued(ORIGINAL), Reply::Export(ORIGINAL)],
    );
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        fs::read(saved.join("fullchain.pem")).unwrap(),
        ORIGINAL.chain.as_bytes()
    );
    assert_eq!(
        fs::read(saved.join("chain.pem")).unwrap(),
        [ORIGINAL.leaf.as_bytes(), ORIGINAL.chain.as_bytes()].concat()
    );
    assert!(!saved.join("backup").exists());
}

#[test]
fn unchanged_run_removes_only_abandoned_staging_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    assert_export(root, ORIGINAL);
    let saved = root.join("certificates");
    let before = snapshot_saved_files(&saved);
    let staged = saved.join(".certpull-aB0123456789CdEf");
    fs::copy(saved.join("privkey.pem"), &staged).unwrap();
    let unrelated = saved.join(".certpull-not-a-temp-file");
    fs::write(&unrelated, b"keep").unwrap();
    let directory = saved.join(".certpull-0123456789abcdef");
    fs::create_dir(&directory).unwrap();
    let nested = directory.join(".certpull-aB0123456789CdEf");
    fs::write(&nested, b"keep").unwrap();
    #[cfg(unix)]
    let link = {
        let link = saved.join(".certpull-Z123456789abcdef");
        std::os::unix::fs::symlink(&unrelated, &link).unwrap();
        link
    };

    let (output, _) = run_mock(root, &[Reply::Issued(ORIGINAL)]);
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("証明書に変更はありません"));
    assert!(!staged.exists());
    assert_eq!(fs::read(&unrelated).unwrap(), b"keep");
    assert_eq!(fs::read(&nested).unwrap(), b"keep");
    #[cfg(unix)]
    assert!(fs::symlink_metadata(link).unwrap().is_symlink());
    assert_saved_files_unchanged(&saved, before);
}

#[test]
fn interruption_marker_retries_even_when_the_configured_files_and_serial_match() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    assert_export(root, ORIGINAL);
    let saved = root.join("certificates");
    let marker = saved.join(".certpull-save-in-progress");
    fs::write(&marker, []).unwrap();
    let staged = saved.join(".certpull-aB0123456789CdEf");
    fs::copy(saved.join("privkey.pem"), &staged).unwrap();
    fs::write(saved.join("chain.pem"), b"incomplete").unwrap();
    assert_export(root, ORIGINAL);
    assert!(!marker.exists());
    assert!(!staged.exists());
    assert!(!saved.join("backup").exists());
}

#[test]
fn non_issued_certificate_warns_and_exits_nonzero_without_writing() {
    let directory = tempfile::tempdir().unwrap();
    let (output, _) = run_mock(directory.path(), &[Reply::Pending]);
    assert!(!output.status.success());
    let log = std::str::from_utf8(&output.stderr).unwrap();
    assert!(log.contains("WARN"));
    assert!(log.contains("証明書は発行済みではありません"));
    assert!(!directory.path().join("certificates").exists());
}

#[test]
fn invalid_configuration_is_reported_before_accessing_acm_or_output() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let path = root.join("custom.toml");
    let base = include_str!("../../../examples/certpull.toml");
    for (config, expected) in [
        (
            format!("{base}\n[web_servr]\nkind = 'synthetic-value'"),
            "web_servr",
        ),
        (
            format!(
                "{base}\n[web_server]\nkind = 'nginx'\nservice = 'nginx'\nbinary = 'C:\\nginx.exe'\nservce = 'synthetic-value'"
            ),
            "web_server.servce",
        ),
        (
            format!("{base}\n[file_names]\nprivate_key = 'synthetic-value'"),
            "file_names.private_key",
        ),
        (
            format!("{base}\nweb_server = 'synthetic-value'"),
            "web_server には TOML テーブル",
        ),
        (
            format!("{base}\n[web_server]\nservice = ['synthetic-value']"),
            "web_server.service には文字列",
        ),
        (
            "output_dir = ['synthetic-value']".into(),
            "output_dir には文字列",
        ),
    ] {
        fs::write(&path, config).unwrap();
        let (output, _) = run_mock_command(command_with_config(root, &path), &[]);
        assert!(!output.status.success());
        let log = String::from_utf8_lossy(&output.stderr);
        assert!(log.contains(expected), "{log}");
        assert!(!log.contains("synthetic-value"), "{log}");
        assert!(!root.join("certificates").exists());
    }

    fs::write(&path, base).unwrap();
    let mut command = command_with_config(root, &path);
    command.env("CERTPULL_WEB_SERVER_KIND", "synthetic-value");
    let (output, _) = run_mock_command(command, &[]);
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && log.contains("CERTPULL_WEB_SERVER_KIND"),
        "{log}"
    );
    assert!(!log.contains("synthetic-value"), "{log}");
    assert!(!root.join("certificates").exists());
}

#[test]
fn config_must_be_utf8_and_read_from_the_exact_path() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let config = root.join("certpull.toml");
    let base = include_str!("../../../examples/certpull.toml");
    fs::write(&config, base).unwrap();
    let extensionless = root.join("certpull");
    let config_directory = root.join("directory.toml");
    fs::create_dir(&config_directory).unwrap();
    let log_file = root.join("run.log");
    for path in [&extensionless, &config_directory] {
        let reason = fs::read(path).unwrap_err().to_string();
        let mut cmd = command_with_config(root, path);
        cmd.arg("--log").arg(&log_file);
        let (output, _) = run_mock_command(cmd, &[]);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(stderr.contains("設定ファイルを読み込めません"), "{stderr}");
        assert!(
            stderr.contains(&format!("{:?}", path.as_os_str())) && stderr.contains(&reason),
            "{stderr}"
        );
        assert!(!log_file.exists());
    }

    let bytes = b"region = 'ap-northeast-1'\ncertificate_arn = 'test'\noutput_dir = '\x8f\xd8\x96\xbe\x8f\x91'\n";
    fs::write(&config, bytes).unwrap();
    let (output, _) = run_mock_command(command_with_config(root, &config), &[]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("UTF-8"));
    assert!(!root.join("certificates").exists());
}

#[cfg(windows)]
#[test]
fn rejects_invalid_server_accounts_before_acm_or_log_creation() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let config = root.join("certpull.toml");
    let log_file = root.join("run.log");
    let base = include_str!("../../../examples/certpull.toml");
    for (account, expected) in [
        (r"BUILTIN\Users", "グループではなく実行アカウント"),
        ("certpull-no-such-account-946f0c81", "1332"),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        fs::write(&config, format!("{base}\nserver_account = '{account}'\n")).unwrap();
        let output = command_with_config(root, &config)
            .env("AWS_ENDPOINT_URL", &endpoint)
            .env("AWS_ENDPOINT_URL_ACM", &endpoint)
            .arg("--log")
            .arg(&log_file)
            .output()
            .unwrap();
        assert!(
            matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success());
        assert!(
            stderr.contains("server_account") && stderr.contains(expected),
            "{stderr}"
        );
        assert!(!stderr.contains(account), "{stderr}");
        assert!(!log_file.exists());
        assert!(!root.join("certificates").exists());
    }
}

#[test]
fn missing_configuration_names_fields_before_accessing_acm() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("empty.toml");
    fs::write(&path, "").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_certpull"))
        .current_dir(directory.path())
        .env_clear()
        .args(["--config"])
        .arg(path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let log = std::str::from_utf8(&output.stderr).unwrap();
    assert!(log.contains("region, certificate_arn, output_dir"));
    assert!(!directory.path().join("certificates").exists());
}

fn write_log_config(path: &Path, settings: &str) {
    let example = include_str!("../../../examples/certpull.toml");
    fs::write(path, format!("{example}\n{settings}\n")).unwrap();
}

#[test]
fn debug_logs_effective_settings_and_acm_operations() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let config = dir.join("certpull.toml");
    write_log_config(&config, "log_level = 'debug'");
    let (output, _) = run_mock_command(
        command_with_config(dir, &config),
        &[Reply::Issued(ORIGINAL), Reply::Export(ORIGINAL)],
    );
    assert!(output.status.success());
    let log = String::from_utf8(output.stderr).unwrap();
    for (message, fields) in [
        (
            "有効な設定",
            &[
                "region=ap-northeast-1",
                "certificate_arn=arn:aws:acm:",
                "output_dir=",
                "cert.pem",
                "chain.pem",
                "fullchain.pem",
                "privkey.pem",
                "web_server_enabled=false",
            ][..],
        ),
        ("ACM の証明書確認を開始します", &[][..]),
        (
            "ACM の証明書確認が完了しました",
            &["status=Issued", "exportable=true", "serial=80:01"][..],
        ),
        ("ACM のエクスポートを開始します", &[][..]),
        ("ACM のエクスポートが完了しました", &[][..]),
    ] {
        assert!(
            log.lines()
                .any(|line| line.contains(&format!("DEBUG {message}"))
                    && fields.iter().all(|field| line.contains(field))),
            "{log}"
        );
    }
}

#[test]
fn debug_distinguishes_update_unchanged_and_export_failure() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let config = dir.join("certpull.toml");
    write_log_config(&config, "log_level = 'debug'");
    for (replies, success, present, absent) in [
        (
            &[Reply::Issued(ORIGINAL), Reply::Export(ORIGINAL)][..],
            true,
            &[
                "DEBUG 証明書の更新要否を判定しました update_required=true",
                "DEBUG 証明書一式の保存を開始します",
                "DEBUG 証明書一式の保存が完了しました",
            ][..],
            &["DEBUG バックアップの作成を開始します"][..],
        ),
        (
            &[Reply::Issued(ORIGINAL)][..],
            true,
            &["DEBUG 証明書の更新要否を判定しました update_required=false"][..],
            &[
                "DEBUG ACM のエクスポートを開始します",
                "DEBUG 証明書一式の保存を開始します",
            ][..],
        ),
        (
            &[Reply::Issued(RENEWED), Reply::ExportDenied][..],
            false,
            &[
                "DEBUG 証明書の更新要否を判定しました update_required=true",
                "DEBUG ACM のエクスポートを開始します",
                "ERROR error=AWS リクエストに失敗しました",
            ][..],
            &[
                "DEBUG ACM のエクスポートが完了しました",
                "DEBUG 証明書一式の保存を開始します",
            ][..],
        ),
        (
            &[Reply::Issued(RENEWED), Reply::Export(RENEWED)][..],
            true,
            &[
                "DEBUG バックアップの作成を開始します",
                "DEBUG バックアップの作成が完了しました",
                "DEBUG 証明書一式の保存が完了しました",
            ][..],
            &[][..],
        ),
    ] {
        let (output, _) = run_mock_command(command_with_config(dir, &config), replies);
        assert_eq!(output.status.success(), success);
        let log = String::from_utf8(output.stderr).unwrap();
        for entry in present {
            assert!(log.contains(entry), "missing {entry}: {log}");
        }
        for entry in absent {
            assert!(!log.contains(entry), "unexpected {entry}: {log}");
        }
    }
}

#[test]
fn logging_uses_config_then_environment_then_cli_and_appends_in_the_working_directory() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let config_dir = dir.join("config");
    fs::create_dir(&config_dir).unwrap();
    let config = config_dir.join("certpull.toml");
    write_log_config(&config, "log_file = 'config.log'");
    let cli_file = dir.join("certpull.log");
    fs::write(&cli_file, b"previous run\n").unwrap();

    for (env, cli, selected) in [
        (false, false, "config.log"),
        (true, false, "environment.log"),
        (true, true, "certpull.log"),
        (false, true, "certpull.log"),
    ] {
        let mut cmd = command_with_config(dir, &config);
        if env {
            cmd.env("CERTPULL_LOG_FILE", "environment.log");
        }
        if cli {
            cmd.args(["--log", "./certpull.log"]);
        }
        let (output, _) = run_mock_command(cmd, &[Reply::Pending]);
        assert!(!output.status.success());
        assert!(output.stderr.is_empty());
        assert!(output.stdout.is_empty());
        let text = fs::read_to_string(dir.join(selected)).unwrap();
        assert!(text.contains("WARN") && text.contains("証明書は発行済みではありません"));
        assert!(!config_dir.join(selected).exists());
    }
    for (path, count) in [
        ("config.log", 1),
        ("environment.log", 1),
        ("certpull.log", 2),
    ] {
        let text = fs::read_to_string(dir.join(path)).unwrap();
        assert_eq!(
            text.matches("証明書は発行済みではありません").count(),
            count
        );
    }
    assert!(fs::read(&cli_file).unwrap().starts_with(b"previous run\n"));
}

#[test]
fn trace_shows_file_operations_and_lower_levels_filter_them() {
    for level in ["info", "debug", "trace"] {
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        let config = dir.join("certpull.toml");
        write_log_config(&config, &format!("log_level = '{level}'"));
        let (output, _) = run_mock_command(
            command_with_config(dir, &config),
            &[Reply::Issued(ORIGINAL), Reply::Export(ORIGINAL)],
        );
        assert!(output.status.success());
        let (output, _) = run_mock_command(
            command_with_config(dir, &config),
            &[Reply::Issued(RENEWED), Reply::Export(RENEWED)],
        );
        assert!(output.status.success());
        let log = String::from_utf8(output.stderr).unwrap();
        let has_level = |level| {
            log.lines()
                .any(|line| line.split_whitespace().nth(1) == Some(level))
        };
        assert_eq!(has_level("DEBUG"), level != "info", "{log}");
        assert_eq!(has_level("TRACE"), level == "trace", "{log}");
        if level == "trace" {
            for file in PEM_FILES {
                for message in [
                    "保存用の一時ファイルを作成しました",
                    "保存先のファイルを入れ替えました",
                    "バックアップ用の一時ファイルを作成しました",
                    "バックアップ先へファイルをコピーしました",
                ] {
                    assert!(
                        log.contains(&format!("TRACE {message} file=\"{file}\"")),
                        "{log}"
                    );
                }
            }
            for message in [
                "保存中の印を作成しました",
                "保存中の印を削除しました",
                "バックアップの世代を切り替えました",
            ] {
                assert!(log.contains(&format!("TRACE {message}")), "{log}");
            }
        }
    }
}

#[test]
fn logging_to_a_trace_file_does_not_expose_export_secrets() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    write_log_config(&dir.join("certpull.toml"), "log_level = 'trace'");
    let mut cmd = command_with_config(dir, Path::new("certpull.toml"));
    cmd.args(["--log", "./certpull.log"]);
    let (output, passphrase) =
        run_mock_command(cmd, &[Reply::Issued(ORIGINAL), Reply::Export(ORIGINAL)]);
    assert!(output.status.success());
    assert!(output.stdout.is_empty() && output.stderr.is_empty());
    let log = fs::read_to_string(dir.join("certpull.log")).unwrap();
    assert!(log.contains("証明書一式を保存しました"));
    assert!(log.contains("TRACE 保存用の一時ファイルを作成しました"));
    assert_no_export_secrets(&log, &passphrase.unwrap(), ORIGINAL);
    for unexpected in [
        "FAKEACCESSKEYFORTESTS",
        "synthetic-credential-for-local-mock-only",
        "-----BEGIN ",
        "-----END ",
    ] {
        assert!(!log.contains(unexpected));
    }
    assert_files(&dir.join("certificates"), ORIGINAL);
}

#[test]
fn trace_records_one_backtrace_at_each_terminal_failure() {
    for level in ["debug", "trace"] {
        for (replies, failure, function, block_write) in [
            (
                &[Reply::DescribeDenied][..],
                "AWS リクエストに失敗しました: DescribeCertificate: アクセスが拒否されました",
                "describe_certificate",
                false,
            ),
            (
                &[Reply::Issued(ORIGINAL), Reply::ExportDenied][..],
                "AWS リクエストに失敗しました",
                "export_request_failure",
                false,
            ),
            (
                &[Reply::Issued(ORIGINAL), Reply::Export(ORIGINAL)][..],
                "証明書ファイルの書き込みに失敗しました",
                "replace",
                true,
            ),
            (
                &[Reply::NotExportable][..],
                "証明書はエクスポートできません",
                "start",
                false,
            ),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let dir = directory.path();
            let config = dir.join("certpull.toml");
            write_log_config(
                &config,
                &format!("log_level = '{level}'\nlog_file = 'failure.log'"),
            );
            let blocked = dir.join("certificates").join("chain.pem");
            let mut command = command_with_config(dir, &config);
            command.env("RUST_BACKTRACE", "0");
            let (output, passphrase) =
                run_mock_command_with_export_hook(command, replies, move || {
                    if block_write {
                        fs::create_dir_all(blocked).unwrap();
                    }
                });
            assert!(!output.status.success());
            assert!(output.stderr.is_empty() && output.stdout.is_empty());
            let log = fs::read_to_string(dir.join("failure.log")).unwrap();
            assert_log_timestamps(&log, None);
            assert!(log.contains(&format!("ERROR error={failure}")), "{log}");
            assert_eq!(
                log.matches("TRACE エラー時の呼び出し履歴").count(),
                usize::from(level == "trace"),
                "{log}"
            );
            let frames: Vec<_> = log
                .lines()
                .filter(|line| line.contains("呼び出し履歴のフレーム"))
                .collect();
            if level == "trace" {
                assert!(frames.iter().all(|line| line.contains("TRACE ")), "{log}");
                assert!(
                    frames.iter().any(|line| stack_frame_names(line, function)),
                    "{log}"
                );
            } else {
                assert!(frames.is_empty(), "{log}");
            }
            for unexpected in [
                "DescribeCertificate is not authorized",
                "ExportCertificate is not authorized",
                "FAKEACCESSKEYFORTESTS",
                "synthetic-credential-for-local-mock-only",
                "-----BEGIN ",
            ] {
                assert!(!log.contains(unexpected));
            }
            if let Some(passphrase) = passphrase {
                assert_no_export_secrets(&log, &passphrase, ORIGINAL);
            }
        }
    }
}

#[cfg(windows)]
#[test]
fn trace_names_abandoned_staging_cleanup_when_a_file_is_locked() {
    use std::os::windows::fs::OpenOptionsExt;

    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let saved = dir.join("certificates");
    fs::create_dir(&saved).unwrap();
    let abandoned = saved.join(".certpull-abcdefghijklmnop");
    fs::write(&abandoned, []).unwrap();
    let _lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&abandoned)
        .unwrap();

    let (output, _) = run_mock_with(dir, &[Reply::Issued(ORIGINAL)], |cmd| {
        cmd.env("CERTPULL_LOG_LEVEL", "trace");
    });
    assert_storage_failure_frame(
        &output,
        "証明書ファイルの書き込みに失敗しました",
        "remove_abandoned_staging",
    );
    assert!(abandoned.is_file());
}

#[cfg(windows)]
#[test]
fn trace_names_current_serial_read_when_the_certificate_is_locked() {
    use std::os::windows::fs::OpenOptionsExt;

    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    assert_export(dir, ORIGINAL);
    let _lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(dir.join("certificates/cert.pem"))
        .unwrap();
    let (output, _) = run_mock_with(dir, &[Reply::Issued(ORIGINAL)], |cmd| {
        cmd.env("CERTPULL_LOG_LEVEL", "trace");
    });
    assert_storage_failure_frame(
        &output,
        "保存済みの証明書の読み取りに失敗しました",
        "read_serial",
    );
}

#[test]
fn trace_names_backup_validation_when_recovery_finds_an_incomplete_generation() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    assert_export(dir, ORIGINAL);
    let previous = dir.join("certificates/.certpull-backup-previous");
    let incomplete = previous.clone();
    let mut command = command(dir);
    command.env("CERTPULL_LOG_LEVEL", "trace");
    let (output, _) = run_mock_command_with_export_hook(
        command,
        &[Reply::Issued(RENEWED), Reply::Export(RENEWED)],
        move || fs::create_dir(incomplete).unwrap(),
    );
    assert_storage_failure_frame(
        &output,
        "証明書のバックアップに失敗しました",
        "validate_generation",
    );
    assert_files(&dir.join("certificates"), ORIGINAL);
    assert!(previous.is_dir());
}

fn assert_storage_failure_frame(output: &std::process::Output, error: &str, function: &str) {
    let log = std::str::from_utf8(&output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1), "{log}");
    assert!(log.contains(&format!("ERROR error={error}")), "{log}");
    assert_eq!(
        log.matches("TRACE エラー時の呼び出し履歴").count(),
        1,
        "{log}"
    );
    assert!(
        log.lines().any(|line| {
            line.contains("TRACE 呼び出し履歴のフレーム") && stack_frame_names(line, function)
        }),
        "missing frame {function}: {log}"
    );
}

fn stack_frame_names(line: &str, function: &str) -> bool {
    line.split_once("frame=")
        .and_then(|(_, frame)| frame.trim().split_once(": "))
        .filter(|(index, _)| index.bytes().all(|byte| byte.is_ascii_digit()))
        .map(|(_, symbol)| {
            let symbol = symbol
                .strip_prefix('<')
                .and_then(|qualified| qualified.rsplit_once(">::").map(|(_, method)| method))
                .unwrap_or(symbol);
            symbol.split('<').next().unwrap_or(symbol)
        })
        .is_some_and(|symbol| symbol.rsplit("::").find(|part| !part.is_empty()) == Some(function))
}

#[test]
fn logging_filters_info_but_keeps_errors_and_uses_the_environment_level() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let config = dir.join("certpull.toml");
    write_log_config(&config, "log_file = './certpull.log'\nlog_level = 'warn'");
    let log = dir.join("certpull.log");
    let (output, _) = run_mock_command(
        command_with_config(dir, &config),
        &[Reply::Issued(ORIGINAL), Reply::Export(ORIGINAL)],
    );
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert!(fs::read(&log).unwrap().is_empty());

    let (output, _) = run_mock_command(
        command_with_config(dir, &config),
        &[Reply::Issued(RENEWED), Reply::ExportDenied],
    );
    assert!(!output.status.success());
    assert!(output.stderr.is_empty());
    let contents = fs::read_to_string(&log).unwrap();
    assert!(contents.contains("ERROR") && contents.contains("AWS リクエストに失敗しました"));

    let mut cmd = command_with_config(dir, &config);
    cmd.env("CERTPULL_LOG_LEVEL", "INFO");
    let (output, _) = run_mock_command(cmd, &[Reply::Issued(ORIGINAL)]);
    assert!(output.status.success());
    assert!(
        fs::read_to_string(&log)
            .unwrap()
            .contains("証明書に変更はありません")
    );
}

#[test]
#[cfg(unix)]
fn non_unicode_filename_environment_values_are_ignored_but_other_values_are_reported() {
    use std::os::unix::ffi::OsStrExt;

    let directory = tempfile::tempdir().unwrap();
    let invalid = std::ffi::OsStr::from_bytes(b"synthetic-value-\xff");
    let (output, _) = run_mock_with(directory.path(), &[Reply::Pending], |cmd| {
        cmd.env("certpull_file_names_privkey", invalid)
            .env("CERTPULL_FILE_NAMES__CERT", invalid);
    });
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(log.contains("PendingValidation"), "{log}");

    let (output, _) = run_mock_with(directory.path(), &[], |cmd| {
        cmd.env("CERTPULL_REGION", invalid);
    });
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(log.contains("CERTPULL_REGION"), "{log}");
    assert!(!log.contains("synthetic-value"), "{log}");
}

#[test]
#[cfg(target_os = "linux")]
fn log_file_write_failure_reports_only_the_sink_error_on_stderr() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let (output, _) = run_mock_with(
        root,
        &[Reply::Issued(ORIGINAL), Reply::Export(ORIGINAL)],
        |cmd| {
            cmd.args(["--log", "/dev/full"]);
        },
    );
    assert_eq!(output.status.code(), Some(1));
    assert_files(&root.join("certificates"), ORIGINAL);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(
        stderr.contains("ログファイルへの書き込みに失敗しました") && stderr.contains("/dev/full"),
        "{stderr}"
    );
    assert!(!stderr.contains("証明書一式を保存しました"), "{stderr}");
}

#[test]
fn logging_startup_failures_use_stderr_and_do_not_contact_acm() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let valid = dir.join("valid.toml");
    let invalid = dir.join("invalid.toml");
    let empty = dir.join("empty.toml");
    write_log_config(&valid, "");
    write_log_config(&invalid, "log_level = 'off'");
    fs::write(&empty, "").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    for (config, args, expected) in [
        (
            &valid,
            &["--log", "missing/run.log"][..],
            "ログファイルを開けませんでした",
        ),
        (
            &valid,
            &["--log", "."][..],
            "ログファイルを開けませんでした",
        ),
        (
            &empty,
            &["--log", "ignored.log"][..],
            "region, certificate_arn, output_dir",
        ),
        (&invalid, &["--log", "ignored.log"][..], "log_level"),
        (&valid, &["--log"][..], "使い方: certpull --config"),
    ] {
        let output = command_with_config(dir, config)
            .env("AWS_ENDPOINT_URL", &endpoint)
            .env("AWS_ENDPOINT_URL_ACM", &endpoint)
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let stderr = std::str::from_utf8(&output.stderr).unwrap();
        assert!(
            stderr.contains("ERROR") && stderr.contains(expected),
            "{stderr}"
        );
        if args.get(1) == Some(&"missing/run.log") {
            assert!(stderr.contains("missing/run.log") && stderr.contains("os error"));
        }
        assert!(matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    }
    for path in ["missing", "ignored.log", "certificates"] {
        assert!(!dir.join(path).exists());
    }
}

// 各行が `YYYY-MM-DDTHH:MM:SS.ffffff` と、`Z` または `±HH:MM` の形式の日時で始まること。
// `expected_suffix` を渡すと、末尾がそれと一致することも確認する。
fn assert_log_timestamps(text: &str, expected_suffix: Option<&str>) {
    const BODY_LEN: usize = "YYYY-MM-DDTHH:MM:SS.ffffff".len();
    let mut lines = 0;
    for line in text.lines().filter(|line| !line.is_empty()) {
        lines += 1;
        let timestamp = line.split_ascii_whitespace().next().unwrap();
        assert!(timestamp.is_ascii() && timestamp.len() > BODY_LEN, "{line}");
        let (body, tail) = timestamp.split_at(BODY_LEN);
        for (index, ch) in body.chars().enumerate() {
            let ok = match index {
                4 | 7 => ch == '-',
                10 => ch == 'T',
                13 | 16 => ch == ':',
                19 => ch == '.',
                _ => ch.is_ascii_digit(),
            };
            assert!(ok, "{line}");
        }
        let bytes = tail.as_bytes();
        let is_offset = bytes.len() == 6
            && matches!(bytes[0], b'+' | b'-')
            && bytes[1..3].iter().all(u8::is_ascii_digit)
            && bytes[3] == b':'
            && bytes[4..].iter().all(u8::is_ascii_digit);
        assert!(tail == "Z" || is_offset, "{line}");
        if let Some(expected) = expected_suffix {
            assert_eq!(tail, expected, "{line}");
        }
    }
    assert!(lines > 0, "no log lines");
}

fn missing_configuration_stderr(directory: &Path, configure: impl FnOnce(&mut Command)) -> String {
    let path = directory.join("empty.toml");
    fs::write(&path, "").unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_certpull"));
    cmd.current_dir(directory).env_clear();
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        cmd.env("SystemRoot", root);
    }
    configure(&mut cmd);
    let output = cmd.arg("--config").arg(path).output().unwrap();
    assert!(!output.status.success());
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn log_file_and_startup_failure_timestamps_are_rfc3339_with_six_fraction_digits() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let mut cmd = command(dir);
    cmd.args(["--log", "./certpull.log"]);
    let (output, _) = run_mock_command(cmd, &[Reply::Pending]);
    assert!(!output.status.success());
    assert!(output.stderr.is_empty());
    let log = fs::read_to_string(dir.join("certpull.log")).unwrap();
    assert!(log.contains("WARN"), "{log}");
    assert_log_timestamps(&log, None);

    let stderr = missing_configuration_stderr(dir, |_| {});
    assert!(stderr.contains("ERROR"), "{stderr}");
    assert_log_timestamps(&stderr, None);
}

// Windows はプロセスの環境変数でタイムゾーンを変えられないため、Unix だけで確認する。
#[cfg(unix)]
#[test]
fn log_timestamps_use_the_local_time_zone_in_the_file_and_on_stderr() {
    assert_log_timestamps_in_time_zone("JST-9", "+09:00");
}

#[cfg(unix)]
#[test]
fn log_timestamps_fall_back_to_utc_when_the_offset_contains_seconds() {
    assert_log_timestamps_in_time_zone("XXX-9:00:30", "Z");
}

#[cfg(unix)]
fn assert_log_timestamps_in_time_zone(time_zone: &str, suffix: &str) {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path();
    let mut cmd = command(dir);
    cmd.env("TZ", time_zone).args(["--log", "./certpull.log"]);
    let (output, _) = run_mock_command(cmd, &[Reply::Pending]);
    assert!(!output.status.success());
    assert!(output.stderr.is_empty());
    let log = fs::read_to_string(dir.join("certpull.log")).unwrap();
    assert_log_timestamps(&log, Some(suffix));

    let (output, _) = run_mock_with(dir, &[Reply::Pending], |cmd| {
        cmd.env("TZ", time_zone);
    });
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("WARN"), "{stderr}");
    assert_log_timestamps(&stderr, Some(suffix));

    let stderr = missing_configuration_stderr(dir, |cmd| {
        cmd.env("TZ", time_zone);
    });
    assert!(stderr.contains("ERROR"), "{stderr}");
    assert_log_timestamps(&stderr, Some(suffix));
}

fn enable_restart(cmd: &mut Command, binary: &Path) {
    cmd.env("CERTPULL_WEB_SERVER__KIND", "nginx")
        .env("CERTPULL_WEB_SERVER__SERVICE", "test-nginx")
        .env("CERTPULL_WEB_SERVER__BINARY", binary);
}

#[test]
fn invalid_service_settings_fail_before_contacting_acm_or_writing() {
    let directory = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let mut cmd = command(directory.path());
    enable_restart(&mut cmd, &directory.path().join("unused.exe"));
    let output = cmd
        .env("CERTPULL_WEB_SERVER__SERVICE", "-invalid")
        .env("AWS_ENDPOINT_URL", &endpoint)
        .env("AWS_ENDPOINT_URL_ACM", &endpoint)
        .output()
        .unwrap();
    assert_ne!(output.status.code(), Some(0));
    let log = std::str::from_utf8(&output.stderr).unwrap();
    assert!(log.contains("web_server.service"), "{log}");
    assert!(matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    assert!(!directory.path().join("certificates").exists());
}

#[cfg(windows)]
#[test]
fn relative_web_server_binary_is_a_configuration_error() {
    let directory = tempfile::tempdir().unwrap();
    let (output, _) = run_mock_with(directory.path(), &[], |cmd| {
        enable_restart(cmd, Path::new("nginx.exe"))
    });
    let log = std::str::from_utf8(&output.stderr).unwrap();
    assert!(!output.status.success());
    assert!(
        log.contains("web_server.binary") && log.contains("絶対パス"),
        "{log}"
    );
    assert!(!directory.path().join("certificates").exists());
}

#[test]
fn failed_config_check_keeps_saved_files_and_unchanged_run_does_not_retry() {
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("certificates");
    let binary = directory.path().join("nonexistent-nginx.exe");
    let (output, _) = run_mock_with(
        directory.path(),
        &[Reply::Issued(ORIGINAL), Reply::Export(ORIGINAL)],
        |cmd| {
            enable_restart(cmd, &binary);
            cmd.env("CERTPULL_LOG_LEVEL", "debug")
                .env("CERTPULL_WEB_SERVER__ACTION", "restart");
        },
    );
    let log = std::str::from_utf8(&output.stderr).unwrap();
    assert!(!output.status.success());
    assert!(log.contains("設定検証に失敗しました: test-nginx"), "{log}");
    assert!(
        log.lines().any(|line| {
            line.contains("DEBUG 有効な設定") && line.contains("web_server_enabled=true")
        }),
        "{log}"
    );
    assert!(
        log.contains(&format!(
            "DEBUG 有効な Web サーバー設定 kind=Nginx service=test-nginx action=restart binary={binary:?}"
        )),
        "{log}"
    );
    assert_files(&saved, ORIGINAL);
    assert_layout(&saved, false);
    let before = snapshot_saved_files(&saved);

    let (output, passphrase) = run_mock_with(directory.path(), &[Reply::Issued(ORIGINAL)], |cmd| {
        enable_restart(cmd, &binary)
    });
    let log = std::str::from_utf8(&output.stderr).unwrap();
    assert!(output.status.success(), "{log}");
    assert!(log.contains("証明書に変更はありません"));
    assert!(passphrase.is_none());
    assert_saved_files_unchanged(&saved, before);
    assert_layout(&saved, false);
}

#[test]
fn save_failure_does_not_run_the_config_check() {
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("certificates");
    assert_export(directory.path(), ORIGINAL);
    let staging = saved.join(".certpull-backup-staging");
    fs::write(staging, b"not a directory").unwrap();
    let (output, _) = run_mock_with(
        directory.path(),
        &[Reply::Issued(RENEWED), Reply::Export(RENEWED)],
        |cmd| enable_restart(cmd, &directory.path().join("nonexistent-nginx.exe")),
    );
    let log = std::str::from_utf8(&output.stderr).unwrap();
    assert!(!output.status.success());
    assert!(log.contains("証明書のバックアップに失敗しました"), "{log}");
    assert!(!log.contains("設定検証"));
    assert_files(&saved, ORIGINAL);
}

#[cfg(unix)]
mod linux_restart {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn script(path: &Path, body: &str) {
        fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn fixture(dir: &Path) {
        const VALIDATOR: &str = r#"
for name in cert chain fullchain privkey; do
    test -s "certificates/$name.pem" || exit 42
done
printf 'check %s %s\n' "${0##*/}" "$*" >> calls
printf 'synthetic-child-stdout\n'
printf 'synthetic-child-stderr\n' >&2
exit "${CHECK_STATUS:-0}"
"#;
        script(&dir.join("nginx"), VALIDATOR);
        script(&dir.join("apachectl"), VALIDATOR);
        script(&dir.join("custom nginx"), VALIDATOR);
        script(
            &dir.join("systemctl"),
            r#"
test "$#" -eq 3 && test "$2" = "--" || exit 43
printf 'apply %s %s\n' "$1" "$3" >> calls
exit "${SERVICE_STATUS:-0}"
"#,
        );
    }

    fn enable(cmd: &mut Command, directory: &Path, kind: &str) {
        cmd.env("PATH", directory)
            .env("CERTPULL_WEB_SERVER__KIND", kind)
            .env("CERTPULL_WEB_SERVER__SERVICE", "web@prod.service");
    }

    #[test]
    fn signaled_config_check_reports_why_it_has_no_exit_code() {
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path();
        fixture(dir);
        script(
            &dir.join("nginx"),
            "printf 'check\\n' >> calls; kill -TERM \"$$\"",
        );
        let (output, _) = run_mock_with(
            dir,
            &[Reply::Issued(ORIGINAL), Reply::Export(ORIGINAL)],
            |cmd| enable(cmd, dir, "nginx"),
        );
        let log = std::str::from_utf8(&output.stderr).unwrap();
        assert!(!output.status.success());
        assert!(
            log.contains("設定検証に失敗しました: web@prod.service"),
            "{log}"
        );
        assert!(log.contains("シグナルにより終了"), "{log}");
        assert_eq!(fs::read_to_string(dir.join("calls")).unwrap(), "check\n");
        assert_files(&dir.join("certificates"), ORIGINAL);
    }

    #[test]
    fn fresh_certificate_is_checked_before_reload_or_restart() {
        for (kind, check, arg, action, custom) in [
            ("nginx", "nginx", "-t", "reload", false),
            ("apache", "apachectl", "configtest", "restart", false),
            ("nginx", "custom nginx", "-t", "reload", true),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let dir = directory.path();
            fixture(dir);
            let (output, _) = run_mock_with(
                dir,
                &[Reply::Issued(ORIGINAL), Reply::Export(ORIGINAL)],
                |cmd| {
                    enable(cmd, dir, kind);
                    if action == "restart" {
                        cmd.env("CERTPULL_WEB_SERVER__ACTION", action);
                    }
                    if custom {
                        cmd.env("CERTPULL_WEB_SERVER__BINARY", dir.join(check));
                    }
                },
            );
            let log = std::str::from_utf8(&output.stderr).unwrap();
            assert!(output.status.success(), "{log}");
            assert!(
                log.contains("Web サーバーのサービス操作が完了しました"),
                "{log}"
            );
            assert!(
                log.contains("web@prod.service") && log.contains(action),
                "{log}"
            );
            assert!(!log.contains("synthetic-child"));
            assert!(output.stdout.is_empty());
            assert_eq!(
                fs::read_to_string(dir.join("calls")).unwrap(),
                format!("check {check} {arg}\napply {action} web@prod.service\n")
            );
            assert_files(&dir.join("certificates"), ORIGINAL);
        }
    }

    #[test]
    fn failed_check_or_service_operation_is_not_retried_for_the_same_serial() {
        for (var, expected_order, expected_log) in [
            ("CHECK_STATUS", "check nginx -t\n", "設定検証に失敗しました"),
            (
                "SERVICE_STATUS",
                "check nginx -t\napply reload web@prod.service\n",
                "reload に失敗しました",
            ),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let dir = directory.path();
            let saved = dir.join("certificates");
            fixture(dir);
            let (output, _) = run_mock_with(
                dir,
                &[Reply::Issued(ORIGINAL), Reply::Export(ORIGINAL)],
                |cmd| {
                    enable(cmd, dir, "nginx");
                    cmd.env(var, "17");
                },
            );
            let log = std::str::from_utf8(&output.stderr).unwrap();
            assert!(!output.status.success());
            assert!(
                log.contains(expected_log)
                    && log.contains("web@prod.service")
                    && log.contains("終了コード 17"),
                "{log}"
            );
            assert!(!log.contains("synthetic-child"));
            assert!(output.stdout.is_empty());
            assert_eq!(
                fs::read_to_string(dir.join("calls")).unwrap(),
                expected_order
            );
            assert_files(&saved, ORIGINAL);
            let before = snapshot_saved_files(&saved);

            let (output, passphrase) = run_mock_with(dir, &[Reply::Issued(ORIGINAL)], |cmd| {
                enable(cmd, dir, "nginx")
            });
            assert!(output.status.success());
            assert!(passphrase.is_none());
            assert_saved_files_unchanged(&saved, before);
            assert_eq!(
                fs::read_to_string(dir.join("calls")).unwrap(),
                expected_order
            );
        }
    }
}
