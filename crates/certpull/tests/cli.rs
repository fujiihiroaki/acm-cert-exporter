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
        .arg(example);
    #[cfg(windows)]
    if let Some(root) = std::env::var_os("SystemRoot") {
        cmd.env("SystemRoot", root);
    }
    cmd
}

#[derive(Clone, Copy)]
enum Reply {
    Issued(Generation),
    Pending,
    Export(Generation),
    ExportDenied,
}

fn run_mock(directory: &Path, replies: &[Reply]) -> (Output, Option<Zeroizing<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let replies = replies.to_vec();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut exported_passphrase = None;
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
                Reply::ExportDenied => "403 Forbidden",
                _ => "200 OK",
            };
            let response = match reply {
                Reply::Issued(generation) => {
                    assert_eq!(target, "CertificateManager.DescribeCertificate");
                    json!({"Certificate": {"Serial": generation.serial, "Status": "ISSUED", "Type": "AMAZON_ISSUED", "Options": {"Export": "ENABLED"}}})
                }
                Reply::Pending => {
                    assert_eq!(target, "CertificateManager.DescribeCertificate");
                    json!({"Certificate": {"Status": "PENDING_VALIDATION", "Type": "AMAZON_ISSUED", "Options": {"Export": "ENABLED"}}})
                }
                Reply::Export(generation) => {
                    assert_eq!(target, "CertificateManager.ExportCertificate");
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
    let output = command(directory)
        .env("AWS_ENDPOINT_URL", &endpoint)
        .env("AWS_ENDPOINT_URL_ACM", &endpoint)
        .output()
        .unwrap();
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

fn synthetic_key(key_byte: u8) -> Vec<u8> {
    // テスト専用の合成 PKCS#8 DER。
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend([key_byte; 32]);
    der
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
    assert!(!log.contains(std::str::from_utf8(&passphrase).unwrap()));
    assert!(!log.contains(&STANDARD.encode(&*passphrase)));
    assert!(!log.contains("PRIVATE KEY"));

    assert_files(&directory.join("certificates"), generation);
}

fn assert_files(saved: &Path, generation: Generation) {
    assert_eq!(
        fs::read(saved.join("cert.pem")).unwrap(),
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
        // バックアップ後の状態を作り、ディレクトリで fullchain.pem の置換を妨げる。
        fs::create_dir(&backup).unwrap();
        for name in PEM_FILES {
            fs::copy(saved.join(name), backup.join(name)).unwrap();
        }
        let path = saved.join("fullchain.pem");
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        path
    };
    let (output, _) = run_mock(
        directory.path(),
        &[Reply::Issued(RENEWED), Reply::Export(RENEWED)],
    );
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
    assert_layout(&saved, true);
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
fn renewal_rejects_an_invalid_pem_path_even_when_another_pem_is_missing() {
    let directory = tempfile::tempdir().unwrap();
    let saved = directory.path().join("certificates");
    assert_export(directory.path(), ORIGINAL);
    fs::remove_file(saved.join("chain.pem")).unwrap();
    fs::remove_file(saved.join("fullchain.pem")).unwrap();
    fs::create_dir(saved.join("fullchain.pem")).unwrap();

    let (output, _) = run_mock(
        directory.path(),
        &[Reply::Issued(RENEWED), Reply::Export(RENEWED)],
    );
    assert!(!output.status.success());
    let log = std::str::from_utf8(&output.stderr).unwrap();
    assert!(log.contains("証明書のバックアップに失敗しました"));
    assert!(!saved.join("chain.pem").exists());
    assert!(!saved.join("backup").exists());
    assert_eq!(
        fs::read(saved.join("cert.pem")).unwrap(),
        ORIGINAL.leaf.as_bytes()
    );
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
    fs::create_dir(&saved).unwrap();
    fs::write(saved.join("cert.pem"), ORIGINAL.leaf).unwrap();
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
    assert_eq!(saved.read_dir().unwrap().count(), 1);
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
