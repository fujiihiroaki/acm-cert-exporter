use std::{
    fs::{self, Metadata},
    io::{self, Write},
    path::{Path, PathBuf},
};

use certpull_core::{
    CertificateStore, ExportError, ExportedCertificate, FileKind, FileNames, StorageOperations,
    certificate_serial, save_certificate,
};
use pkcs8::der::pem::Decoder;
use rustls::{
    crypto::aws_lc_rs::sign::any_supported_type,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    sign::CertifiedKey,
};
use tempfile::{Builder, NamedTempFile, TempPath};
use zeroize::Zeroizing;

use crate::diagnostics::trace_failure;

#[path = "store/backup.rs"]
mod backup;

#[cfg(unix)]
#[path = "store/unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "store/windows.rs"]
mod platform;

const IN_PROGRESS: &str = ".certpull-save-in-progress";
const STAGING_RANDOM_LEN: usize = 16;
#[cfg(test)]
const LEAF_NAME: &str = FileKind::Certificate.name();
#[cfg(test)]
const KEY_NAME: &str = FileKind::PrivateKey.name();

pub struct FileStore {
    directory: PathBuf,
    names: FileNames,
    #[cfg(windows)]
    server_sid: Option<String>,
}

impl FileStore {
    pub fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            names: FileNames::default(),
            #[cfg(windows)]
            server_sid: None,
        }
    }

    /// 証明書や保存先を操作する前に、Windows のアカウントを解決する。
    #[cfg(windows)]
    pub fn with_validated_server_account(mut self, account: Option<&str>) -> io::Result<Self> {
        self.server_sid = account.map(platform::account_sid).transpose()?;
        Ok(self)
    }

    pub fn with_file_names(mut self, names: FileNames) -> Self {
        self.names = names;
        self
    }
}

impl FileStore {
    async fn check_serial(
        &self,
        #[cfg(windows)] remote: Option<String>,
    ) -> Result<Option<String>, ExportError> {
        let directory = self.directory.clone();
        let names = self.names.clone();
        #[cfg(windows)]
        let server_sid = self.server_sid.clone();
        tokio::task::spawn_blocking(move || {
            let interrupted = interrupted(&directory)
                .inspect_err(trace_failure)
                .map_err(ExportError::ReadCurrent)?;
            remove_abandoned_staging(&directory).map_err(ExportError::Write)?;
            let mut complete = true;
            for kind in FileKind::ALL {
                complete &= regular_file_present(&directory.join(kind.file_name(&names)), || {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "保存済みの PEM の種類が不正です",
                    )
                })
                .inspect_err(trace_failure)
                .map_err(ExportError::ReadCurrent)?;
            }
            let serial = if interrupted || !complete {
                Ok(None)
            } else {
                read_serial(&directory, &names)
            };
            #[cfg(windows)]
            {
                let sid = server_sid.as_deref();
                let active = match &serial {
                    Ok(Some(_)) => reconcile_key_acl(
                        &directory,
                        &directory.join(FileKind::PrivateKey.file_name(&names)),
                        sid,
                        "active",
                        false,
                    ),
                    _ => Ok(()),
                };
                let updating = match &serial {
                    Ok(None) => true,
                    Ok(Some(local)) => remote
                        .as_deref()
                        .is_some_and(|s| !certpull_core::same_serial(local, s)),
                    Err(_) => false,
                };
                // 一方の失敗で他方の権限取り消しを妨げない。
                let backup = reconcile_backup_key_acl(
                    &directory,
                    sid,
                    updating && active.is_ok(),
                    serial.is_ok() && !updating && active.is_ok(),
                );
                active?;
                if serial.is_ok() && !updating {
                    backup?;
                }
            }
            serial
        })
        .await
        .inspect_err(trace_failure)
        .map_err(|error| ExportError::ReadCurrent(io::Error::other(error)))?
    }
}

impl CertificateStore for FileStore {
    async fn current_serial(&self) -> Result<Option<String>, ExportError> {
        self.check_serial(
            #[cfg(windows)]
            None,
        )
        .await
    }

    async fn current_serial_for(&self, remote: &str) -> Result<Option<String>, ExportError> {
        let serial = self
            .check_serial(
                #[cfg(windows)]
                Some(remote.to_owned()),
            )
            .await?;
        let update_required = !serial
            .as_deref()
            .is_some_and(|local| certpull_core::same_serial(local, remote));
        tracing::debug!(update_required, "証明書の更新要否を判定しました");
        Ok(serial)
    }

    async fn write_all(&self, cert: ExportedCertificate) -> Result<(), ExportError> {
        let directory = self.directory.clone();
        let names = self.names.clone();
        #[cfg(windows)]
        let server_sid = self.server_sid.clone();
        tracing::debug!("証明書一式の保存を開始します");
        tokio::task::spawn_blocking(move || {
            #[cfg(windows)]
            let create_key = |path: &Path| platform::private_file(path, server_sid.as_deref());
            #[cfg(unix)]
            let create_key = platform::private_file;
            save(&directory, &names, cert, create_key)
        })
        .await
        .inspect_err(trace_failure)
        .map_err(|error| ExportError::Write(io::Error::other(error)))??;
        tracing::debug!("証明書一式の保存が完了しました");
        Ok(())
    }
}

#[inline(never)]
fn read_serial(directory: &Path, names: &FileNames) -> Result<Option<String>, ExportError> {
    let pem = fs::read(directory.join(FileKind::Certificate.file_name(names)))
        .inspect_err(trace_failure)
        .map_err(ExportError::ReadCurrent)?;
    if generation_matches(directory, names, &pem).map_err(ExportError::ReadCurrent)? {
        Ok(Some(certificate_serial(&pem).inspect_err(trace_failure)?))
    } else {
        Ok(None)
    }
}

#[cfg(windows)]
fn log_key_error(key_role: &str, operation: &str, error: &io::Error, continuing: bool) {
    let os_error_code = error.raw_os_error();
    let error_kind = error.kind();
    if continuing {
        tracing::warn!(
            key_role,
            operation,
            os_error_code,
            ?error_kind,
            "バックアップの ACL 処理に失敗しましたが、証明書の再取得を続けます"
        );
    } else {
        trace_failure(error);
        tracing::error!(
            key_role,
            operation,
            os_error_code,
            ?error_kind,
            "秘密鍵の確認または ACL 処理に失敗しました"
        );
    }
}

#[cfg(windows)]
fn reconcile_backup_key_acl(
    directory: &Path,
    server_sid: Option<&str>,
    updating: bool,
    terminal: bool,
) -> Result<(), ExportError> {
    // 更新を続ける場合や、別のエラーを返す場合は、ここで履歴を消費しない。
    let on_error: fn(&io::Error) = if terminal { trace_failure } else { |_| {} };
    let key = backup::key_for_acl_reconciliation(directory, on_error).map_err(|error| {
        log_key_error("backup", "recover_or_validate", &error, updating);
        ExportError::Backup(error)
    })?;
    let acl = key.map_or(Ok(()), |path| {
        reconcile_key_acl(directory, &path, server_sid, "backup", updating)
    });
    let cleanup = backup::cleanup_after_acl(directory, if acl.is_ok() { on_error } else { |_| {} })
        .map_err(|error| {
            log_key_error("backup", "cleanup", &error, updating);
            ExportError::Backup(error)
        });
    acl.and(cleanup)
}

#[cfg(windows)]
fn reconcile_key_acl(
    directory: &Path,
    key: &Path,
    server_sid: Option<&str>,
    key_role: &'static str,
    updating: bool,
) -> Result<(), ExportError> {
    let updated = platform::reconcile_key_acl(directory, key, server_sid).map_err(|error| {
        log_key_error(key_role, "acl", &error, updating);
        ExportError::Permission(error)
    })?;
    if updated {
        if key_role == "active" {
            tracing::info!("現行の秘密鍵の ACL を更新しました");
        } else {
            tracing::info!("バックアップの秘密鍵の ACL を更新しました");
        }
    }
    Ok(())
}

#[inline(never)]
fn generation_matches(directory: &Path, names: &FileNames, leaf: &[u8]) -> io::Result<bool> {
    let chain =
        fs::read(directory.join(FileKind::Chain.file_name(names))).inspect_err(trace_failure)?;
    let fullchain = fs::read(directory.join(FileKind::Fullchain.file_name(names)))
        .inspect_err(trace_failure)?;
    if fullchain.strip_prefix(leaf) != Some(chain.as_slice()) {
        return Ok(false);
    }
    let Ok(cert) = CertificateDer::from_pem_slice(leaf) else {
        return Ok(false);
    };
    let path = directory.join(FileKind::PrivateKey.file_name(names));
    #[cfg(windows)]
    let key_pem = platform::read_active_key(&path).inspect_err(|error| {
        log_key_error("active", "read", error, false);
    })?;
    #[cfg(unix)]
    let key_pem = Zeroizing::new(fs::read(path).inspect_err(trace_failure)?);
    let Ok(mut decoder) = Decoder::new_detect_wrap(key_pem.trim_ascii()) else {
        return Ok(false);
    };
    // デコード途中で失敗した場合も、書き込み先を消去する。
    let mut key_der = Zeroizing::new(vec![0; decoder.remaining_len()]);
    let Ok(der) = decoder.decode(&mut key_der) else {
        return Ok(false);
    };
    if !decoder.is_finished() {
        return Ok(false);
    }
    let key = match decoder.type_label() {
        "RSA PRIVATE KEY" => PrivateKeyDer::Pkcs1(der.into()),
        "EC PRIVATE KEY" => PrivateKeyDer::Sec1(der.into()),
        "PRIVATE KEY" => PrivateKeyDer::Pkcs8(der.into()),
        _ => return Ok(false),
    };
    let Ok(signing_key) = any_supported_type(&key) else {
        return Ok(false);
    };
    Ok(CertifiedKey::new(vec![cert], signing_key)
        .keys_match()
        .is_ok())
}

fn staging() -> Builder<'static, 'static> {
    let mut builder = Builder::new();
    builder
        .prefix(FileNames::INTERNAL_PREFIX)
        .rand_bytes(STAGING_RANDOM_LEN);
    builder
}

#[inline(never)]
fn remove_abandoned_staging(directory: &Path) -> io::Result<()> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            trace_failure(&error);
            return Err(error);
        }
    };
    for entry in entries {
        let entry = entry.inspect_err(trace_failure)?;
        let name = entry.file_name();
        let Some(random) = name
            .to_str()
            .and_then(|name| name.strip_prefix(FileNames::INTERNAL_PREFIX))
        else {
            continue;
        };
        if random.len() != STAGING_RANDOM_LEN
            || !random.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            continue;
        }
        match entry.metadata() {
            Ok(entry) if entry.is_file() && !platform::is_link(&entry) => {}
            Ok(_) => continue,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => {
                trace_failure(&error);
                return Err(error);
            }
        }
        match platform::remove_file(&entry.path()) {
            Ok(()) => tracing::trace!(file = ?name, "残った作業ファイルを削除しました"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                trace_failure(&error);
                return Err(error);
            }
        }
    }
    Ok(())
}

fn save(
    directory: &Path,
    names: &FileNames,
    cert: ExportedCertificate,
    create_key: impl Fn(&Path) -> io::Result<NamedTempFile>,
) -> Result<(), ExportError> {
    save_certificate(
        &FileOperations {
            directory,
            names,
            platform: NativePlatform(create_key),
        },
        cert,
    )
}

trait FilePlatform {
    fn private_file(&self, directory: &Path) -> io::Result<NamedTempFile>;
    fn persist(&self, temp: TempPath, target: &Path) -> io::Result<()>;
    fn remove_retired_backup(&self, path: &Path) -> io::Result<()>;
}

struct NativePlatform<F>(F);

impl<F: Fn(&Path) -> io::Result<NamedTempFile>> FilePlatform for NativePlatform<F> {
    fn private_file(&self, directory: &Path) -> io::Result<NamedTempFile> {
        (self.0)(directory)
    }

    fn persist(&self, temp: TempPath, target: &Path) -> io::Result<()> {
        platform::persist(temp, target)
    }

    fn remove_retired_backup(&self, path: &Path) -> io::Result<()> {
        platform::remove_backup_dir(path)
    }
}

struct FileOperations<'a, P> {
    directory: &'a Path,
    names: &'a FileNames,
    platform: P,
}

impl<P: FilePlatform> StorageOperations for FileOperations<'_, P> {
    type Staged = TempPath;

    fn prepare(&self) -> Result<(), ExportError> {
        fs::create_dir_all(self.directory)
            .inspect_err(trace_failure)
            .map_err(ExportError::Write)
    }

    fn backup_serials(&self) -> Result<Option<(String, Option<String>)>, ExportError> {
        backup::prepare(self.directory, self.names).map_err(ExportError::Backup)
    }

    fn backup(&self) -> Result<(), ExportError> {
        backup::create(self.directory, self.names, &self.platform).map_err(ExportError::Backup)
    }

    fn stage(&self, kind: FileKind, bytes: &[u8]) -> Result<TempPath, ExportError> {
        let file = if kind == FileKind::PrivateKey {
            self.platform
                .private_file(self.directory)
                .inspect_err(trace_failure)
                .map_err(ExportError::Permission)?
        } else {
            platform::public_file(self.directory)
                .inspect_err(trace_failure)
                .map_err(ExportError::Write)?
        };
        tracing::trace!(
            file = kind.file_name(self.names),
            "保存用の一時ファイルを作成しました"
        );
        stage(file, bytes)
    }

    // 最適化したバイナリの呼び出し履歴にも、失敗したファイル操作の名前を残す。
    #[inline(never)]
    fn replace(&self, kind: FileKind, temp: TempPath) -> Result<(), ExportError> {
        self.platform
            .persist(temp, &self.directory.join(kind.file_name(self.names)))
            .inspect_err(trace_failure)
            .map_err(ExportError::Write)?;
        tracing::trace!(
            file = kind.file_name(self.names),
            "保存先のファイルを入れ替えました"
        );
        Ok(())
    }

    fn begin_replace(&self) -> Result<(), ExportError> {
        if !interrupted(self.directory)
            .inspect_err(trace_failure)
            .map_err(ExportError::Write)?
        {
            fs::File::create_new(self.directory.join(IN_PROGRESS))
                .and_then(|file| file.sync_all())
                .inspect_err(trace_failure)
                .map_err(ExportError::Write)?;
            tracing::trace!("保存中の印を作成しました");
        }
        Ok(())
    }

    fn finish_replace(&self) -> Result<(), ExportError> {
        platform::remove_file(&self.directory.join(IN_PROGRESS))
            .inspect_err(trace_failure)
            .map_err(ExportError::Write)?;
        tracing::trace!("保存中の印を削除しました");
        Ok(())
    }
}

fn interrupted(directory: &Path) -> io::Result<bool> {
    regular_file_present(&directory.join(IN_PROGRESS), || {
        io::Error::new(io::ErrorKind::InvalidData, "保存中の印が不正です")
    })
}

fn regular_file_present(path: &Path, invalid_path: fn() -> io::Error) -> io::Result<bool> {
    match metadata(path, invalid_path)? {
        Some(entry) if entry.is_file() => Ok(true),
        Some(_) => Err(invalid_path()),
        None => Ok(false),
    }
}

fn metadata(path: &Path, invalid_path: fn() -> io::Error) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(entry) if platform::is_link(&entry) => Err(invalid_path()),
        Ok(entry) => Ok(Some(entry)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

#[inline(never)]
fn stage(mut file: NamedTempFile, bytes: &[u8]) -> Result<TempPath, ExportError> {
    file.write_all(bytes)
        .inspect_err(trace_failure)
        .map_err(ExportError::Write)?;
    file.as_file()
        .sync_all()
        .inspect_err(trace_failure)
        .map_err(ExportError::Write)?;
    Ok(file.into_temp_path())
}

#[cfg(test)]
#[path = "../tests/fixtures/key.rs"]
mod test_key;

#[cfg(test)]
mod tests {
    use super::*;
    use certpull_core::SecretPem;
    use pkcs8::{LineEnding, der::SecretDocument};
    const CHAIN_NAME: &str = FileKind::Chain.name();
    const FULLCHAIN_NAME: &str = FileKind::Fullchain.name();

    pub(super) fn sample() -> ExportedCertificate {
        ExportedCertificate {
            certificate: include_str!("../tests/fixtures/renewed.pem").into(),
            chain: "new chain\n".into(),
            private_key: SecretPem::new(key_pem(0x22)),
        }
    }

    const OLD_LEAF: &str = include_str!("../tests/fixtures/leaf.pem");

    const OLD_FULLCHAIN: &str = concat!(include_str!("../tests/fixtures/leaf.pem"), "old chain\n");

    fn key_pem(seed: u8) -> Zeroizing<String> {
        let der = Zeroizing::new(test_key::synthetic_key(seed));
        SecretDocument::try_from(der.as_slice())
            .unwrap()
            .to_pem("PRIVATE KEY", LineEnding::LF)
            .unwrap()
    }

    fn old_files(key: &str) -> [(&str, &str); 4] {
        [
            (LEAF_NAME, OLD_LEAF),
            (CHAIN_NAME, "old chain\n"),
            (FULLCHAIN_NAME, OLD_FULLCHAIN),
            (KEY_NAME, key),
        ]
    }

    pub(super) fn existing_generation(path: &Path) {
        for (name, bytes) in old_files(&key_pem(0x11)) {
            fs::write(path.join(name), bytes).unwrap();
        }
    }

    fn store(directory: &Path) -> FileStore {
        FileStore::new(directory.into())
    }

    #[tokio::test]
    async fn writes_all_four_files_and_removes_staging_paths() {
        let directory = tempfile::tempdir().unwrap();
        let store = store(directory.path());
        assert_eq!(store.current_serial().await.unwrap(), None);
        store.write_all(sample()).await.unwrap();
        for (name, bytes) in [
            (LEAF_NAME, include_str!("../tests/fixtures/renewed.pem")),
            ("chain.pem", "new chain\n"),
            (
                "fullchain.pem",
                concat!(include_str!("../tests/fixtures/renewed.pem"), "new chain\n"),
            ),
            ("privkey.pem", &key_pem(0x22)),
        ] {
            let saved = fs::read(directory.path().join(name)).unwrap();
            assert!(saved == bytes.as_bytes(), "{name}");
        }
        assert_eq!(directory.path().read_dir().unwrap().count(), 4);
    }

    #[tokio::test]
    async fn first_save_leaves_an_unrelated_backup_directory_untouched() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        let backup = path.join("backup");
        fs::create_dir(&backup).unwrap();
        fs::write(backup.join("unrelated"), b"keep").unwrap();

        store(path).write_all(sample()).await.unwrap();

        assert_eq!(fs::read(backup.join("unrelated")).unwrap(), b"keep");
        assert_eq!(backup.read_dir().unwrap().count(), 1);
        assert_eq!(
            fs::read_to_string(path.join(LEAF_NAME)).unwrap(),
            sample().certificate
        );
    }

    #[tokio::test]
    async fn saving_under_a_new_leaf_name_leaves_an_unrelated_backup_file_untouched() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        existing_generation(path);
        let backup = path.join("backup");
        fs::write(&backup, b"keep").unwrap();
        let names = FileNames::new(Some("server.crt".into()), None, None, None).unwrap();

        store(path)
            .with_file_names(names)
            .write_all(sample())
            .await
            .unwrap();

        assert_eq!(fs::read(&backup).unwrap(), b"keep");
        assert_eq!(fs::read_to_string(path.join(LEAF_NAME)).unwrap(), OLD_LEAF);
        assert_eq!(
            fs::read_to_string(path.join("server.crt")).unwrap(),
            sample().certificate
        );
    }

    #[tokio::test]
    async fn retry_after_interrupted_save_with_mixed_files_leaves_an_unused_backup_untouched() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        existing_generation(path);
        let backup = path.join("backup");
        fs::write(&backup, b"keep").unwrap();
        fs::write(path.join(IN_PROGRESS), b"").unwrap();
        fs::write(path.join(CHAIN_NAME), b"new chain\n").unwrap();

        store(path).write_all(sample()).await.unwrap();

        assert_eq!(fs::read(&backup).unwrap(), b"keep");
        assert_eq!(
            fs::read_to_string(path.join(LEAF_NAME)).unwrap(),
            sample().certificate
        );
        assert!(!path.join(IN_PROGRESS).exists());
    }

    #[tokio::test]
    async fn backs_up_the_existing_files_before_replacing_them() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        existing_generation(path);
        store(path).write_all(sample()).await.unwrap();
        let backup = path.join("backup");
        for (name, bytes) in old_files(&key_pem(0x11)) {
            assert!(
                fs::read(backup.join(name)).unwrap() == bytes.as_bytes(),
                "{name}"
            );
        }
        assert_eq!(path.read_dir().unwrap().count(), 5);
        assert_eq!(backup.read_dir().unwrap().count(), 4);
    }

    #[test]
    fn retired_backup_cleanup_failure_warns_and_still_replaces_current_pems() {
        struct CleanupFails;

        impl FilePlatform for CleanupFails {
            fn private_file(&self, directory: &Path) -> io::Result<NamedTempFile> {
                #[cfg(windows)]
                return platform::private_file(directory, None);
                #[cfg(unix)]
                return platform::private_file(directory);
            }

            fn persist(&self, temp: TempPath, target: &Path) -> io::Result<()> {
                platform::persist(temp, target)
            }

            fn remove_retired_backup(&self, path: &Path) -> io::Result<()> {
                assert!(path.ends_with(".certpull-backup-previous"));
                Err(io::ErrorKind::PermissionDenied.into())
            }
        }

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        let names = FileNames::default();
        let backup = path.join("backup");
        existing_generation(path);
        fs::create_dir(&backup).unwrap();
        fs::write(backup.join(LEAF_NAME), &sample().certificate).unwrap();
        for name in [CHAIN_NAME, FULLCHAIN_NAME, KEY_NAME] {
            fs::write(backup.join(name), b"retired").unwrap();
        }
        let log = path.join("run.log");
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(fs::File::create(&log).unwrap())
            .finish();
        let cert = sample();
        let fullchain = cert.fullchain();
        let expected = [
            (LEAF_NAME, cert.certificate.as_bytes()),
            (CHAIN_NAME, cert.chain.as_bytes()),
            (FULLCHAIN_NAME, fullchain.as_bytes()),
            (KEY_NAME, cert.private_key.expose_bytes()),
        ];
        tracing::subscriber::with_default(subscriber, || {
            save_certificate(
                &FileOperations {
                    directory: path,
                    names: &names,
                    platform: CleanupFails,
                },
                sample(),
            )
            .unwrap();
        });

        let log = fs::read_to_string(log).unwrap();
        assert!(log.lines().any(|line| {
            line.contains("WARN") && line.contains("退避した旧バックアップを削除できませんでした")
        }));
        for (name, bytes) in expected {
            assert!(fs::read(path.join(name)).unwrap() == bytes, "{name}");
        }
        for (name, bytes) in old_files(&key_pem(0x11)) {
            assert!(
                fs::read(backup.join(name)).unwrap() == bytes.as_bytes(),
                "{name}"
            );
        }
        assert!(path.join(".certpull-backup-previous").is_dir());
        assert!(!path.join(IN_PROGRESS).exists());
    }

    #[tokio::test]
    async fn invalid_backup_layout_does_not_replace_existing_files() {
        for (layout, extra_file) in [
            ("chain.pem\nfullchain.pem\nprivkey.pem\n", false),
            (
                "chain.pem\nfullchain.pem\nprivkey.pem\ncert.pem\nextra\n",
                false,
            ),
            (
                "../chain.pem\nfullchain.pem\nprivkey.pem\ncert.pem\n",
                false,
            ),
            ("chain.pem\nchain.pem\nprivkey.pem\ncert.pem\n", false),
            ("chain.pem\nfullchain.pem\nprivkey.pem\ncert.pem\n", true),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path();
            existing_generation(path);
            let backup = path.join("backup");
            fs::create_dir(&backup).unwrap();
            existing_generation(&backup);
            let layout_path = backup.join(".certpull-backup-layout");
            fs::write(&layout_path, layout).unwrap();
            if extra_file {
                fs::write(backup.join("extra"), b"extra").unwrap();
            }

            assert!(matches!(
                store(path).write_all(sample()).await,
                Err(ExportError::Backup(error)) if error.kind() == io::ErrorKind::InvalidData
            ));
            for (name, bytes) in old_files(&key_pem(0x11)) {
                assert_eq!(fs::read(path.join(name)).unwrap(), bytes.as_bytes());
                assert_eq!(fs::read(backup.join(name)).unwrap(), bytes.as_bytes());
            }
            assert_eq!(fs::read_to_string(layout_path).unwrap(), layout);
            assert_eq!(path.read_dir().unwrap().count(), 5);
            assert_eq!(
                backup.read_dir().unwrap().count(),
                5 + usize::from(extra_file)
            );
        }
    }

    #[tokio::test]
    async fn directory_as_save_marker_rejects_reads_and_writes_without_replacing_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        existing_generation(path);
        fs::create_dir(path.join(IN_PROGRESS)).unwrap();
        let store = store(path);
        assert!(matches!(
            store.current_serial().await,
            Err(ExportError::ReadCurrent(error)) if error.kind() == io::ErrorKind::InvalidData
                && error.to_string() == "保存中の印が不正です"
        ));
        assert!(matches!(
            store.write_all(sample()).await,
            Err(ExportError::Backup(error)) if error.kind() == io::ErrorKind::InvalidData
        ));
        let names = FileNames::default();
        let ops = FileOperations {
            directory: path,
            names: &names,
            platform: NativePlatform(|_: &Path| -> io::Result<NamedTempFile> { unreachable!() }),
        };
        assert!(matches!(
            ops.begin_replace(),
            Err(ExportError::Write(error)) if error.kind() == io::ErrorKind::InvalidData
        ));
        for (name, bytes) in old_files(&key_pem(0x11)) {
            assert_eq!(fs::read(path.join(name)).unwrap(), bytes.as_bytes());
        }
        assert!(path.join(IN_PROGRESS).is_dir());
        assert_eq!(path.read_dir().unwrap().count(), 5);
    }

    #[tokio::test]
    async fn failed_replacement_keeps_old_leaf_and_removes_staging_paths() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        existing_generation(path);
        let backup = path.join("backup");
        fs::create_dir(&backup).unwrap();
        existing_generation(&backup);
        fs::remove_file(path.join("fullchain.pem")).unwrap();
        fs::create_dir(path.join("fullchain.pem")).unwrap();
        assert!(matches!(
            store(path).write_all(sample()).await,
            Err(ExportError::Write(_))
        ));

        assert_eq!(fs::read(path.join("chain.pem")).unwrap(), b"new chain\n");
        assert_eq!(fs::read(path.join(LEAF_NAME)).unwrap(), OLD_LEAF.as_bytes());
        assert!(fs::read(path.join(KEY_NAME)).unwrap() == key_pem(0x11).as_bytes());
        assert!(path.join(IN_PROGRESS).is_file());
        assert_eq!(path.read_dir().unwrap().count(), 6);
    }
}
