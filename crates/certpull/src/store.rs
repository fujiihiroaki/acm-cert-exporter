use std::{
    fs::{self, Metadata},
    io::{self, Write},
    path::{Path, PathBuf},
};

use certpull_core::{
    CertificateStore, ExportError, ExportedCertificate, FileKind, FileNames, StorageOperations,
    certificate_serial, save_certificate,
};
use tempfile::{Builder, NamedTempFile, TempPath};

#[path = "store/backup.rs"]
mod backup;

#[cfg(unix)]
#[path = "store/unix.rs"]
mod platform;
#[cfg(windows)]
#[path = "store/windows.rs"]
mod platform;

const IN_PROGRESS: &str = ".certpull-save-in-progress";
#[cfg(test)]
const LEAF_NAME: &str = FileKind::Certificate.name();
#[cfg(test)]
const KEY_NAME: &str = FileKind::PrivateKey.name();

pub struct FileStore {
    directory: PathBuf,
    names: FileNames,
    #[cfg(windows)]
    server_account: Option<String>,
}

impl FileStore {
    #[cfg(unix)]
    pub fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            names: FileNames::default(),
        }
    }

    #[cfg(windows)]
    pub fn new(directory: PathBuf, server_account: Option<String>) -> Self {
        Self {
            directory,
            names: FileNames::default(),
            server_account,
        }
    }

    pub fn with_file_names(mut self, names: FileNames) -> Self {
        self.names = names;
        self
    }
}

impl CertificateStore for FileStore {
    async fn current_serial(&self) -> Result<Option<String>, ExportError> {
        let directory = self.directory.clone();
        let names = self.names.clone();
        tokio::task::spawn_blocking(move || {
            if interrupted(&directory).map_err(ExportError::ReadCurrent)? {
                return Ok(None);
            }
            let path = directory.join(FileKind::Certificate.file_name(&names));
            let pem = match fs::read(path) {
                Ok(pem) => pem,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(ExportError::ReadCurrent(error)),
            };
            for kind in [FileKind::Chain, FileKind::Fullchain, FileKind::PrivateKey] {
                match fs::symlink_metadata(directory.join(kind.file_name(&names))) {
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                    Err(error) => return Err(ExportError::ReadCurrent(error)),
                }
            }
            certificate_serial(&pem).map(Some)
        })
        .await
        .map_err(|error| ExportError::ReadCurrent(io::Error::other(error)))?
    }

    async fn write_all(&self, cert: ExportedCertificate) -> Result<(), ExportError> {
        let directory = self.directory.clone();
        let names = self.names.clone();
        #[cfg(windows)]
        let server_account = self.server_account.clone();
        tokio::task::spawn_blocking(move || {
            #[cfg(windows)]
            let create_key = |path: &Path| platform::private_file(path, server_account.as_deref());
            #[cfg(unix)]
            let create_key = platform::private_file;
            save(&directory, &names, cert, create_key)
        })
        .await
        .map_err(|error| ExportError::Write(io::Error::other(error)))?
    }
}

fn staging() -> Builder<'static, 'static> {
    let mut builder = Builder::new();
    builder.prefix(FileNames::INTERNAL_PREFIX).rand_bytes(16);
    builder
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
}

struct NativePlatform<F>(F);

impl<F: Fn(&Path) -> io::Result<NamedTempFile>> FilePlatform for NativePlatform<F> {
    fn private_file(&self, directory: &Path) -> io::Result<NamedTempFile> {
        (self.0)(directory)
    }

    fn persist(&self, temp: TempPath, target: &Path) -> io::Result<()> {
        platform::persist(temp, target)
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
        fs::create_dir_all(self.directory).map_err(ExportError::Write)
    }

    fn backup_serials(&self) -> Result<Option<(String, Option<String>)>, ExportError> {
        backup::prepare(self.directory, self.names).map_err(ExportError::Backup)
    }

    fn backup(&self) -> Result<(), ExportError> {
        backup::create(self.directory, self.names, &self.platform).map_err(ExportError::Backup)
    }

    fn stage(&self, kind: FileKind, bytes: &[u8]) -> Result<TempPath, ExportError> {
        if kind == FileKind::PrivateKey {
            return stage(
                self.platform
                    .private_file(self.directory)
                    .map_err(ExportError::Permission)?,
                bytes,
            );
        }
        stage(
            platform::public_file(self.directory).map_err(ExportError::Write)?,
            bytes,
        )
    }

    fn replace(&self, kind: FileKind, temp: TempPath) -> Result<(), ExportError> {
        self.platform
            .persist(temp, &self.directory.join(kind.file_name(self.names)))
            .map_err(ExportError::Write)
    }

    fn begin_replace(&self) -> Result<(), ExportError> {
        if !interrupted(self.directory).map_err(ExportError::Write)? {
            fs::File::create_new(self.directory.join(IN_PROGRESS))
                .and_then(|file| file.sync_all())
                .map_err(ExportError::Write)?;
        }
        Ok(())
    }

    fn finish_replace(&self) -> Result<(), ExportError> {
        fs::remove_file(self.directory.join(IN_PROGRESS)).map_err(ExportError::Write)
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

fn stage(mut file: NamedTempFile, bytes: &[u8]) -> Result<TempPath, ExportError> {
    file.write_all(bytes).map_err(ExportError::Write)?;
    file.as_file().sync_all().map_err(ExportError::Write)?;
    Ok(file.into_temp_path())
}

#[cfg(test)]
mod tests {
    use super::*;
    use certpull_core::SecretPem;
    use zeroize::Zeroizing;
    const CHAIN_NAME: &str = FileKind::Chain.name();
    const FULLCHAIN_NAME: &str = FileKind::Fullchain.name();

    pub(super) fn sample() -> ExportedCertificate {
        ExportedCertificate {
            certificate: include_str!("../tests/fixtures/renewed.pem").into(),
            chain: "new chain\n".into(),
            private_key: SecretPem::new(Zeroizing::new("synthetic private key\n".into())),
        }
    }

    const OLD_LEAF: &str = include_str!("../tests/fixtures/leaf.pem");

    pub(super) fn existing_generation(path: &Path) {
        for (name, bytes) in [
            (LEAF_NAME, OLD_LEAF),
            (CHAIN_NAME, "old chain\n"),
            (FULLCHAIN_NAME, "old fullchain\n"),
            (KEY_NAME, "synthetic old key\n"),
        ] {
            fs::write(path.join(name), bytes).unwrap();
        }
    }

    #[cfg(unix)]
    fn store(directory: &Path) -> FileStore {
        FileStore::new(directory.into())
    }

    #[cfg(windows)]
    fn store(directory: &Path) -> FileStore {
        FileStore::new(directory.into(), None)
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
            ("privkey.pem", "synthetic private key\n"),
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
    async fn retry_after_interrupted_save_leaves_an_unused_backup_untouched() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        existing_generation(path);
        let backup = path.join("backup");
        fs::write(&backup, b"keep").unwrap();
        fs::write(path.join(IN_PROGRESS), b"").unwrap();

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
        for (name, bytes) in [
            (LEAF_NAME, OLD_LEAF),
            (CHAIN_NAME, "old chain\n"),
            (FULLCHAIN_NAME, "old fullchain\n"),
            (KEY_NAME, "synthetic old key\n"),
        ] {
            assert!(
                fs::read(backup.join(name)).unwrap() == bytes.as_bytes(),
                "{name}"
            );
        }
        assert_eq!(path.read_dir().unwrap().count(), 5);
        assert_eq!(backup.read_dir().unwrap().count(), 4);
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
            for (name, bytes) in [
                (LEAF_NAME, OLD_LEAF),
                (CHAIN_NAME, "old chain\n"),
                (FULLCHAIN_NAME, "old fullchain\n"),
                (KEY_NAME, "synthetic old key\n"),
            ] {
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
        for (name, bytes) in [
            (LEAF_NAME, OLD_LEAF),
            (CHAIN_NAME, "old chain\n"),
            (FULLCHAIN_NAME, "old fullchain\n"),
            (KEY_NAME, "synthetic old key\n"),
        ] {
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
        assert!(fs::read(path.join(KEY_NAME)).unwrap() == b"synthetic old key\n");
        assert!(path.join(IN_PROGRESS).is_file());
        assert_eq!(path.read_dir().unwrap().count(), 6);
    }
}
