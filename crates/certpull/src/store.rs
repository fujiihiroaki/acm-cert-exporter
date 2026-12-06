use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use certpull_core::{
    CertificateStore, ExportError, ExportedCertificate, FileKind, StorageOperations,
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

const LEAF_NAME: &str = FileKind::Certificate.name();
const KEY_NAME: &str = FileKind::PrivateKey.name();

pub struct FileStore {
    directory: PathBuf,
    #[cfg(windows)]
    server_account: Option<String>,
}

impl FileStore {
    #[cfg(unix)]
    pub fn new(directory: PathBuf) -> Self {
        Self { directory }
    }

    #[cfg(windows)]
    pub fn new(directory: PathBuf, server_account: Option<String>) -> Self {
        Self {
            directory,
            server_account,
        }
    }
}

impl CertificateStore for FileStore {
    async fn current_serial(&self) -> Result<Option<String>, ExportError> {
        let path = self.directory.join(LEAF_NAME);
        tokio::task::spawn_blocking(move || match fs::read(path) {
            Ok(pem) => certificate_serial(&pem).map(Some),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(ExportError::ReadCurrent(error)),
        })
        .await
        .map_err(|error| ExportError::ReadCurrent(io::Error::other(error)))?
    }

    async fn write_all(&self, cert: ExportedCertificate) -> Result<(), ExportError> {
        let directory = self.directory.clone();
        #[cfg(windows)]
        let server_account = self.server_account.clone();
        tokio::task::spawn_blocking(move || {
            #[cfg(windows)]
            let create_key = |path: &Path| platform::private_file(path, server_account.as_deref());
            #[cfg(unix)]
            let create_key = platform::private_file;
            save(&directory, cert, create_key)
        })
        .await
        .map_err(|error| ExportError::Write(io::Error::other(error)))?
    }
}

fn staging() -> Builder<'static, 'static> {
    let mut builder = Builder::new();
    builder.prefix(".certpull-").rand_bytes(16);
    builder
}

fn save(
    directory: &Path,
    cert: ExportedCertificate,
    create_key: impl Fn(&Path) -> io::Result<NamedTempFile>,
) -> Result<(), ExportError> {
    save_certificate(
        &FileOperations {
            directory,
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
    platform: P,
}

impl<P: FilePlatform> StorageOperations for FileOperations<'_, P> {
    type Staged = TempPath;

    fn prepare(&self) -> Result<(), ExportError> {
        fs::create_dir_all(self.directory).map_err(ExportError::Write)
    }

    fn backup_serials(&self) -> Result<Option<(String, Option<String>)>, ExportError> {
        backup::prepare(self.directory).map_err(ExportError::Backup)
    }

    fn backup(&self) -> Result<(), ExportError> {
        backup::create(self.directory, &self.platform).map_err(ExportError::Backup)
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
            .persist(temp, &self.directory.join(kind.name()))
            .map_err(ExportError::Write)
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
        assert_eq!(path.read_dir().unwrap().count(), 5);
    }
}
