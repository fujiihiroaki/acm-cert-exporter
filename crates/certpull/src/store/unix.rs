use std::{
    fs::{self, Metadata, Permissions},
    io,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::Path,
};

use tempfile::{NamedTempFile, TempPath};

pub(super) fn public_file(directory: &Path) -> io::Result<NamedTempFile> {
    super::staging()
        .permissions(Permissions::from_mode(0o644))
        .tempfile_in(directory)
}

pub(super) fn create_backup_dir(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)
}

pub(super) fn is_link(entry: &Metadata) -> bool {
    entry.file_type().is_symlink()
}

pub(super) fn rename_dir(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}

pub(super) fn remove_backup_dir(path: &Path) -> io::Result<()> {
    fs::remove_dir_all(path)
}

pub(super) fn remove_file(path: &Path) -> io::Result<()> {
    fs::remove_file(path)
}

pub(super) fn private_file(directory: &Path) -> io::Result<NamedTempFile> {
    super::staging()
        .permissions(Permissions::from_mode(0o600))
        .tempfile_in(directory)
}

pub(super) fn persist(temp: TempPath, target: &Path) -> io::Result<()> {
    temp.persist(target).map_err(|error| error.error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use certpull_core::CertificateStore;

    #[tokio::test]
    async fn private_key_has_mode_0600_before_writing_and_after_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let file = private_file(directory.path()).unwrap();
        assert_eq!(
            file.as_file().metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );

        let store = super::super::FileStore::new(directory.path().into());
        store
            .write_all(super::super::tests::sample())
            .await
            .unwrap();
        let mode = directory
            .path()
            .join("privkey.pem")
            .metadata()
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[tokio::test]
    async fn backup_directory_and_key_have_owner_only_permissions() {
        check_key_permissions("privkey.pem", certpull_core::FileNames::default()).await;
        let names =
            certpull_core::FileNames::new(None, None, None, Some("server.key".into())).unwrap();
        check_key_permissions("server.key", names).await;
    }

    async fn check_key_permissions(key_name: &str, names: certpull_core::FileNames) {
        let directory = tempfile::tempdir().unwrap();
        let store = super::super::FileStore::new(directory.path().into()).with_file_names(names);
        store
            .write_all(super::super::tests::sample())
            .await
            .unwrap();
        store
            .write_all(super::super::tests::sample())
            .await
            .unwrap();

        let backup = directory.path().join("backup");
        for (path, mode) in [
            (directory.path().join(key_name), 0o600),
            (backup.join(key_name), 0o600),
            (backup, 0o700),
        ] {
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                mode
            );
        }
    }
}
