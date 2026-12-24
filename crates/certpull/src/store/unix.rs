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
    private_file_with(|| {
        super::staging()
            .permissions(Permissions::from_mode(0o600))
            .tempfile_in(directory)
    })
}

fn private_file_with(
    create: impl FnOnce() -> io::Result<NamedTempFile>,
) -> io::Result<NamedTempFile> {
    let file = create()?;
    let mode = file.as_file().metadata()?.permissions().mode() & 0o7777;
    if mode & !0o600 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "秘密鍵用のファイルに 0600 以下の権限が適用されていません",
        ));
    }
    Ok(file)
}

pub(super) fn persist(temp: TempPath, target: &Path) -> io::Result<()> {
    temp.persist(target).map_err(|error| error.error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use certpull_core::CertificateStore;

    #[test]
    fn rejects_a_staged_key_file_if_the_filesystem_did_not_apply_the_requested_mode() {
        let directory = tempfile::tempdir().unwrap();
        let file = super::super::staging()
            .tempfile_in(directory.path())
            .unwrap();
        file.as_file()
            .set_permissions(Permissions::from_mode(0o644))
            .unwrap();

        let error = private_file_with(|| Ok(file)).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(directory.path().read_dir().unwrap().count(), 0);
    }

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
