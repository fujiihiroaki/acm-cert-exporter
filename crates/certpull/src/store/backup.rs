use std::{
    fs::{self, Metadata},
    io::{self, Write},
    path::Path,
};

use certpull_core::{FileKind, certificate_serial};
use zeroize::Zeroizing;

use super::{FilePlatform, KEY_NAME, LEAF_NAME, platform};

const BACKUP: &str = "backup";
const STAGING: &str = ".certpull-backup-staging";
const PREVIOUS: &str = ".certpull-backup-previous";

pub(super) fn prepare(directory: &Path) -> io::Result<Option<(String, Option<String>)>> {
    let leaf = directory.join(LEAF_NAME);
    if metadata(&leaf)?.is_none() {
        return Ok(None);
    }
    let current_serial = serial(&leaf)?;
    let backup = directory.join(BACKUP);
    let previous = directory.join(PREVIOUS);
    let staging = directory.join(STAGING);
    recover(&backup, &previous)?;
    remove_staging(&staging)?;

    let backup_serial = if directory_exists(&backup)? {
        validate_generation(&backup)?;
        Some(serial(&backup.join(LEAF_NAME))?)
    } else {
        None
    };
    Ok(Some((current_serial, backup_serial)))
}

pub(super) fn create(directory: &Path, platform: &impl FilePlatform) -> io::Result<()> {
    let mut incomplete = false;
    for kind in FileKind::ALL {
        if !regular_file_present(&directory.join(kind.name()))? {
            if kind == FileKind::Certificate {
                return Err(invalid_path());
            }
            incomplete = true;
        }
    }
    if incomplete {
        tracing::warn!("現行の PEM が不足しているためバックアップを作成しません");
        return Ok(());
    }

    let backup = directory.join(BACKUP);
    let previous = directory.join(PREVIOUS);
    let staging = directory.join(STAGING);
    let had_backup = directory_exists(&backup)?;
    platform::create_backup_dir(&staging)?;
    let result = (|| {
        copy_generation(directory, &staging, platform)?;
        publish(
            &staging,
            &backup,
            &previous,
            had_backup,
            platform::rename_dir,
            platform::remove_backup_dir,
        )
    })();
    if result.is_err() {
        // 次の更新でも、残った作業用ディレクトリの削除を試みる。
        let _ = remove_staging(&staging);
    }
    result
}

fn copy_generation(source: &Path, staging: &Path, platform: &impl FilePlatform) -> io::Result<()> {
    for kind in FileKind::ALL {
        let name = kind.name();
        let from = source.join(name);
        let to = staging.join(name);
        require_file(&from)?;
        if name == KEY_NAME {
            let mut key = platform.private_file(staging)?;
            let bytes = Zeroizing::new(fs::read(from)?);
            key.write_all(&bytes)?;
            key.as_file().sync_all()?;
            platform.persist(key.into_temp_path(), &to)?;
        } else {
            let mut output = fs::File::create_new(to)?;
            io::copy(&mut fs::File::open(from)?, &mut output)?;
            output.sync_all()?;
        }
    }
    Ok(())
}

fn publish(
    staging: &Path,
    backup: &Path,
    previous: &Path,
    had_backup: bool,
    rename: impl Fn(&Path, &Path) -> io::Result<()>,
    remove: impl FnOnce(&Path) -> io::Result<()>,
) -> io::Result<()> {
    if had_backup {
        rename(backup, previous)?;
    }
    if let Err(error) = rename(staging, backup) {
        if had_backup {
            // 復元できない場合も、旧世代は削除せず次回の更新に委ねる。
            rename(previous, backup)?;
        }
        return Err(error);
    }
    if had_backup && remove(previous).is_err() {
        tracing::warn!("退避した旧バックアップを削除できませんでした。次の更新時に再試行します");
    }
    Ok(())
}

fn recover(backup: &Path, previous: &Path) -> io::Result<()> {
    if directory_exists(previous)? {
        if directory_exists(backup)? {
            validate_generation(backup)?;
            platform::remove_backup_dir(previous)?;
        } else {
            validate_generation(previous)?;
            platform::rename_dir(previous, backup)?;
        }
    }
    Ok(())
}

fn remove_staging(staging: &Path) -> io::Result<()> {
    if directory_exists(staging)? {
        platform::remove_backup_dir(staging)?;
    }
    Ok(())
}

fn validate_generation(path: &Path) -> io::Result<()> {
    for kind in FileKind::ALL {
        require_file(&path.join(kind.name()))?;
    }
    if fs::read_dir(path)?.count() != FileKind::ALL.len() {
        return Err(invalid_path());
    }
    Ok(())
}

fn serial(path: &Path) -> io::Result<String> {
    require_file(path)?;
    certificate_serial(&fs::read(path)?).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn require_file(path: &Path) -> io::Result<()> {
    if regular_file_present(path)? {
        Ok(())
    } else {
        Err(invalid_path())
    }
}

fn regular_file_present(path: &Path) -> io::Result<bool> {
    match metadata(path)? {
        Some(entry) if entry.is_file() => Ok(true),
        Some(_) => Err(invalid_path()),
        None => Ok(false),
    }
}

fn directory_exists(path: &Path) -> io::Result<bool> {
    match metadata(path)? {
        Some(entry) if entry.is_dir() => Ok(true),
        Some(_) => Err(invalid_path()),
        None => Ok(false),
    }
}

fn metadata(path: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(entry) if platform::is_link(&entry) => Err(invalid_path()),
        Ok(entry) => Ok(Some(entry)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn invalid_path() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "バックアップ対象のファイル構成が不正です",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    const NAMES: [&str; 4] = [
        FileKind::Chain.name(),
        FileKind::Fullchain.name(),
        FileKind::PrivateKey.name(),
        FileKind::Certificate.name(),
    ];

    fn generation(path: &Path, content: &[u8]) {
        fs::create_dir(path).unwrap();
        for name in NAMES {
            fs::write(path.join(name), content).unwrap();
        }
    }

    #[test]
    fn failed_publication_restores_the_previous_generation() {
        let directory = tempfile::tempdir().unwrap();
        let backup = directory.path().join(BACKUP);
        let previous = directory.path().join(PREVIOUS);
        let staging = directory.path().join(STAGING);
        generation(&backup, b"old");
        generation(&staging, b"new");
        assert!(
            publish(
                &staging,
                &backup,
                &previous,
                true,
                |from, to| {
                    if from == staging {
                        Err(io::Error::from(io::ErrorKind::PermissionDenied))
                    } else {
                        fs::rename(from, to)
                    }
                },
                |_| panic!("公開前に旧バックアップを削除してはならない")
            )
            .is_err()
        );
        assert!(!previous.exists());
        for name in NAMES {
            assert!(fs::read(backup.join(name)).unwrap() == b"old");
        }
    }

    #[test]
    fn failed_rollback_preserves_old_data_for_recovery() {
        let directory = tempfile::tempdir().unwrap();
        let backup = directory.path().join(BACKUP);
        let previous = directory.path().join(PREVIOUS);
        let staging = directory.path().join(STAGING);
        generation(&backup, b"old");
        generation(&staging, b"new");
        assert!(
            publish(
                &staging,
                &backup,
                &previous,
                true,
                |from, to| {
                    if to == backup {
                        Err(io::Error::from(io::ErrorKind::PermissionDenied))
                    } else {
                        fs::rename(from, to)
                    }
                },
                |_| panic!("公開前に旧バックアップを削除してはならない")
            )
            .is_err()
        );
        assert!(!backup.exists());
        assert!(fs::read(previous.join(KEY_NAME)).unwrap() == b"old");
        recover(&backup, &previous).unwrap();
        assert!(!previous.exists());
        for name in NAMES {
            assert!(fs::read(backup.join(name)).unwrap() == b"old");
        }
    }

    #[test]
    fn cleanup_failure_keeps_published_backup_and_is_recovered_on_next_update() {
        let directory = tempfile::tempdir().unwrap();
        let backup = directory.path().join(BACKUP);
        let previous = directory.path().join(PREVIOUS);
        let staging = directory.path().join(STAGING);
        generation(&backup, b"old");
        generation(&staging, b"new");
        publish(
            &staging,
            &backup,
            &previous,
            true,
            |from, to| fs::rename(from, to),
            |path| {
                assert_eq!(path, previous);
                fs::remove_file(path.join(LEAF_NAME))?;
                Err(io::ErrorKind::PermissionDenied.into())
            },
        )
        .unwrap();
        assert!(!staging.exists());
        assert!(previous.is_dir());
        for name in NAMES {
            assert!(fs::read(backup.join(name)).unwrap() == b"new");
        }
        recover(&backup, &previous).unwrap();
        assert!(!previous.exists());
        for name in NAMES {
            assert!(fs::read(backup.join(name)).unwrap() == b"new");
        }
    }
}
