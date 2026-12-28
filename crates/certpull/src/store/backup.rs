use std::{
    fs,
    io::{self, Read, Write},
    path::Path,
};

use certpull_core::{FileKind, FileNames, certificate_serial};

use super::{
    FilePlatform, generation_matches, interrupted, metadata, platform, regular_file_present,
};
#[cfg(test)]
use super::{KEY_NAME, LEAF_NAME};

const BACKUP: &str = FileNames::BACKUP_DIR;
const STAGING: &str = ".certpull-backup-staging";
const PREVIOUS: &str = ".certpull-backup-previous";
const LAYOUT: &str = ".certpull-backup-layout";

// 既存の構成ファイルを読めるよう、保存順とは独立して行の順序を固定する。
const LAYOUT_ORDER: [FileKind; 4] = [
    FileKind::Chain,
    FileKind::Fullchain,
    FileKind::PrivateKey,
    FileKind::Certificate,
];

#[cfg(windows)]
pub(super) fn key_for_acl_reconciliation(
    directory: &Path,
) -> io::Result<Option<std::path::PathBuf>> {
    let backup = directory.join(BACKUP);
    if metadata(&backup, invalid_path)?.is_none() {
        recover(&backup, &directory.join(PREVIOUS))?;
    }
    if !metadata(&backup, invalid_path)?.is_some_and(|entry| entry.is_dir())
        || (!regular_file_present(&backup.join(LAYOUT), invalid_path)?
            && !regular_file_present(&backup.join(FileKind::PrivateKey.name()), invalid_path)?)
    {
        return Ok(None);
    }
    let names = validate_generation(&backup)?;
    Ok(Some(backup.join(FileKind::PrivateKey.file_name(&names))))
}

#[cfg(windows)]
pub(super) fn cleanup_after_acl(directory: &Path) -> io::Result<()> {
    let backup = directory.join(BACKUP);
    recover(&backup, &directory.join(PREVIOUS))?;
    let staging = directory.join(STAGING);
    if metadata(&staging, invalid_path)?.is_some_and(|entry| entry.is_dir()) {
        remove_staging(&staging)?;
    }
    Ok(())
}

pub(super) fn prepare(
    directory: &Path,
    names: &FileNames,
) -> io::Result<Option<(String, Option<String>)>> {
    let leaf = directory.join(FileKind::Certificate.file_name(names));
    let backup = directory.join(BACKUP);
    let previous = directory.join(PREVIOUS);
    let staging = directory.join(STAGING);
    recover(&backup, &previous)?;
    remove_staging(&staging)?;

    let save_interrupted = interrupted(directory)?;
    if metadata(&leaf, invalid_path)?.is_none() {
        return Ok(None);
    }
    // 4ファイルの置き換え後、印の削除前に中断した場合もある。
    if save_interrupted && !is_backup_candidate(directory, names)? {
        return Ok(None);
    }
    let backup_serial = if directory_exists(&backup)? {
        let layout = validate_generation(&backup)?;
        let backed_up = serial(&backup.join(FileKind::Certificate.file_name(&layout)))?;
        (layout == *names).then_some(backed_up)
    } else {
        None
    };
    require_file(&leaf)?;
    let Ok(current_serial) = certificate_serial(&fs::read(&leaf)?) else {
        tracing::warn!("現行の証明書のシリアル番号を読み取れないためバックアップを作成しません");
        return Ok(None);
    };
    Ok(Some((current_serial, backup_serial)))
}

fn is_backup_candidate(directory: &Path, names: &FileNames) -> io::Result<bool> {
    let mut incomplete = false;
    for kind in FileKind::ALL {
        if !regular_file_present(&directory.join(kind.file_name(names)), invalid_path)? {
            if kind == FileKind::Certificate {
                return Err(invalid_path());
            }
            incomplete = true;
        }
    }
    if incomplete {
        tracing::warn!("現行の PEM が不足しているためバックアップを作成しません");
        return Ok(false);
    }
    let leaf = fs::read(directory.join(FileKind::Certificate.file_name(names)))?;
    if !generation_matches(directory, names, &leaf)? {
        tracing::warn!("現行の PEM が整合しないためバックアップを作成しません");
        return Ok(false);
    }
    Ok(true)
}

pub(super) fn create(
    directory: &Path,
    names: &FileNames,
    platform: &impl FilePlatform,
) -> io::Result<()> {
    if !is_backup_candidate(directory, names)? {
        return Ok(());
    }

    let backup = directory.join(BACKUP);
    let previous = directory.join(PREVIOUS);
    let staging = directory.join(STAGING);
    let had_backup = directory_exists(&backup)?;
    platform::create_backup_dir(&staging)?;
    let result = (|| {
        copy_generation(directory, &staging, names, platform)?;
        publish(
            &staging,
            &backup,
            &previous,
            had_backup,
            platform::rename_dir,
            |path| platform.remove_retired_backup(path),
        )
    })();
    if result.is_err() {
        // 次の更新でも、残った作業用ディレクトリの削除を試みる。
        let _ = remove_staging(&staging);
    }
    result
}

fn copy_generation(
    source: &Path,
    staging: &Path,
    names: &FileNames,
    platform: &impl FilePlatform,
) -> io::Result<()> {
    for kind in FileKind::ALL {
        let name = kind.file_name(names);
        let from = source.join(name);
        let to = staging.join(name);
        require_file(&from)?;
        let mut output = platform.private_file(staging)?;
        // 名前が再利用された場合も、コピー中に旧秘密鍵の権限を緩めない。
        let mut input = fs::File::open(from)?;
        let mut bytes = zeroize::Zeroizing::new([0; 8192]);
        loop {
            let count = input.read(&mut *bytes)?;
            if count == 0 {
                break;
            }
            output.write_all(&bytes[..count])?;
        }
        output.as_file().sync_all()?;
        platform.persist(output.into_temp_path(), &to)?;
    }
    if names != &FileNames::default() {
        let mut file = fs::File::create_new(staging.join(LAYOUT))?;
        for kind in LAYOUT_ORDER {
            writeln!(file, "{}", kind.file_name(names))?;
        }
        file.sync_all()?;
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

fn validate_generation(path: &Path) -> io::Result<FileNames> {
    let layout = path.join(LAYOUT);
    let has_layout = regular_file_present(&layout, invalid_path)?;
    let names = if has_layout {
        let value = fs::read_to_string(layout)?;
        let mut lines = value.lines();
        let (mut cert, mut chain, mut fullchain, mut privkey) = (None, None, None, None);
        for kind in LAYOUT_ORDER {
            let name = Some(lines.next().ok_or_else(invalid_path)?.to_owned());
            match kind {
                FileKind::Certificate => cert = name,
                FileKind::Chain => chain = name,
                FileKind::Fullchain => fullchain = name,
                FileKind::PrivateKey => privkey = name,
            }
        }
        if lines.next().is_some() {
            return Err(invalid_path());
        }
        FileNames::new(cert, chain, fullchain, privkey).map_err(|_| invalid_path())?
    } else {
        FileNames::default()
    };
    for kind in FileKind::ALL {
        require_file(&path.join(kind.file_name(&names)))?;
    }
    if fs::read_dir(path)?.count() != FileKind::ALL.len() + usize::from(has_layout) {
        return Err(invalid_path());
    }
    Ok(names)
}

fn serial(path: &Path) -> io::Result<String> {
    require_file(path)?;
    certificate_serial(&fs::read(path)?).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn require_file(path: &Path) -> io::Result<()> {
    if regular_file_present(path, invalid_path)? {
        Ok(())
    } else {
        Err(invalid_path())
    }
}

fn directory_exists(path: &Path) -> io::Result<bool> {
    match metadata(path, invalid_path)? {
        Some(entry) if entry.is_dir() => Ok(true),
        Some(_) => Err(invalid_path()),
        None => Ok(false),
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
