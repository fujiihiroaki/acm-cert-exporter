use std::{
    ffi::OsStr,
    fs::{self, File, Metadata, OpenOptions},
    io,
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    thread,
    time::Duration,
};

use tempfile::{NamedTempFile, TempPath};
use windows::{
    Win32::{
        Foundation::{
            ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_SHARING_VIOLATION, GENERIC_WRITE,
            HANDLE, HLOCAL, LocalFree, WIN32_ERROR,
        },
        Security::{
            Authorization::{
                ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
                ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
                SDDL_REVISION_1, SE_FILE_OBJECT,
            },
            DACL_SECURITY_INFORMATION, GetTokenInformation, LookupAccountNameW,
            PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SID_NAME_USE, SidTypeUser,
            TOKEN_QUERY, TOKEN_USER, TokenUser,
        },
        Storage::FileSystem::{
            CREATE_NEW, CreateFileW, DELETE, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    },
    core::{Error, PCWSTR, PWSTR},
};

struct LocalMemory(HLOCAL);

impl LocalMemory {
    fn descriptor(&self) -> PSECURITY_DESCRIPTOR {
        let HLOCAL(pointer) = self.0;
        PSECURITY_DESCRIPTOR(pointer)
    }
}

impl Drop for LocalMemory {
    fn drop(&mut self) {
        // SAFETY: 所有するポインターは LocalAlloc 系の API から返され、一度だけ解放する。
        unsafe { LocalFree(Some(self.0)) };
    }
}

struct KeyAcl(LocalMemory);

impl KeyAcl {
    fn descriptor(&self) -> PSECURITY_DESCRIPTOR {
        self.0.descriptor()
    }

    fn new(owner: &str, server: Option<&str>) -> io::Result<Self> {
        let mut sddl = format!("D:P(A;;FA;;;{owner})");
        if let Some(server) = server.filter(|server| *server != owner) {
            sddl.push_str(&format!("(A;;FR;;;{server})"));
        }
        let sddl = wide(OsStr::new(&sddl))?;
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: 入力文字列は NUL 終端で、出力ポインターは有効。成功時は LocalFree で解放する。
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        }
        .map_err(win_error)?;
        Ok(Self(LocalMemory(HLOCAL(descriptor.0))))
    }

    fn open(&self, path: &Path) -> io::Result<File> {
        let path = wide(path.as_os_str())?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.descriptor().0,
            bInheritHandle: false.into(),
        };
        // SAFETY: パスと属性は呼び出し中有効。CREATE_NEW で既存のファイルを開かない。
        let handle = unsafe {
            CreateFileW(
                PCWSTR(path.as_ptr()),
                GENERIC_WRITE.0,
                FILE_SHARE_DELETE,
                Some(&attributes),
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .map_err(win_error)?;
        // SAFETY: 成功時は CreateFileW から受け取ったハンドルを File に一度だけ譲渡する。
        Ok(unsafe { File::from_raw_handle(handle.0) })
    }
}

pub(super) fn private_file(
    directory: &Path,
    server_sid: Option<&str>,
) -> io::Result<NamedTempFile> {
    let owner = process_sid()?;
    let acl = KeyAcl::new(&owner, server_sid)?;
    let file = super::staging().make_in(directory, |path| acl.open(path))?;
    // ACL をサポートしない保存先では、データを書き込まずに失敗させる。
    if file_dacl(file.as_file())? != dacl_sddl(acl.descriptor())? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "秘密鍵用の ACL が適用されていません",
        ));
    }
    Ok(file)
}

fn process_sid() -> io::Result<String> {
    let mut token = HANDLE::default();
    // SAFETY: GetCurrentProcess は有効な擬似ハンドルを返す。token は書き込み可能な出力先。
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.map_err(win_error)?;
    // SAFETY: OpenProcessToken が返した所有ハンドルで、以後は OwnedHandle が閉じる。
    let token = unsafe { OwnedHandle::from_raw_handle(token.0) };
    // TOKEN_USER および後続の SID を収められ、ポインターに必要なアラインメントも満たす。
    let mut buffer = [0usize; 32];
    let mut returned = 0;
    // SAFETY: buffer は渡したサイズだけ書き込める。token は呼び出し中有効。
    unsafe {
        GetTokenInformation(
            HANDLE(token.as_raw_handle()),
            TokenUser,
            Some(buffer.as_mut_ptr().cast()),
            size_of_val(&buffer) as u32,
            &mut returned,
        )
    }
    .map_err(win_error)?;
    // SAFETY: 成功時は buffer の先頭に TOKEN_USER が書かれ、SID は buffer が生きている間有効。
    sid_string(unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid })
}

pub(super) fn account_sid(account: &str) -> io::Result<String> {
    let account = wide(OsStr::new(account))?;
    let account = PCWSTR(account.as_ptr());
    let mut sid_size = 0;
    let mut domain_size = 0;
    let mut kind = SID_NAME_USE::default();
    // SAFETY: NUL 終端の名前と有効な出力ポインターを渡し、必要なバッファ長だけを問い合わせる。
    let sizing = unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            account,
            None,
            &mut sid_size,
            None,
            &mut domain_size,
            &mut kind,
        )
    };
    match sizing {
        Err(error) if error.code() == ERROR_INSUFFICIENT_BUFFER.to_hresult() => {}
        Err(error) => return Err(win_error(error)),
        Ok(()) => return Err(io::Error::other("SID のバッファ長を取得できませんでした")),
    }
    let mut sid = vec![0usize; (sid_size as usize).div_ceil(size_of::<usize>())];
    let mut domain = vec![0u16; domain_size as usize];
    let sid_pointer = PSID(sid.as_mut_ptr().cast());
    // SAFETY: 各バッファは照会された長さ以上で、呼び出し中は解放されない。
    unsafe {
        LookupAccountNameW(
            PCWSTR::null(),
            account,
            Some(sid_pointer),
            &mut sid_size,
            Some(PWSTR(domain.as_mut_ptr())),
            &mut domain_size,
            &mut kind,
        )
    }
    .map_err(win_error)?;
    let sid = sid_string(sid_pointer)?;
    if kind != SidTypeUser && !is_service_sid(&sid) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "server_account にはグループではなく実行アカウントを指定してください",
        ));
    }
    Ok(sid)
}

fn is_service_sid(sid: &str) -> bool {
    // LocalSystem、LocalService、NetworkService、または単一サービスの SID。
    matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20")
        || sid
            .strip_prefix("S-1-5-80-")
            .is_some_and(|rest| rest.split('-').count() == 5)
}

fn sid_string(sid: PSID) -> io::Result<String> {
    let mut text = PWSTR::null();
    // SAFETY: sid は成功した Win32 呼び出しから受け取った有効な SID。
    unsafe { ConvertSidToStringSidW(sid, &mut text) }.map_err(win_error)?;
    local_string(text)
}

fn file_dacl(file: &File) -> io::Result<String> {
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    // SAFETY: File が所有する有効なハンドルと、有効な出力先を指定している。
    unsafe {
        GetSecurityInfo(
            HANDLE(file.as_raw_handle()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            Some(&mut descriptor),
        )
    }
    .ok()
    .map_err(win_error)?;
    let descriptor = LocalMemory(HLOCAL(descriptor.0));
    dacl_sddl(descriptor.descriptor())
}

fn dacl_sddl(descriptor: PSECURITY_DESCRIPTOR) -> io::Result<String> {
    let mut text = PWSTR::null();
    // SAFETY: descriptor は Windows が構築した有効な記述子で、呼び出し中は解放されない。
    unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            None,
        )
    }
    .map_err(win_error)?;
    local_string(text)
}

fn local_string(text: PWSTR) -> io::Result<String> {
    let _allocation = LocalMemory(HLOCAL(text.0.cast()));
    // SAFETY: ポインターは変換 API が返した NUL 終端文字列で、読み取り後に解放する。
    unsafe { text.to_string() }.map_err(io::Error::other)
}

fn wide(value: &OsStr) -> io::Result<Vec<u16>> {
    let mut result: Vec<_> = value.encode_wide().collect();
    if result.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "値に NUL が含まれています",
        ));
    }
    result.push(0);
    Ok(result)
}

fn win_error(error: Error) -> io::Error {
    match WIN32_ERROR::from_error(&error) {
        Some(code) => io::Error::from_raw_os_error(code.0 as i32),
        None => io::Error::other(error),
    }
}

pub(super) fn public_file(directory: &Path) -> io::Result<NamedTempFile> {
    super::staging().tempfile_in(directory)
}

pub(super) fn create_backup_dir(path: &Path) -> io::Result<()> {
    fs::create_dir(path)
}

pub(super) fn is_link(entry: &Metadata) -> bool {
    entry.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
}

pub(super) fn rename_dir(from: &Path, to: &Path) -> io::Result<()> {
    retry_directory_operation(|| fs::rename(from, to), thread::sleep)
}

pub(super) fn remove_backup_dir(path: &Path) -> io::Result<()> {
    retry_directory_operation(|| fs::remove_dir_all(path), thread::sleep)
}

pub(super) fn remove_file(path: &Path) -> io::Result<()> {
    remove_file_with_retry(path, thread::sleep)
}

fn remove_file_with_retry(path: &Path, wait: impl FnMut(Duration)) -> io::Result<()> {
    retry_fs_operation(
        || fs::remove_file(path),
        |error| retryable(error, path),
        wait,
    )
}

const SHARING_RETRIES: usize = 4;
const RETRY_DELAY: Duration = Duration::from_millis(50);

fn retry_directory_operation(
    operation: impl FnMut() -> io::Result<()>,
    wait: impl FnMut(Duration),
) -> io::Result<()> {
    retry_fs_operation(
        operation,
        |error| {
            // 子ファイルの共有ロックもディレクトリ操作では ACCESS_DENIED になり得る。
            matches!(error.raw_os_error(), Some(code)
                if code == ERROR_SHARING_VIOLATION.0 as i32
                    || code == ERROR_ACCESS_DENIED.0 as i32)
        },
        wait,
    )
}

fn retry_fs_operation(
    mut operation: impl FnMut() -> io::Result<()>,
    should_retry: impl Fn(&io::Error) -> bool,
    mut wait: impl FnMut(Duration),
) -> io::Result<()> {
    let mut retries = SHARING_RETRIES;
    loop {
        match operation() {
            Err(error) if retries > 0 && should_retry(&error) => {
                retries -= 1;
                wait(RETRY_DELAY);
            }
            result => return result,
        }
    }
}

pub(super) fn persist(temp: TempPath, target: &Path) -> io::Result<()> {
    persist_with_retry(temp, target, thread::sleep)
}

fn persist_with_retry(
    mut temp: TempPath,
    target: &Path,
    mut wait: impl FnMut(Duration),
) -> io::Result<()> {
    let mut retries = SHARING_RETRIES;
    loop {
        match temp.persist(target) {
            Ok(()) => return Ok(()),
            Err(failure) if retries > 0 && retryable(&failure.error, target) => {
                retries -= 1;
                temp = failure.path;
                wait(RETRY_DELAY);
            }
            Err(failure) => return Err(failure.error),
        }
    }
}

fn retryable(error: &io::Error, target: &Path) -> bool {
    let code = error.raw_os_error();
    let sharing = Some(ERROR_SHARING_VIOLATION.0 as i32);
    if code == sharing {
        return true;
    }
    if code != Some(ERROR_ACCESS_DENIED.0 as i32) {
        return false;
    }
    // MoveFileExW は置換先が削除共有を許していない場合にも ACCESS_DENIED を返す。
    // 削除アクセスだけを照会し、共有違反か、照会までにロックが解けた場合だけ再試行する。
    match OpenOptions::new()
        .access_mode(DELETE.0)
        .share_mode((FILE_SHARE_DELETE | FILE_SHARE_READ | FILE_SHARE_WRITE).0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(target)
    {
        Ok(_) => true,
        Err(error) => error.raw_os_error() == sharing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use certpull_core::CertificateStore;
    use std::fs;

    #[test]
    fn win_error_preserves_os_codes_and_other_hresult_sources() {
        let denied = win_error(ERROR_ACCESS_DENIED.into());
        assert_eq!(denied.raw_os_error(), Some(5));
        assert_eq!(denied.kind(), io::ErrorKind::PermissionDenied);

        let hresult = windows::core::HRESULT(0x8000_4005_u32 as i32);
        let other = win_error(Error::from_hresult(hresult));
        assert_eq!(other.raw_os_error(), None);
        let source = other.get_ref().unwrap().downcast_ref::<Error>().unwrap();
        assert_eq!(source.code(), hresult);
    }

    #[test]
    fn directory_operations_retry_only_sharing_or_access_denied_and_are_bounded() {
        for (code, expected_waits) in [
            (ERROR_SHARING_VIOLATION, 4),
            (ERROR_ACCESS_DENIED, 4),
            (ERROR_INSUFFICIENT_BUFFER, 0),
        ] {
            let mut waits = 0;
            let result = retry_directory_operation(
                || Err(io::Error::from_raw_os_error(code.0 as i32)),
                |delay| {
                    assert_eq!(delay, RETRY_DELAY);
                    waits += 1;
                },
            );
            assert_eq!(result.unwrap_err().raw_os_error(), Some(code.0 as i32));
            assert_eq!(waits, expected_waits);
        }
    }

    #[test]
    fn removes_file_after_sharing_lock_is_released_and_bounds_retries() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("locked");
        fs::write(&path, []).unwrap();
        let mut lock = Some(
            OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ.0)
                .open(&path)
                .unwrap(),
        );
        let mut waits = 0;
        let error = remove_file_with_retry(&path, |delay| {
            assert_eq!(delay, RETRY_DELAY);
            waits += 1;
        })
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(ERROR_SHARING_VIOLATION.0 as i32));
        assert_eq!(waits, SHARING_RETRIES);
        assert!(path.is_file());

        remove_file_with_retry(&path, |_| {
            assert!(lock.take().is_some());
        })
        .unwrap();
        assert!(lock.is_none());
        assert!(!path.exists());
        let error = remove_file_with_retry(&path, |_| panic!("absent files must not be retried"))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn renames_backup_after_a_directory_handle_releases_the_lock() {
        use windows::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;

        let directory = tempfile::tempdir().unwrap();
        let from = directory.path().join("from");
        let to = directory.path().join("to");
        fs::create_dir(&from).unwrap();
        let mut lock = Some(
            OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ.0)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
                .open(&from)
                .unwrap(),
        );
        retry_directory_operation(|| fs::rename(&from, &to), |_| drop(lock.take())).unwrap();
        assert!(lock.is_none());
        assert!(to.is_dir());
        assert!(!from.exists());
    }

    #[test]
    fn rejects_group_as_server_account() {
        let error = account_sid("BUILTIN\\Users").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn accepts_local_system_as_server_account() {
        assert_eq!(account_sid("NT AUTHORITY\\SYSTEM").unwrap(), "S-1-5-18");
    }

    #[test]
    fn recognizes_service_sids_without_accepting_other_sid_shapes() {
        for sid in ["S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-80-1-2-3-4-5"] {
            assert!(is_service_sid(sid), "{sid}");
        }
        for sid in [
            "S-1-5-21-1-2-3-4",
            "S-1-5-80",
            "S-1-5-80-1-2-3-4",
            "S-1-5-80-1-2-3-4-5-6",
        ] {
            assert!(!is_service_sid(sid), "{sid}");
        }
    }

    #[tokio::test]
    async fn private_key_dacl_is_protected_and_preserved_on_replacement() {
        let directory = tempfile::tempdir().unwrap();
        let owner = process_sid().unwrap();
        // LocalService を運用上の読み取りアカウントとして使う。
        let server = "NT AUTHORITY\\LOCAL SERVICE";
        let server_sid = account_sid(server).unwrap();
        assert_eq!(server_sid, "S-1-5-19");
        let expected = KeyAcl::new(&owner, Some(&server_sid)).unwrap();
        let expected = dacl_sddl(expected.descriptor()).unwrap();
        assert_eq!(
            expected.matches("(A;").count(),
            if owner == server_sid { 1 } else { 2 }
        );
        assert!(expected.starts_with("D:P"));
        let key = private_file(directory.path(), Some(&server_sid)).unwrap();
        assert_eq!(file_dacl(key.as_file()).unwrap(), expected);

        let store = super::super::FileStore::new(directory.path().into())
            .with_validated_server_account(Some(server))
            .unwrap();
        store
            .write_all(super::super::tests::sample())
            .await
            .unwrap();
        let persisted = File::open(directory.path().join("privkey.pem")).unwrap();
        assert_eq!(file_dacl(&persisted).unwrap(), expected);
    }

    #[test]
    fn sharing_violation_retries_and_then_replaces_the_file() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("cert.pem");
        fs::write(&target, b"old").unwrap();
        let mut lock = Some(
            fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ.0)
                .open(&target)
                .unwrap(),
        );
        let staged = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
        fs::write(staged.path(), b"new").unwrap();
        let mut waits = 0;
        persist_with_retry(staged.into_temp_path(), &target, |_| {
            waits += 1;
            drop(lock.take());
        })
        .unwrap();
        assert_eq!(waits, 1);
        assert_eq!(fs::read(target).unwrap(), b"new");
    }

    #[tokio::test]
    async fn backup_key_has_the_same_protected_dacl_as_the_active_key() {
        check_backup_key_dacl("privkey.pem", certpull_core::FileNames::default()).await;
        let names =
            certpull_core::FileNames::new(None, None, None, Some("server.key".into())).unwrap();
        check_backup_key_dacl("server.key", names).await;
    }

    async fn check_backup_key_dacl(key_name: &str, names: certpull_core::FileNames) {
        let directory = tempfile::tempdir().unwrap();
        let store = super::super::FileStore::new(directory.path().into())
            .with_validated_server_account(Some("NT AUTHORITY\\LOCAL SERVICE"))
            .unwrap()
            .with_file_names(names);
        store
            .write_all(super::super::tests::sample())
            .await
            .unwrap();
        store
            .write_all(super::super::tests::sample())
            .await
            .unwrap();

        let active_key = File::open(directory.path().join(key_name)).unwrap();
        let backup_key = File::open(directory.path().join("backup").join(key_name)).unwrap();
        let dacl = file_dacl(&backup_key).unwrap();
        assert!(dacl.starts_with("D:P"));
        assert_eq!(dacl, file_dacl(&active_key).unwrap());
    }

    #[test]
    fn persistent_sharing_violation_is_bounded_and_leaves_the_target_intact() {
        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("cert.pem");
        fs::write(&target, b"old").unwrap();
        let lock = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ.0)
            .open(&target)
            .unwrap();
        let staged = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
        fs::write(staged.path(), b"new").unwrap();
        let mut waits = 0;
        assert!(persist_with_retry(staged.into_temp_path(), &target, |_| waits += 1).is_err());
        assert_eq!(waits, 4);
        drop(lock);
        assert_eq!(fs::read(target).unwrap(), b"old");
        assert_eq!(directory.path().read_dir().unwrap().count(), 1);
    }
}
