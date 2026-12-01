//! Independent operation-lock checks. No secret input and no ACL mutation of the user namespace.
#![cfg(windows)]
use acpflow::{
    Error,
    store::Store,
    vault::operation::{acquire_database, acquire_vault},
};
use std::{
    fs::{File, OpenOptions},
    io::{BufRead, Write},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};
fn sandbox() -> tempfile::TempDir {
    let p = std::env::temp_dir().canonicalize().unwrap();
    tempfile::tempdir_in(dunce::simplified(&p)).unwrap()
}
fn uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}
fn native_home() -> PathBuf {
    use std::os::windows::{
        ffi::OsStringExt,
        io::{AsRawHandle, FromRawHandle},
    };
    use windows_sys::Win32::{
        Security::TOKEN_QUERY,
        System::Threading::{GetCurrentProcess, OpenProcessToken},
        UI::Shell::GetUserProfileDirectoryW,
    };
    let mut handle = std::ptr::null_mut();
    assert_ne!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) },
        0
    );
    let token = unsafe { File::from_raw_handle(handle) };
    let mut buf = vec![0u16; 32768];
    let mut len = buf.len() as u32;
    assert_ne!(
        unsafe { GetUserProfileDirectoryW(token.as_raw_handle(), buf.as_mut_ptr(), &mut len) },
        0
    );
    let n = buf.iter().position(|c| *c == 0).unwrap();
    PathBuf::from(std::ffi::OsString::from_wide(&buf[..n]))
}
struct Actor {
    child: Child,
    reader: Option<std::thread::JoinHandle<()>>,
}
impl Actor {
    fn start(kind: &str, value: &std::ffi::OsStr, shadow: Option<&Path>) -> Self {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "independent_operation_lock_actor",
                "--ignored",
                "--nocapture",
            ])
            .env("ACPFLOW_INDEPENDENT_LOCK_KIND", kind)
            .env("ACPFLOW_INDEPENDENT_LOCK_VALUE", value)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        if let Some(p) = shadow {
            for name in ["HOME", "USERPROFILE", "LOCALAPPDATA", "TEMP", "TMP"] {
                command.env(name, p);
            }
            command.env(
                "ACPFLOW_INDEPENDENT_KEYFILE",
                p.join("different-keyring-location"),
            );
        }
        let mut child = command.spawn().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            for line in std::io::BufReader::new(stdout).lines() {
                if line.unwrap() == "INDEPENDENT_OPERATION_LOCK_READY" {
                    tx.send(()).unwrap();
                }
            }
        });
        if let Err(e) = rx.recv_timeout(Duration::from_secs(30)) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("operation actor watchdog: {e}")
        };
        Self {
            child,
            reader: Some(reader),
        }
    }
    fn release(mut self) {
        writeln!(self.child.stdin.take().unwrap(), "release").unwrap();
        assert!(self.child.wait().unwrap().success());
        self.reader.take().unwrap().join().unwrap();
    }
    fn terminate(mut self) {
        self.child.kill().unwrap();
        let _ = self.child.wait().unwrap();
        self.reader.take().unwrap().join().unwrap();
    }
}
impl Drop for Actor {
    fn drop(&mut self) {
        if self.child.try_wait().unwrap().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
    }
}
#[test]
#[ignore = "private subprocess actor; parent tests invoke it"]
fn independent_operation_lock_actor() {
    let kind = std::env::var("ACPFLOW_INDEPENDENT_LOCK_KIND").unwrap();
    let value = std::env::var_os("ACPFLOW_INDEPENDENT_LOCK_VALUE").unwrap();
    let guard = if kind == "vault" {
        acquire_vault(value.to_str().unwrap()).unwrap()
    } else {
        acquire_database(Path::new(&value)).unwrap()
    };
    println!("INDEPENDENT_OPERATION_LOCK_READY");
    std::io::stdout().flush().unwrap();
    let mut s = String::new();
    std::io::stdin().read_line(&mut s).unwrap();
    assert_eq!(s.trim(), "release");
    drop(guard);
}
#[test]
fn independent_uuid_lock_is_cross_process_and_environment_cannot_split_it() {
    let id = uuid();
    let other = uuid();
    let shadow = sandbox();
    let a = Actor::start("vault", std::ffi::OsStr::new(&id), None);
    assert!(matches!(acquire_vault(&id), Err(Error::Busy)));
    let independent = acquire_vault(&other).unwrap();
    drop(independent);
    a.release();
    let held = acquire_vault(&id).unwrap();
    drop(held);
    let b = Actor::start("vault", std::ffi::OsStr::new(&id), Some(shadow.path()));
    assert!(matches!(acquire_vault(&id), Err(Error::Busy)));
    assert!(!shadow.path().join(".acpflow-vault-locks").exists());
    b.terminate();
    let after = acquire_vault(&id).unwrap();
    drop(after);
    let lock = native_home()
        .join(".acpflow-vault-locks")
        .join(format!("vault-{id}.lock"));
    assert_eq!(std::fs::metadata(lock).unwrap().len(), 0);
}
#[test]
fn independent_database_hardlink_and_slash_alias_share_initialization_lock_without_db_writes() {
    let d = sandbox();
    let db = d.path().join("state.db");
    drop(Store::open(&db).unwrap());
    let before = std::fs::read(&db).unwrap();
    let alias = d.path().join("hardlink.db");
    std::fs::hard_link(&db, &alias).unwrap();
    let another = d.path().join("other.db");
    drop(Store::open(&another).unwrap());
    let actor = Actor::start("database", db.as_os_str(), None);
    assert!(matches!(acquire_database(&alias), Err(Error::Busy)));
    let slash = PathBuf::from(db.to_string_lossy().replace('\\', "/"));
    assert!(matches!(acquire_database(&slash), Err(Error::Busy)));
    drop(acquire_database(&another).unwrap());
    actor.release();
    drop(acquire_database(&alias).unwrap());
    assert_eq!(std::fs::read(&db).unwrap(), before);
    assert_eq!(std::fs::read(&alias).unwrap(), before);
}
#[test]
fn independent_invalid_uuid_and_storage_are_control_plane_errors_without_paths() {
    for value in [
        "",
        "not-a-uuid",
        "../../synthetic-sensitive-path",
        "00000000-0000-0000-0000-000000000000",
        "A1234567-89AB-4DEF-8123-456789ABCDEF",
        "{a1234567-89ab-4def-8123-456789abcdef}",
    ] {
        let error = match acquire_vault(value) {
            Ok(_) => panic!("invalid UUID accepted"),
            Err(e) => e,
        };
        assert!(matches!(error, Error::Corrupt));
        assert!(!format!("{error:?} {error}").contains("synthetic-sensitive-path"));
    }
    let d = sandbox();
    let missing = d.path().join("synthetic-sensitive-path");
    let error = match acquire_database(&missing) {
        Ok(_) => panic!("missing DB accepted"),
        Err(e) => e,
    };
    assert!(matches!(error, Error::Storage));
    assert!(!format!("{error:?} {error}").contains("synthetic-sensitive-path"));
    assert!(!missing.exists());
    assert!(matches!(acquire_database(d.path()), Err(Error::Storage)));
    // A vault guard needs no database/keyring payload: synchronization is not authorization.
    drop(acquire_vault(&uuid()).unwrap());
}
#[test]
fn independent_native_namespace_acl_is_private_and_metadata_only() {
    let id = uuid();
    let guard = acquire_vault(&id).unwrap();
    let root = native_home().join(".acpflow-vault-locks");
    let lock = root.join(format!("vault-{id}.lock"));
    assert_acl(&root);
    assert_acl(&lock);
    assert_eq!(std::fs::metadata(&lock).unwrap().len(), 0);
    drop(guard);
    assert!(lock.is_file());
    assert_eq!(std::fs::metadata(lock).unwrap().len(), 0);
}

fn assert_acl(path: &Path) {
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows_sys::Win32::{
        Security::*, Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS, System::Threading::*,
    };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .unwrap();
    let mut needed = 0;
    unsafe {
        GetKernelObjectSecurity(
            file.as_raw_handle(),
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
    }
    assert!(needed > 0);
    let mut data = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    let sd = data.as_mut_ptr().cast();
    assert_ne!(
        unsafe {
            GetKernelObjectSecurity(
                file.as_raw_handle(),
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                sd,
                needed,
                &mut needed,
            )
        },
        0
    );
    let (mut owner, mut acl, mut defaulted, mut present) =
        (std::ptr::null_mut(), std::ptr::null_mut(), 0, 0);
    assert_ne!(
        unsafe { GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) },
        0
    );
    assert_ne!(
        unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted) },
        0
    );
    assert_ne!(present, 0);
    assert!(!acl.is_null());
    let (mut control, mut revision) = (0, 0);
    assert_ne!(
        unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) },
        0
    );
    assert_ne!(control & SE_DACL_PROTECTED, 0);
    let mut raw_token = std::ptr::null_mut();
    assert_ne!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) },
        0
    );
    let token = unsafe { File::from_raw_handle(raw_token) };
    let mut len = 0;
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            std::ptr::null_mut(),
            0,
            &mut len,
        );
    }
    let mut user = vec![0usize; (len as usize).div_ceil(size_of::<usize>())];
    assert_ne!(
        unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                user.as_mut_ptr().cast(),
                len,
                &mut len,
            )
        },
        0
    );
    let sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    assert_ne!(unsafe { EqualSid(owner, sid) }, 0);
    assert_eq!(unsafe { (*acl).AceCount }, 1);
    let mut raw_ace = std::ptr::null_mut();
    assert_ne!(unsafe { GetAce(acl, 0, &mut raw_ace) }, 0);
    let ace = unsafe { &*raw_ace.cast::<ACCESS_ALLOWED_ACE>() };
    assert_eq!(ace.Header.AceType, 0);
    assert_eq!(ace.Header.AceFlags, 0);
    assert_eq!(ace.Mask, 0x001f01ff);
    assert_ne!(
        unsafe { EqualSid((&ace.SidStart as *const u32).cast_mut().cast(), sid) },
        0
    );
}
