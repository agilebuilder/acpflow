//! Independent Windows vault-file checks. Synthetic paths and ciphertext only.
#![cfg(windows)]
use acpflow::vault::{
    crypto::Unavailable,
    private_file::{MAX_BYTES, PrivateFile},
};
use std::{
    fs::{File, OpenOptions},
    io::{BufRead, Read, Write},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
fn denied<T>(r: Result<T, Unavailable>) {
    match r {
        Ok(_) => panic!("unsafe file input accepted"),
        Err(e) => {
            assert_eq!(e.to_string(), "vault cryptography unavailable");
            assert_eq!(format!("{e:?}"), "Unavailable");
        }
    }
}
fn sandbox() -> tempfile::TempDir {
    let canonical = std::env::temp_dir().canonicalize().unwrap();
    tempfile::tempdir_in(dunce::simplified(&canonical)).unwrap()
}

struct Case {
    _root: tempfile::TempDir,
    dir: PathBuf,
    path: PathBuf,
}
impl Case {
    fn new() -> Self {
        let root = sandbox();
        let dir = root.path().join("synthetic-private-path-marker");
        PrivateFile::create_directory(&dir).unwrap();
        let path = dir.join("keyring.bin");
        Self {
            _root: root,
            dir,
            path,
        }
    }
    fn cap(&self) -> PrivateFile {
        PrivateFile::new(&self.path).unwrap()
    }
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
fn loosen(path: &Path) {
    let out = Command::new("icacls.exe")
        .arg(path)
        .args(["/grant", "*S-1-1-0:R"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "independent ACL fixture could not be set"
    );
}

#[test]
fn independent_private_acl_size_create_and_foreign_lock() {
    let c = Case::new();
    let slash_path = PathBuf::from(c.path.to_string_lossy().replace('\\', "/"));
    let cap = PrivateFile::new(&slash_path).unwrap();
    let lock = cap.lock().unwrap();
    assert_acl(&c.dir);
    assert_acl(&c.path.with_extension("bin.lock"));
    let full = vec![0x55; MAX_BYTES];
    cap.write(&full, false, &lock).unwrap();
    assert_acl(&c.path);
    assert_eq!(cap.read().unwrap(), full);
    denied(cap.write(b"must not overwrite", false, &lock));
    assert_eq!(cap.read().unwrap(), full);
    denied(cap.write(&vec![0; MAX_BYTES + 1], true, &lock));
    let duplicate = c.cap();
    denied(duplicate.write(b"foreign same path", true, &lock));
    let other = PrivateFile::new(&c.dir.join("other")).unwrap();
    denied(other.write(b"foreign path", false, &lock));
    cap.write(b"new ciphertext", true, &lock).unwrap();
    assert_acl(&c.path);
    assert_eq!(cap.read().unwrap(), b"new ciphertext");
    assert_eq!(std::fs::read_dir(&c.dir).unwrap().count(), 2);
}
#[test]
fn independent_permission_and_oversize_attacks_fail_closed() {
    let c = Case::new();
    let cap = c.cap();
    let lock = cap.lock().unwrap();
    cap.write(b"public fake ciphertext", false, &lock).unwrap();
    loosen(&c.path);
    denied(cap.read());
    denied(cap.write(b"replace permissive", true, &lock));
    drop(lock);
    loosen(&c.path.with_extension("bin.lock"));
    denied(cap.lock());
    let c2 = Case::new();
    loosen(&c2.dir);
    denied(PrivateFile::new(&c2.path));
    let c3 = Case::new();
    let cap = c3.cap();
    let lock = cap.lock().unwrap();
    cap.write(b"small", false, &lock).unwrap();
    OpenOptions::new()
        .write(true)
        .open(&c3.path)
        .unwrap()
        .set_len((MAX_BYTES + 1) as u64)
        .unwrap();
    denied(cap.read());
    denied(cap.write(b"replace oversized", true, &lock));
}
#[test]
fn independent_hard_links_and_repository_paths_are_rejected() {
    let c = Case::new();
    let cap = c.cap();
    let lock = cap.lock().unwrap();
    cap.write(b"sentinel", false, &lock).unwrap();
    std::fs::hard_link(&c.path, c.dir.join("hardlink")).unwrap();
    denied(cap.read());
    denied(cap.write(b"attack", true, &lock));
    assert_eq!(std::fs::read(c.dir.join("hardlink")).unwrap(), b"sentinel");
    let c2 = Case::new();
    let cap = c2.cap();
    let lock = cap.lock().unwrap();
    drop(lock);
    std::fs::hard_link(
        c2.path.with_extension("bin.lock"),
        c2.dir.join("lock-alias"),
    )
    .unwrap();
    denied(cap.lock());
    let repo = sandbox();
    std::fs::write(repo.path().join(".git"), b"synthetic marker").unwrap();
    denied(PrivateFile::create_directory(&repo.path().join("private")));
}
#[test]
fn independent_junction_does_not_touch_external_sentinel() {
    let external = sandbox();
    let sentinel = external.path().join("sentinel");
    std::fs::write(&sentinel, b"must survive").unwrap();
    let parent = sandbox();
    let junction = parent.path().join("junction");
    let out=Command::new("powershell.exe").args(["-NoProfile","-NonInteractive","-Command","$ErrorActionPreference='Stop';New-Item -ItemType Junction -Path $env:INDEPENDENT_LINK -Target $env:INDEPENDENT_TARGET | Out-Null"]).env("INDEPENDENT_LINK",&junction).env("INDEPENDENT_TARGET",external.path()).output().unwrap();
    assert!(out.status.success(), "junction fixture unavailable");
    denied(PrivateFile::create_directory(&junction.join("child")));
    denied(PrivateFile::new(&junction.join("sentinel")));
    std::fs::remove_dir(&junction).unwrap();
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"must survive");
}
#[test]
fn independent_aliases_and_nonfiles_fail_without_sensitive_path_errors() {
    let c = Case::new();
    for name in [
        "NUL",
        "CON.txt",
        "COM1",
        "LPT\u{b2}",
        "tail.",
        "tail ",
        "key:stream",
    ] {
        denied(PrivateFile::new(&c.dir.join(name)));
    }
    denied(PrivateFile::new(Path::new("relative-marker")));
    denied(PrivateFile::new(Path::new(
        r"\\localhost\C$\synthetic-private-path-marker",
    )));
    denied(PrivateFile::new(Path::new(
        r"\\?\C:\synthetic-private-path-marker",
    )));
    denied(PrivateFile::new(&c.dir.join("..\\bad")));
    let dir_target = c.dir.join("target-directory");
    std::fs::create_dir(&dir_target).unwrap();
    let cap = PrivateFile::new(&dir_target).unwrap();
    denied(cap.read());
    let lock = cap.lock().unwrap();
    denied(cap.write(b"bad", true, &lock));
    denied(cap.write(b"bad", false, &lock));
    let missing = c.cap();
    denied(missing.read());
}
#[test]
fn independent_atomic_replace_is_whole_or_reconciled_under_external_holders() {
    let c = Case::new();
    let cap = c.cap();
    let lock = cap.lock().unwrap();
    let old = vec![1; MAX_BYTES];
    let new = vec![2; MAX_BYTES];
    cap.write(&old, false, &lock).unwrap();
    let mut held = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(&c.path)
        .unwrap();
    let replacement = cap.write(&new, true, &lock);
    let mut bytes = Vec::new();
    held.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, old);
    let observed = cap.read().unwrap();
    if replacement.is_ok() {
        assert_eq!(observed, new);
    } else {
        assert!(observed == old || observed == new);
    }
    drop(held);
    cap.write(&new, true, &lock).unwrap();
    assert_eq!(cap.read().unwrap(), new);
    let held = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(&c.path)
        .unwrap();
    denied(cap.write(b"sharing-conflict", true, &lock));
    assert_eq!(cap.read().unwrap(), new);
    assert_eq!(std::fs::read_dir(&c.dir).unwrap().count(), 2);
    drop(held);
    cap.write(b"after conflict", true, &lock).unwrap();
    assert_eq!(cap.read().unwrap(), b"after conflict");
}
#[test]
#[ignore = "private child entry; parent invokes the actor"]
fn independent_private_lock_actor() {
    let path = std::env::var_os("ACPFLOW_INDEPENDENT_PRIVATE_FILE").unwrap();
    let cap = PrivateFile::new(Path::new(&path)).unwrap();
    let lock = cap.lock().unwrap();
    println!("INDEPENDENT_LOCK_READY");
    std::io::stdout().flush().unwrap();
    let mut s = String::new();
    std::io::stdin().read_line(&mut s).unwrap();
    assert_eq!(s.trim(), "release");
    drop(lock);
}
#[test]
fn independent_cross_process_lock_has_one_owner_and_exit_releases() {
    let c = Case::new();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "independent_private_lock_actor",
            "--ignored",
            "--nocapture",
        ])
        .env("ACPFLOW_INDEPENDENT_PRIVATE_FILE", &c.path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        for s in std::io::BufReader::new(stdout).lines() {
            if s.unwrap() == "INDEPENDENT_LOCK_READY" {
                tx.send(()).unwrap();
            }
        }
    });
    if let Err(e) = rx.recv_timeout(Duration::from_secs(30)) {
        let _ = child.kill();
        let _ = child.wait();
        panic!("lock actor watchdog: {e}")
    };
    let file = File::options()
        .read(true)
        .write(true)
        .open(c.path.with_extension("bin.lock"))
        .unwrap();
    assert!(fs2::FileExt::try_lock_exclusive(&file).is_err());
    writeln!(child.stdin.take().unwrap(), "release").unwrap();
    assert!(child.wait().unwrap().success());
    reader.join().unwrap();
    fs2::FileExt::try_lock_exclusive(&file).unwrap();
    fs2::FileExt::unlock(&file).unwrap();
    drop(file);
    let cap = c.cap();
    let lock = cap.lock().unwrap();
    cap.write(b"after child", false, &lock).unwrap();
    assert_eq!(cap.read().unwrap(), b"after child");
}

#[test]
fn independent_optional_read_distinguishes_missing_from_unsafe_existing_objects() {
    let c = Case::new();
    let cap = c.cap();
    assert_eq!(cap.read_if_exists().unwrap(), None);
    denied(cap.read());
    let lock = cap.lock().unwrap();
    cap.write(b"synthetic ciphertext", false, &lock).unwrap();
    assert_eq!(
        cap.read_if_exists().unwrap(),
        Some(b"synthetic ciphertext".to_vec())
    );
    loosen(&c.path);
    denied(cap.read_if_exists());
    let c2 = Case::new();
    let cap = c2.cap();
    let lock = cap.lock().unwrap();
    cap.write(b"linked", false, &lock).unwrap();
    std::fs::hard_link(&c2.path, c2.dir.join("alias")).unwrap();
    denied(cap.read_if_exists());
    let c3 = Case::new();
    let cap = c3.cap();
    let lock = cap.lock().unwrap();
    cap.write(b"small", false, &lock).unwrap();
    OpenOptions::new()
        .write(true)
        .open(&c3.path)
        .unwrap()
        .set_len((MAX_BYTES + 1) as u64)
        .unwrap();
    denied(cap.read_if_exists());
    let c4 = Case::new();
    std::fs::create_dir(&c4.path).unwrap();
    let cap = c4.cap();
    denied(cap.read_if_exists());
}
