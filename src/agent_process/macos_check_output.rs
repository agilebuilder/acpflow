//! Exclusive publication of a completed qualification, never an execution permit.
//! Failed staging files are retained; cleanup must not race and unlink another object.
use super::{
    macos_check_run::CompletedCheck,
    macos_files::secure_directory,
    macos_model::{Asset, Object},
};
use crate::{Error, Result};
use std::{
    ffi::CString,
    fs::File,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
};

pub(super) struct Output {
    path: PathBuf,
    parent_path: PathBuf,
    parent: File,
    parent_object: Object,
    parent_uid: u32,
    parent_mode: u32,
    name: CString,
    check_root: PathBuf,
}
#[derive(Clone, Copy)]
enum Step {
    BeforeWrite,
    BeforeFileSync,
    BeforeRename,
    AfterRename,
    BeforeDirectorySync,
    AfterDirectorySync,
}
fn storage<T>(value: std::io::Result<T>) -> Result<T> {
    value.map_err(|_| Error::Storage)
}
fn object(file: &File) -> Result<Object> {
    let m = storage(file.metadata())?;
    Ok(Object {
        device: m.dev(),
        inode: m.ino(),
    })
}
impl Output {
    pub(super) fn new(path: &Path) -> Result<Self> {
        let text = path.to_str().ok_or(Error::Configuration)?;
        if !path.is_absolute()
            || text.len() > 4096
            || text.contains('\0')
            || text.contains("//")
            || text == "/"
            || text[1..]
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
        {
            return Err(Error::Configuration);
        }
        let parent_path = path.parent().ok_or(Error::Configuration)?.to_owned();
        let filename = path.file_name().ok_or(Error::Configuration)?;
        if filename.as_bytes().is_empty() || filename.as_bytes().len() > 255 {
            return Err(Error::Configuration);
        }
        let name = CString::new(filename.as_bytes()).map_err(|_| Error::Configuration)?;
        let parent = secure_directory(&parent_path)?;
        let parent_object = object(&parent)?;
        let parent_metadata = storage(parent.metadata())?;
        let parent_uid = parent_metadata.uid();
        let parent_mode = parent_metadata.mode();
        let directory_name = format!(".acpflow-vm-check-{}", uuid::Uuid::new_v4());
        let check_root = parent_path.join(&directory_name);
        let result = Self {
            path: path.into(),
            parent_path,
            parent,
            parent_object,
            parent_uid,
            parent_mode,
            name,
            check_root,
        };
        result.unoccupied()?;
        let name = CString::new(directory_name).map_err(|_| Error::Configuration)?;
        if unsafe { libc::mkdirat(result.parent.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
            return Err(Error::Storage);
        }
        result.verify_parent()?;
        let root = secure_directory(&result.check_root)?;
        let mut expected = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe {
            libc::fstatat(
                result.parent.as_raw_fd(),
                name.as_ptr(),
                expected.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(Error::Storage);
        }
        let expected = unsafe { expected.assume_init() };
        let actual = object(&root)?;
        if actual.device != expected.st_dev as u64
            || actual.inode != expected.st_ino
            || storage(root.metadata())?.mode() & 0o777 != 0o700
        {
            return Err(Error::Configuration);
        }
        storage(result.parent.sync_all())?;
        Ok(result)
    }
    pub(super) fn check_root(&self) -> &Path {
        &self.check_root
    }
    fn verify_parent(&self) -> Result<()> {
        let current = secure_directory(&self.parent_path)?;
        if object(&current)? != self.parent_object || object(&self.parent)? != self.parent_object {
            return Err(Error::Configuration);
        }
        let old = storage(self.parent.metadata())?;
        let new = storage(current.metadata())?;
        if old.uid() != self.parent_uid
            || new.uid() != self.parent_uid
            || old.mode() != self.parent_mode
            || new.mode() != self.parent_mode
            || old.mode() & 0o22 != 0
        {
            return Err(Error::Configuration);
        }
        Ok(())
    }
    fn unoccupied(&self) -> Result<()> {
        self.verify_parent()?;
        let mut state = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe {
            libc::fstatat(
                self.parent.as_raw_fd(),
                self.name.as_ptr(),
                state.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
        {
            return Err(Error::Conflict);
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT) {
            return Err(Error::Storage);
        }
        Ok(())
    }
    fn verify_entry(&self, name: &CString, original: &File, expected: &[u8]) -> Result<()> {
        self.verify_parent()?;
        let descriptor = unsafe {
            libc::openat(
                self.parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if descriptor < 0 {
            return Err(Error::Configuration);
        }
        let mut current = unsafe { File::from_raw_fd(descriptor) };
        let before = storage(original.metadata())?;
        let identity = |m: &std::fs::Metadata| {
            (
                m.dev(),
                m.ino(),
                m.uid(),
                m.mode(),
                m.nlink(),
                m.len(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
            )
        };
        if !before.is_file()
            || before.nlink() != 1
            || before.uid() != unsafe { libc::geteuid() }
            || before.mode() & 0o7777 != 0o400
            || before.len() != expected.len() as u64
            || identity(&storage(current.metadata())?) != identity(&before)
        {
            return Err(Error::Configuration);
        }
        let mut bytes = Vec::new();
        storage(
            (&mut current)
                .take((expected.len() + 1) as u64)
                .read_to_end(&mut bytes),
        )?;
        let mut entry = std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe {
            libc::fstatat(
                self.parent.as_raw_fd(),
                name.as_ptr(),
                entry.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(Error::Configuration);
        }
        let entry = unsafe { entry.assume_init() };
        if bytes != expected
            || identity(&storage(original.metadata())?) != identity(&before)
            || identity(&storage(current.metadata())?) != identity(&before)
            || entry.st_dev as u64 != before.dev()
            || entry.st_ino != before.ino()
        {
            return Err(Error::Configuration);
        }
        self.verify_parent()
    }
    pub(super) fn publish(self, completed: CompletedCheck) -> Result<Asset> {
        if completed.case_directory().parent() != Some(&self.check_root) {
            return Err(Error::Corrupt);
        }
        let qualification = completed.qualification()?;
        let bytes = crate::event::canonical_encode(&qualification)?.into_bytes();
        self.write_encoded(&bytes, |_| Ok(()))?;
        // completed and its original exclusive vacancy guard stay alive through
        // both file and directory durability confirmation. No automatic profile update.
        Ok(Asset {
            path: self.path.to_str().ok_or(Error::Configuration)?.into(),
            bytes: bytes.len() as u64,
            sha256: crate::event::digest(&bytes),
        })
    }
    fn write_encoded(&self, bytes: &[u8], mut step: impl FnMut(Step) -> Result<()>) -> Result<()> {
        if bytes.is_empty() || bytes.len() > super::macos_model::CONFIG_BYTES {
            return Err(Error::Configuration);
        }
        self.unoccupied()?;
        let temporary = CString::new(format!(
            ".acpflow-qualification-{}.tmp",
            uuid::Uuid::new_v4()
        ))
        .map_err(|_| Error::Configuration)?;
        let fd = unsafe {
            libc::openat(
                self.parent.as_raw_fd(),
                temporary.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(Error::Storage);
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        step(Step::BeforeWrite)?;
        storage(file.write_all(bytes))?;
        if unsafe { libc::fchmod(fd, 0o400) } != 0 {
            return Err(Error::Storage);
        }
        let metadata = storage(file.metadata())?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.len() != bytes.len() as u64
        {
            return Err(Error::Configuration);
        }
        step(Step::BeforeFileSync)?;
        storage(file.sync_all())?;
        if unsafe { libc::fcntl(fd, libc::F_FULLFSYNC) } != 0 {
            return Err(Error::Storage);
        }
        self.unoccupied()?;
        step(Step::BeforeRename)?;
        self.verify_entry(&temporary, &file, bytes)?;
        if unsafe {
            libc::renameatx_np(
                self.parent.as_raw_fd(),
                temporary.as_ptr(),
                self.parent.as_raw_fd(),
                self.name.as_ptr(),
                libc::RENAME_EXCL,
            )
        } != 0
        {
            return Err(Error::Storage);
        }
        // Past this point an error is publication-unknown. Do not unlink the
        // destination, retry, adopt it, or claim readback proves durable commit.
        let confirmed = (|| {
            step(Step::AfterRename)?;
            self.verify_entry(&self.name, &file, bytes)?;
            step(Step::BeforeDirectorySync)?;
            storage(self.parent.sync_all())?;
            step(Step::AfterDirectorySync)?;
            self.verify_entry(&self.name, &file, bytes)?;
            Ok(())
        })();
        confirmed
            .map_err(|_: Error| Error::Definition("qualification publication unconfirmed".into()))
    }
}

#[cfg(test)]
mod root_publication_tests {
    use super::*;
    fn fixture() -> tempfile::TempDir {
        tempfile::tempdir_in(std::fs::canonicalize(std::env::current_dir().unwrap()).unwrap())
            .unwrap()
    }
    #[test]
    fn root_public_io_roundtrip_is_readonly_and_not_overwritten() {
        let directory = fixture();
        let target = directory.path().join("public-io.json");
        let output = Output::new(&target).unwrap();
        output
            .write_encoded(b"public IO only, not a qualification", |_| Ok(()))
            .unwrap();
        assert_eq!(
            std::fs::read(&target).unwrap(),
            b"public IO only, not a qualification"
        );
        assert_eq!(std::fs::metadata(&target).unwrap().mode() & 0o7777, 0o400);
        assert!(Output::new(&target).is_err());
    }
    #[test]
    fn root_publish_unknown_is_not_reported_as_success_or_adopted() {
        for after_rename in [false, true] {
            let directory = fixture();
            let target = directory.path().join("public-io.json");
            let output = Output::new(&target).unwrap();
            let result = output.write_encoded(b"not a capability", |step| {
                if matches!(
                    (after_rename, step),
                    (false, Step::BeforeRename) | (true, Step::BeforeDirectorySync)
                ) {
                    Err(Error::Storage)
                } else {
                    Ok(())
                }
            });
            assert!(result.is_err());
            assert_eq!(target.exists(), after_rename);
            if after_rename {
                assert!(Output::new(&target).is_err());
            }
        }
    }
}
