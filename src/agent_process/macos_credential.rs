//! Empty original-object credentials. Closing a parent reference never unlocks
//! the open-file-description inherited by the trusted VM launcher.
use super::macos_model::{Directory, Object};
use super::macos_records::Witness;
use crate::{Error, Result};
use std::{
    ffi::CString,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path},
};

pub struct DirectoryCap {
    file: File,
    identity: Directory,
}
pub struct EmptyGuard {
    file: File,
    identity: Object,
}
pub struct WitnessFile {
    file: File,
    identity: Object,
}
pub enum Presence {
    Held,
    Vacant(EmptyGuard),
}

fn opened(fd: RawFd) -> Result<File> {
    if fd < 0 {
        Err(Error::Storage)
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}
fn directory(file: &File, private: bool) -> Result<std::fs::Metadata> {
    let meta = file.metadata().map_err(|_| Error::Storage)?;
    let uid = unsafe { libc::geteuid() };
    if uid == 0
        || !meta.is_dir()
        || (meta.uid() != 0 && meta.uid() != uid)
        || meta.mode() & 0o22 != 0
        || (private && (meta.uid() != uid || meta.mode() & 0o7777 != 0o700))
    {
        return Err(Error::Corrupt);
    }
    Ok(meta)
}
fn walk(path: &Path) -> Result<File> {
    if !path.is_absolute() || path.to_str().is_none() {
        return Err(Error::Corrupt);
    }
    Directory {
        path: path.to_str().ok_or(Error::Corrupt)?.to_owned(),
        device: 0,
        inode: 1,
    }
    .validate()
    .map_err(|_| Error::Corrupt)?;
    let mut current = opened(unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    })?;
    directory(&current, false)?;
    for part in path.components() {
        let name = match part {
            Component::RootDir => continue,
            Component::Normal(name) => name,
            _ => return Err(Error::Corrupt),
        };
        let name = CString::new(name.as_bytes()).map_err(|_| Error::Corrupt)?;
        current = opened(unsafe {
            libc::openat(
                current.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
        directory(&current, false)?;
    }
    directory(&current, true)?;
    Ok(current)
}
fn sync(file: &File) -> Result<()> {
    if unsafe { libc::fsync(file.as_raw_fd()) } == 0 {
        Ok(())
    } else {
        Err(Error::Storage)
    }
}
fn original(file: &File, expected: Option<Object>) -> Result<Object> {
    let m = file.metadata().map_err(|_| Error::Storage)?;
    let id = Object {
        device: m.dev(),
        inode: m.ino(),
    };
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o7777 != 0o600
        || m.nlink() != 1
        || m.size() != 0
        || id.inode == 0
        || expected.is_some_and(|expected| expected != id)
    {
        return Err(Error::Corrupt);
    }
    Ok(id)
}
impl DirectoryCap {
    /// Parent must already be a private, trusted database-side directory. This
    /// creates one new nonce leaf and never adopts or overwrites an old case.
    pub fn create(parent: &Path, nonce: &str) -> Result<Self> {
        if !super::valid_nonce(nonce) {
            return Err(Error::Corrupt);
        }
        let root = walk(parent)?;
        let leaf = format!(
            "case-{}",
            uuid::Uuid::parse_str(nonce)
                .map_err(|_| Error::Corrupt)?
                .simple()
        );
        let name = CString::new(leaf.as_bytes()).map_err(|_| Error::Corrupt)?;
        if unsafe { libc::mkdirat(root.as_raw_fd(), name.as_ptr(), 0o700) } != 0 {
            return Err(Error::Storage);
        }
        let file = opened(unsafe {
            libc::openat(
                root.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
        let m = directory(&file, true)?;
        let path = parent.join(leaf).to_str().ok_or(Error::Corrupt)?.to_owned();
        sync(&root)?;
        Ok(Self {
            file,
            identity: Directory {
                path,
                device: m.dev(),
                inode: m.ino(),
            },
        })
    }
    pub fn recover(expected: &Directory) -> Result<Self> {
        expected.validate().map_err(|_| Error::Corrupt)?;
        let file = walk(Path::new(&expected.path))?;
        let m = directory(&file, true)?;
        if m.dev() != expected.device || m.ino() != expected.inode {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            file,
            identity: expected.clone(),
        })
    }
    pub fn identity(&self) -> &Directory {
        &self.identity
    }
    fn authenticated_directory(&self) -> Result<File> {
        let held = directory(&self.file, true)?;
        if held.dev() != self.identity.device || held.ino() != self.identity.inode {
            return Err(Error::Corrupt);
        }
        Ok(Self::recover(&self.identity)?.file)
    }
    pub fn create_credential(&self) -> Result<EmptyGuard> {
        let directory = self.authenticated_directory()?;
        let file = opened(unsafe {
            libc::openat(
                directory.as_raw_fd(),
                c"credential".as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        })?;
        let identity = original(&file, None)?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(Error::Storage);
        }
        sync(&file)?;
        sync(&directory)?;
        Ok(EmptyGuard { file, identity })
    }
    pub fn create_witness(&self) -> Result<WitnessFile> {
        let directory = self.authenticated_directory()?;
        let file = opened(unsafe {
            libc::openat(
                directory.as_raw_fd(),
                c"witness".as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        })?;
        let identity = original(&file, None)?;
        sync(&file)?;
        sync(&directory)?;
        Ok(WitnessFile { file, identity })
    }
    /// Empty is not an exit proof. Missing, replaced or partial objects are
    /// errors; no new object is adopted and no responsibility is released.
    pub fn read_witness(&self, expected: Object) -> Result<Option<Witness>> {
        expected.validate().map_err(|_| Error::Corrupt)?;
        let directory = self.authenticated_directory()?;
        let mut file = opened(unsafe {
            libc::openat(
                directory.as_raw_fd(),
                c"witness".as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        })?;
        let before = witness_identity(&file, expected)?;
        if before.len() == 0 {
            return Ok(None);
        }
        let mut bytes = Vec::new();
        (&mut file)
            .take((super::macos_model::CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Storage)?;
        let after = witness_identity(&file, expected)?;
        if bytes.len() as u64 != before.len()
            || before.len() != after.len()
            || before.mtime() != after.mtime()
            || before.mtime_nsec() != after.mtime_nsec()
            || before.ctime() != after.ctime()
            || before.ctime_nsec() != after.ctime_nsec()
        {
            return Err(Error::Corrupt);
        }
        let record = Witness::parse(&bytes)?;
        if record.credential == expected {
            return Err(Error::Corrupt);
        }
        Ok(Some(record))
    }
    pub fn observe(&self, expected: Object) -> Result<Presence> {
        expected.validate().map_err(|_| Error::Corrupt)?;
        let directory = self.authenticated_directory()?;
        let file = opened(unsafe {
            libc::openat(
                directory.as_raw_fd(),
                c"credential".as_ptr(),
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })?;
        let identity = original(&file, Some(expected))?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Presence::Vacant(EmptyGuard { file, identity }));
        }
        if std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock {
            Ok(Presence::Held)
        } else {
            Err(Error::Storage)
        }
    }
}
fn witness_identity(file: &File, expected: Object) -> Result<std::fs::Metadata> {
    let m = file.metadata().map_err(|_| Error::Storage)?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o7777 != 0o600
        || m.nlink() != 1
        || m.dev() != expected.device
        || m.ino() != expected.inode
        || m.len() > super::macos_model::CONFIG_BYTES as u64
    {
        return Err(Error::Corrupt);
    }
    Ok(m)
}
impl WitnessFile {
    pub fn identity(&self) -> Object {
        self.identity
    }
    pub fn raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
    /// Adopt the already inherited original FD in the trusted child only.
    pub fn from_inherited(file: File, expected: Object) -> Result<Self> {
        expected.validate().map_err(|_| Error::Corrupt)?;
        if witness_identity(&file, expected)?.len() != 0 {
            return Err(Error::Corrupt);
        }
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
        if flags < 0
            || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) }
                != 0
        {
            return Err(Error::Storage);
        }
        Ok(Self {
            file,
            identity: expected,
        })
    }
    pub fn write_once(&mut self, record: &Witness) -> Result<()> {
        record.validate()?;
        if record.credential == self.identity
            || witness_identity(&self.file, self.identity)?.len() != 0
        {
            return Err(Error::Corrupt);
        }
        let bytes = serde_json::to_vec(record).map_err(|_| Error::Corrupt)?;
        if bytes.len() > super::macos_model::CONFIG_BYTES {
            return Err(Error::Corrupt);
        }
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|_| Error::Storage)?;
        self.file.write_all(&bytes).map_err(|_| Error::Storage)?;
        sync(&self.file)?;
        if witness_identity(&self.file, self.identity)?.len() != bytes.len() as u64 {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
}
impl EmptyGuard {
    pub fn identity(&self) -> Object {
        self.identity
    }
    /// Reauthenticate the retained original FD and its current directory entry
    /// without taking a second OFD lock or trusting the cached numeric identity.
    pub fn verify(&self, directory: &DirectoryCap) -> Result<()> {
        original(&self.file, Some(self.identity))?;
        let parent = directory.authenticated_directory()?;
        let current = opened(unsafe {
            libc::openat(
                parent.as_raw_fd(),
                c"credential".as_ptr(),
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        })?;
        original(&current, Some(self.identity))?;
        Ok(())
    }
    /// Stays CLOEXEC in the controller. Only the trusted child pre_exec may
    /// clear its own descriptor flag; never make a parent descriptor inheritable.
    pub fn raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}
// No Drop unlock and no clone: std File drop closes only this OFD reference.
// No cleanup/deletion API is available before a genuine confirmed Closed token.

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn original_ofd_remains_held_after_parent_reference_closes() {
        let parent = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(std::env::current_dir().unwrap())
            .unwrap();
        let dir = DirectoryCap::create(parent.path(), &uuid::Uuid::new_v4().to_string()).unwrap();
        let first = dir.create_credential().unwrap();
        let id = first.identity();
        assert_eq!(
            unsafe { libc::fcntl(first.raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
            libc::FD_CLOEXEC
        );
        assert!(matches!(dir.observe(id).unwrap(), Presence::Held));
        let inherited = first.file.try_clone().unwrap();
        drop(first);
        assert!(matches!(dir.observe(id).unwrap(), Presence::Held));
        drop(inherited);
        let vacancy = match dir.observe(id).unwrap() {
            Presence::Vacant(v) => v,
            Presence::Held => panic!("original OFD still held"),
        };
        assert!(matches!(dir.observe(id).unwrap(), Presence::Held));
        drop(vacancy);
        assert!(matches!(dir.observe(id).unwrap(), Presence::Vacant(_)));
        let mut wrong = id;
        wrong.inode ^= 1;
        assert!(dir.observe(wrong).is_err());
    }
}
