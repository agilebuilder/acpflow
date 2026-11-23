//! Descriptor-relative Linux cgroup v2 operations; never host delegation setup.
use super::{LinuxIdentity, LinuxRoot, linux_group_name, valid_nonce};
use crate::{Error, Result};
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Component, Path, PathBuf},
    sync::Arc,
};

fn io<T>(value: std::io::Result<T>) -> Result<T> {
    value.map_err(|_| Error::Storage)
}
fn name(value: &std::ffi::OsStr) -> Result<CString> {
    CString::new(value.as_bytes()).map_err(|_| Error::Configuration)
}
pub(super) fn open_at(parent: &File, leaf: &std::ffi::OsStr, flags: i32) -> Result<File> {
    let leaf = name(leaf)?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(Error::Storage);
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
pub(super) fn directory(path: &Path) -> Result<(File, Vec<File>)> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(Error::Configuration);
    }
    let mut current = io(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open("/"))?;
    let mut anchors = Vec::new();
    for component in path.components() {
        if let Component::Normal(leaf) = component {
            let next = open_at(&current, leaf, libc::O_RDONLY | libc::O_DIRECTORY)?;
            anchors.push(current);
            current = next;
        }
    }
    Ok((current, anchors))
}
fn text(parent: &File, leaf: &str) -> Result<String> {
    let file = open_at(parent, leaf.as_ref(), libc::O_RDONLY)?;
    let mut bytes = Vec::new();
    io(file.take(16_385).read_to_end(&mut bytes))?;
    if bytes.len() > 16_384 {
        return Err(Error::Corrupt);
    }
    String::from_utf8(bytes).map_err(|_| Error::Corrupt)
}
pub(super) fn boot() -> Result<String> {
    let value = io(std::fs::read_to_string("/proc/sys/kernel/random/boot_id"))?
        .trim()
        .to_owned();
    if !valid_nonce(&value) {
        return Err(Error::Corrupt);
    }
    Ok(value)
}
pub(super) fn identity(file: &File) -> Result<LinuxIdentity> {
    let metadata = io(file.metadata())?;
    let info = io(std::fs::read_to_string(format!(
        "/proc/self/fdinfo/{}",
        file.as_raw_fd()
    )))?;
    let mount = info
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))
        .ok_or(Error::Corrupt)?
        .trim()
        .parse::<u64>()
        .map_err(|_| Error::Corrupt)?;
    if mount == 0 || metadata.ino() == 0 {
        return Err(Error::Corrupt);
    }
    Ok(LinuxIdentity {
        boot: boot()?,
        mount,
        device: metadata.dev(),
        inode: metadata.ino(),
    })
}
fn cgroup2(file: &File) -> Result<()> {
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(Error::Storage);
    }
    if unsafe { stat.assume_init() }.f_type as u64 != 0x6367_7270 {
        return Err(Error::Configuration);
    }
    Ok(())
}
fn mount_path(value: &str) -> Result<PathBuf> {
    let mut result = Vec::new();
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' {
            let code = bytes.get(index + 1..index + 4).ok_or(Error::Corrupt)?;
            if !code.iter().all(|b| matches!(b, b'0'..=b'7')) {
                return Err(Error::Corrupt);
            }
            let number = (code[0] - b'0') as u16 * 64
                + (code[1] - b'0') as u16 * 8
                + (code[2] - b'0') as u16;
            result.push(u8::try_from(number).map_err(|_| Error::Corrupt)?);
            index += 4;
        } else {
            result.push(bytes[index]);
            index += 1;
        }
    }
    Ok(PathBuf::from(
        String::from_utf8(result).map_err(|_| Error::Corrupt)?,
    ))
}
fn preplaced(path: &Path, mount: u64) -> Result<()> {
    let info = io(std::fs::read_to_string("/proc/self/mountinfo"))?;
    let mut expected = None;
    for line in info.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields
            .first()
            .is_some_and(|v| v.parse::<u64>().ok() == Some(mount))
        {
            let mount_root = mount_path(fields.get(3).ok_or(Error::Corrupt)?)?;
            let point = mount_path(fields.get(4).ok_or(Error::Corrupt)?)?;
            let relative = path.strip_prefix(point).map_err(|_| Error::Configuration)?;
            expected = Some(mount_root.join(relative));
            break;
        }
    }
    let expected = expected.ok_or(Error::Configuration)?;
    let membership = io(std::fs::read_to_string("/proc/self/cgroup"))?;
    let mut lines = membership.lines();
    let current = lines
        .next()
        .and_then(|s| s.strip_prefix("0::"))
        .ok_or(Error::Configuration)?;
    if lines.next().is_some() || !Path::new(current).starts_with(expected) {
        return Err(Error::Configuration);
    }
    Ok(())
}

pub(crate) struct Domain {
    pub(crate) root: LinuxRoot,
    file: File,
    _anchors: Vec<File>,
    uid: u32,
}
impl Domain {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let uid = unsafe { libc::geteuid() };
        if uid == 0 || uid != unsafe { libc::getuid() } {
            return Err(Error::Configuration);
        }
        let path: PathBuf = path.components().collect();
        let (file, anchors) = directory(&path)?;
        cgroup2(&file)?;
        if io(file.metadata())?.uid() != uid || text(&file, "cgroup.type")?.trim() != "domain" {
            return Err(Error::Configuration);
        }
        let actual = identity(&file)?;
        preplaced(&path, actual.mount)?;
        let _migration = open_at(&file, "cgroup.procs".as_ref(), libc::O_WRONLY)?;
        // The domain itself contains the driver and other cells. Never request
        // its kill authority; only prove interface existence here. Actual kill
        // permission is validated on the newly created launch cell.
        let _kill_interface = open_at(&file, "cgroup.kill".as_ref(), libc::O_PATH)?;
        let dot = name(".".as_ref())?;
        if unsafe {
            libc::faccessat(
                file.as_raw_fd(),
                dot.as_ptr(),
                libc::W_OK | libc::X_OK,
                libc::AT_EACCESS,
            )
        } != 0
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            root: LinuxRoot {
                path: path.to_str().ok_or(Error::Configuration)?.into(),
                identity: actual,
            },
            file,
            _anchors: anchors,
            uid,
        })
    }
    pub(super) fn recorded(root: &LinuxRoot, uid: u32) -> Result<Self> {
        let domain = Self::open(Path::new(&root.path))?;
        if domain.root != *root || domain.uid != uid {
            return Err(Error::Corrupt);
        }
        Ok(domain)
    }
    fn verify(&self) -> Result<()> {
        let (file, _) = directory(Path::new(&self.root.path))?;
        cgroup2(&file)?;
        if identity(&file)? != self.root.identity || io(file.metadata())?.uid() != self.uid {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
    pub(super) fn create(self: &Arc<Self>, nonce: &str) -> Result<Cell> {
        self.verify()?;
        let leaf = linux_group_name(nonce)?;
        let encoded = name(leaf.as_ref())?;
        if unsafe { libc::mkdirat(self.file.as_raw_fd(), encoded.as_ptr(), 0o700) } != 0 {
            return Err(Error::Storage);
        }
        self.cell(nonce, None)
    }
    pub(super) fn cell(
        self: &Arc<Self>,
        nonce: &str,
        expected: Option<&LinuxIdentity>,
    ) -> Result<Cell> {
        self.verify()?;
        let leaf = linux_group_name(nonce)?;
        let file = open_at(
            &self.file,
            leaf.as_ref(),
            libc::O_RDONLY | libc::O_DIRECTORY,
        )?;
        cgroup2(&file)?;
        let actual = identity(&file)?;
        if expected.is_some_and(|e| *e != actual)
            || io(file.metadata())?.uid() != self.uid
            || text(&file, "cgroup.type")?.trim() != "domain"
        {
            return Err(Error::Corrupt);
        }
        let _kill = open_at(&file, "cgroup.kill".as_ref(), libc::O_WRONLY)?;
        Ok(Cell {
            domain: self.clone(),
            file,
            identity: actual,
            nonce: nonce.into(),
        })
    }
}
pub(super) struct Cell {
    pub(super) domain: Arc<Domain>,
    file: File,
    pub(super) identity: LinuxIdentity,
    nonce: String,
}
impl Cell {
    pub(super) fn verify(&self) -> Result<()> {
        self.domain.verify()?;
        let other = self.domain.cell(&self.nonce, Some(&self.identity))?;
        if identity(&self.file)? != other.identity {
            return Err(Error::Corrupt);
        }
        Ok(())
    }
    pub(super) fn join_handle(&self) -> Result<File> {
        self.verify()?;
        open_at(&self.file, "cgroup.procs".as_ref(), libc::O_WRONLY)
    }
    pub(super) fn member(&self, pid: u32) -> Result<bool> {
        self.verify()?;
        text(&self.file, "cgroup.procs")?
            .split_whitespace()
            .map(|s| s.parse::<u32>().map_err(|_| Error::Corrupt))
            .collect::<Result<Vec<_>>>()
            .map(|pids| pids.contains(&pid))
    }
    pub(super) fn kill(&self) -> Result<()> {
        self.verify()?;
        let mut file = open_at(&self.file, "cgroup.kill".as_ref(), libc::O_WRONLY)?;
        io(file.write_all(b"1"))
    }
    pub(super) fn empty(&self) -> Result<bool> {
        self.verify()?;
        let contents = text(&self.file, "cgroup.events")?;
        let mut values = contents
            .lines()
            .filter_map(|line| line.strip_prefix("populated "));
        let value = values.next().ok_or(Error::Corrupt)?;
        if values.next().is_some() {
            return Err(Error::Corrupt);
        }
        match value {
            "0" => Ok(true),
            "1" => Ok(false),
            _ => Err(Error::Corrupt),
        }
    }
    pub(super) fn remove_empty(&self) -> Result<()> {
        if !self.empty()? {
            return Err(Error::Busy);
        }
        let leaf = name(linux_group_name(&self.nonce)?.as_ref())?;
        if unsafe {
            libc::unlinkat(
                self.domain.file.as_raw_fd(),
                leaf.as_ptr(),
                libc::AT_REMOVEDIR,
            )
        } != 0
        {
            return Err(Error::Storage);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ordinary_directory_and_symlink_never_supply_delegation() {
        let directory = tempfile::tempdir().unwrap();
        assert!(Domain::open(directory.path()).is_err());
        let alias = directory.path().join("link");
        std::os::unix::fs::symlink(directory.path(), &alias).unwrap();
        assert!(Domain::open(&alias).is_err());
        assert!(Domain::open(Path::new("relative")).is_err());
    }
}
