use super::*;
use std::{
    ffi::OsStr,
    io::Write,
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    ptr,
};
use windows_sys::Win32::{
    Foundation::*, Security::*, Storage::FileSystem::*, System::Threading::*,
};

fn wide(path: &Path) -> Result<Vec<u16>> {
    let mut text = path.as_os_str().encode_wide().collect::<Vec<_>>();
    if text.contains(&0) {
        return Err(Unavailable);
    }
    text.push(0);
    Ok(text)
}

fn exact_path(file: &File, expected: &Path) -> Result<()> {
    let mut buffer = vec![0u16; 32768];
    let length = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
        )
    } as usize;
    if length == 0 || length >= buffer.len() {
        return Err(Unavailable);
    }
    let actual = PathBuf::from(String::from_utf16(&buffer[..length]).map_err(|_| Unavailable)?);
    if !dunce::simplified(&actual)
        .to_string_lossy()
        .eq_ignore_ascii_case(&expected.to_string_lossy())
    {
        return Err(Unavailable);
    }
    Ok(())
}

// usize buffers provide the alignment required by TOKEN_USER, ACL and SD.
struct Security {
    user: Vec<usize>,
    acl: Vec<usize>,
    descriptor: SECURITY_DESCRIPTOR,
}
impl Security {
    fn new() -> Result<Self> {
        Self::with_access(FILE_ALL_ACCESS)
    }
    fn with_access(access: u32) -> Result<Self> {
        let mut token = ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(Unavailable);
        }
        let token = unsafe { File::from_raw_handle(token) };
        let mut needed = 0;
        unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        if needed == 0 || needed > 65536 {
            return Err(Unavailable);
        }
        let mut user = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                user.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        } == 0
        {
            return Err(Unavailable);
        }
        let sid = unsafe { (*(user.as_ptr().cast::<TOKEN_USER>())).User.Sid };
        let length = unsafe { GetLengthSid(sid) } as usize
            + size_of::<ACL>()
            + size_of::<ACCESS_ALLOWED_ACE>();
        let mut acl = vec![0usize; length.div_ceil(size_of::<usize>())];
        let mut descriptor: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
        let sd = (&mut descriptor as *mut SECURITY_DESCRIPTOR).cast();
        if unsafe {
            InitializeAcl(acl.as_mut_ptr().cast(), length as u32, ACL_REVISION) == 0
                || AddAccessAllowedAce(acl.as_mut_ptr().cast(), ACL_REVISION, access, sid) == 0
                || InitializeSecurityDescriptor(sd, 1) == 0
                || SetSecurityDescriptorOwner(sd, sid, 0) == 0
                || SetSecurityDescriptorDacl(sd, 1, acl.as_ptr().cast(), 0) == 0
                || SetSecurityDescriptorControl(sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED) == 0
        } {
            return Err(Unavailable);
        }
        Ok(Self {
            user,
            acl,
            descriptor,
        })
    }
    fn sid(&self) -> PSID {
        unsafe { (*(self.user.as_ptr().cast::<TOKEN_USER>())).User.Sid }
    }
    fn attributes(&mut self) -> SECURITY_ATTRIBUTES {
        // Keep the backing allocations alive as long as the descriptor is used.
        debug_assert!(!self.acl.is_empty());
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: (&mut self.descriptor as *mut SECURITY_DESCRIPTOR).cast(),
            bInheritHandle: 0,
        }
    }
    fn validate(&self, file: &File, directory: bool) -> Result<()> {
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
            || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
            || (!directory && info.nNumberOfLinks != 1)
        {
            return Err(Unavailable);
        }
        let mut needed = 0;
        let flags = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        unsafe {
            GetKernelObjectSecurity(file.as_raw_handle(), flags, ptr::null_mut(), 0, &mut needed);
        }
        if needed == 0 || needed > 65536 {
            return Err(Unavailable);
        }
        let mut buffer = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        let sd = buffer.as_mut_ptr().cast();
        if unsafe { GetKernelObjectSecurity(file.as_raw_handle(), flags, sd, needed, &mut needed) }
            == 0
        {
            return Err(Unavailable);
        }
        let (mut control, mut revision, mut defaulted, mut present) = (0, 0, 0, 0);
        let mut owner = ptr::null_mut();
        let mut acl = ptr::null_mut();
        if unsafe {
            GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted) == 0
                || owner.is_null()
                || EqualSid(owner, self.sid()) == 0
                || GetSecurityDescriptorControl(sd, &mut control, &mut revision) == 0
                || control & SE_DACL_PROTECTED == 0
                || GetSecurityDescriptorDacl(sd, &mut present, &mut acl, &mut defaulted) == 0
                || present == 0
                || acl.is_null()
                || (*acl).AceCount != 1
        } {
            return Err(Unavailable);
        }
        let mut ace = ptr::null_mut();
        if unsafe { GetAce(acl, 0, &mut ace) } == 0 || ace.is_null() {
            return Err(Unavailable);
        }
        let ace = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
        if ace.Header.AceType != 0
            || ace.Header.AceFlags != 0
            || ace.Mask != FILE_ALL_ACCESS
            || unsafe { EqualSid((&ace.SidStart as *const u32).cast_mut().cast(), self.sid()) } == 0
        {
            return Err(Unavailable);
        }
        Ok(())
    }
}

pub(super) struct Directory {
    path: PathBuf,
    // Holding every ancestor without delete sharing prevents path replacement.
    anchors: Vec<File>,
    security: Security,
}
impl Directory {
    pub(super) fn hold(&self) -> Result<Vec<File>> {
        self.anchors
            .iter()
            .map(|file| file.try_clone().map_err(|_| Unavailable))
            .collect()
    }
    pub(super) fn open(path: &Path, private: bool) -> Result<Self> {
        let security = Security::new()?;
        let mut anchors = Vec::new();
        let mut current = PathBuf::new();
        for component in path.components() {
            current.push(component);
            if !current.has_root() {
                continue;
            }
            let final_part = current == path;
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(final_part)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&current)
                .map_err(|_| Unavailable)?;
            let metadata = file.metadata().map_err(|_| Unavailable)?;
            exact_path(&file, &current)?;
            use std::os::windows::fs::MetadataExt;
            if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                return Err(Unavailable);
            }
            if final_part && private {
                security.validate(&file, true)?;
            }
            anchors.push(file);
        }
        if anchors.is_empty() {
            return Err(Unavailable);
        }
        Ok(Self {
            path: path.to_owned(),
            anchors,
            security,
        })
    }
    fn sync(&self) -> Result<()> {
        self.anchors
            .last()
            .ok_or(Unavailable)?
            .sync_all()
            .map_err(|_| Unavailable)
    }
    pub(super) fn create_directory(mut self, name: &OsStr) -> Result<()> {
        let path = wide(&self.path.join(name))?;
        let attributes = self.security.attributes();
        if unsafe { CreateDirectoryW(path.as_ptr(), &attributes) } == 0 {
            return Err(Unavailable);
        }
        Self::open(&self.path.join(name), true)?;
        self.sync()
    }
    pub(super) fn ensure_child(mut self, name: &OsStr) -> Result<Self> {
        let child = self.path.join(name);
        let path = wide(&child)?;
        let attributes = self.security.attributes();
        if unsafe { CreateDirectoryW(path.as_ptr(), &attributes) } == 0
            && unsafe { GetLastError() } != ERROR_ALREADY_EXISTS
        {
            return Err(Unavailable);
        }
        let directory = Self::open(&child, true)?;
        self.sync()?;
        Ok(directory)
    }
    fn file(&self, name: &OsStr, disposition: u32, write: bool) -> Result<File> {
        self.try_file(name, disposition, write)?.ok_or(Unavailable)
    }
    fn try_file(&self, name: &OsStr, disposition: u32, write: bool) -> Result<Option<File>> {
        let path = wide(&self.path.join(name))?;
        // A descriptor is required only when creating a new file.
        let mut security = Security::new()?;
        let attributes = security.attributes();
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | if write { GENERIC_WRITE } else { 0 },
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &attributes,
                disposition,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            if disposition == OPEN_EXISTING && unsafe { GetLastError() } == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            return Err(Unavailable);
        }
        let file = unsafe { File::from_raw_handle(handle) };
        exact_path(&file, &self.path.join(name))?;
        self.security.validate(&file, false)?;
        if file.metadata().map_err(|_| Unavailable)?.len() > MAX_BYTES as u64 {
            return Err(Unavailable);
        }
        Ok(Some(file))
    }
    pub(super) fn open_optional(&self, name: &OsStr) -> Result<Option<File>> {
        self.try_file(name, OPEN_EXISTING, false)
    }
    pub(super) fn exclusive_readonly(&self, name: &OsStr) -> Result<Option<File>> {
        let path = wide(&self.path.join(name))?;
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return if unsafe { GetLastError() } == ERROR_SHARING_VIOLATION {
                Ok(None)
            } else {
                Err(Unavailable)
            };
        }
        let file = unsafe { File::from_raw_handle(handle) };
        exact_path(&file, &self.path.join(name))?;
        self.security.validate(&file, false)?;
        Ok(Some(file))
    }
    pub(super) fn open_file(&self, name: &OsStr, create: bool) -> Result<File> {
        self.file(
            name,
            if create { OPEN_ALWAYS } else { OPEN_EXISTING },
            create,
        )
    }
    pub(super) fn write(&self, name: &OsStr, bytes: &[u8], replace: bool) -> Result<()> {
        if replace {
            self.open_file(name, false)?;
        }
        let temporary = temporary_name()?;
        let result = (|| {
            let mut file = self.file(&temporary, CREATE_NEW, true)?;
            file.write_all(bytes).map_err(|_| Unavailable)?;
            file.sync_all().map_err(|_| Unavailable)?;
            drop(file);
            let source = wide(&self.path.join(&temporary))?;
            let target = wide(&self.path.join(name))?;
            if unsafe {
                MoveFileExW(
                    source.as_ptr(),
                    target.as_ptr(),
                    MOVEFILE_WRITE_THROUGH
                        | if replace {
                            MOVEFILE_REPLACE_EXISTING
                        } else {
                            0
                        },
                )
            } == 0
            {
                return Err(Unavailable);
            }
            self.sync()
        })();
        // Only our unpredictable, create-new temporary is ever removed.
        let _ = std::fs::remove_file(self.path.join(&temporary));
        result
    }
}

pub(super) fn with_owner_security<T>(
    access: u32,
    create: impl FnOnce(&SECURITY_ATTRIBUTES) -> crate::Result<T>,
) -> crate::Result<T> {
    let mut security = Security::with_access(access).map_err(|_| crate::Error::Storage)?;
    create(&security.attributes())
}
