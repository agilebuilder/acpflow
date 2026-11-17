//! Explicit Windows test observation, never a JS interface or execution permit.
#[cfg(test)]
#[path = "../../tests/support/independent_vm_progress.rs"]
mod independent_vm_progress;

use crate::{Error, Result};
use serde::Serialize;
use std::{
    io,
    mem::{align_of, size_of},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle},
    ptr::{NonNull, null},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering::SeqCst},
    },
};
use windows_sys::Win32::{
    Foundation::{GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE},
    System::Memory::*,
};

const BYTES: usize = 4096;
const MAGIC: u64 = 0x4143_5056_4d50_3031;
#[repr(C, align(64))]
struct Fields {
    magic: u64,
    version: u64,
    bytes: u64,
    generation: AtomicU64,
    active: AtomicU64,
    progress: AtomicU64,
}
const _: () = assert!(size_of::<Fields>() <= BYTES);

struct Budget {
    capacity: usize,
    used: AtomicUsize,
}
struct Slot(Arc<Budget>);
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.used.fetch_sub(1, SeqCst);
    }
}
pub(crate) struct Page {
    handle: OwnedHandle,
    fields: NonNull<Fields>,
    _slot: Option<Slot>,
}
// Both views are cached RW for the full reference lifetime. The header is
// initialized before publication and never changed. All shared mutable words
// are aligned AtomicU64s; readers expose only SeqCst loads. Every borrowed view
// is tied to this Arc-owned mapping, so Unmap cannot race with a snapshot.
unsafe impl Send for Page {}
unsafe impl Sync for Page {}
impl Drop for Page {
    fn drop(&mut self) {
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.fields.as_ptr().cast(),
            });
        }
    }
}
impl AsRawHandle for Page {
    fn as_raw_handle(&self) -> RawHandle {
        self.handle.as_raw_handle()
    }
}
fn view(handle: HANDLE) -> io::Result<NonNull<Fields>> {
    let mapped = unsafe { MapViewOfFile(handle, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, BYTES) };
    let Some(pointer) = NonNull::new(mapped.Value.cast::<Fields>()) else {
        return Err(io::Error::last_os_error());
    };
    let mut info = MEMORY_BASIC_INFORMATION::default();
    let valid = unsafe {
        VirtualQuery(
            mapped.Value,
            &mut info,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    } == size_of::<MEMORY_BASIC_INFORMATION>()
        && info.BaseAddress == mapped.Value
        && info.RegionSize >= BYTES
        && info.State == MEM_COMMIT
        && info.Type == MEM_MAPPED
        && info.Protect == PAGE_READWRITE
        && (pointer.as_ptr() as usize).is_multiple_of(align_of::<Fields>());
    if !valid {
        unsafe {
            UnmapViewOfFile(mapped);
        }
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(pointer)
}
impl Page {
    fn create(slot: Slot) -> io::Result<Arc<Self>> {
        let raw = unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                null(),
                PAGE_READWRITE,
                0,
                BYTES as u32,
                null(),
            )
        };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // Successful CreateFileMapping returns a new owned, non-inheritable handle.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        let fields = view(raw)?;
        unsafe {
            fields.as_ptr().write(Fields {
                magic: MAGIC,
                version: 1,
                bytes: BYTES as u64,
                generation: AtomicU64::new(0),
                active: AtomicU64::new(0),
                progress: AtomicU64::new(0),
            });
        }
        Ok(Arc::new(Self {
            handle,
            fields,
            _slot: Some(slot),
        }))
    }
    pub(crate) fn inherited(raw: usize) -> io::Result<Arc<Self>> {
        let handle = raw as HANDLE;
        let mut flags = 0;
        if handle.is_null()
            || handle == INVALID_HANDLE_VALUE
            || unsafe { GetHandleInformation(handle, &mut flags) } == 0
            || flags & HANDLE_FLAG_INHERIT == 0
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let fields = view(handle)?;
        // Mapping length, protection and alignment are checked before references.
        // The immutable header was initialized before this private handle was
        // published by the paired factory. No arbitrary numeric handle is owned.
        let valid = unsafe {
            let header = fields.as_ref();
            header.magic == MAGIC && header.version == 1 && header.bytes == BYTES as u64
        };
        if !valid {
            unsafe {
                UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: fields.as_ptr().cast(),
                });
            }
            return Err(io::ErrorKind::InvalidData.into());
        }
        let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
        Ok(Arc::new(Self {
            handle,
            fields,
            _slot: None,
        }))
    }
    fn data(&self) -> &Fields {
        unsafe { self.fields.as_ref() }
    }
    pub(crate) fn enter(self: &Arc<Self>) -> Option<Call> {
        // The worker protocol admits exactly one business call per process.
        if self
            .data()
            .generation
            .compare_exchange(0, 1, SeqCst, SeqCst)
            .is_err()
        {
            return None;
        }
        self.data().active.store(1, SeqCst);
        Some(Call(self.clone()))
    }
    pub(crate) fn tick(&self) {
        let data = self.data();
        if data.active.load(SeqCst) == 1 {
            // Only this worker's business-call thread writes progress. Separate
            // SeqCst loads/stores avoid a CAS retry loop in the VM interrupt.
            if let Some(next) = data.progress.load(SeqCst).checked_add(1) {
                data.progress.store(next, SeqCst);
            }
        }
    }
    fn snapshot(&self) -> Sample {
        let data = self.data();
        let generation = data.generation.load(SeqCst);
        let active = data.active.load(SeqCst);
        let progress = data.progress.load(SeqCst);
        let same_active = data.active.load(SeqCst) == active;
        let same_generation = data.generation.load(SeqCst) == generation;
        Sample {
            generation,
            active: active == 1,
            progress,
            coherent: active <= 1 && same_active && same_generation,
        }
    }
}
pub(crate) struct Call(Arc<Page>);
impl Drop for Call {
    fn drop(&mut self) {
        self.0.data().active.store(0, SeqCst);
    }
}
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Sample {
    pub generation: u64,
    pub active: bool,
    pub progress: u64,
    pub coherent: bool,
}
#[derive(Clone)]
pub struct Reader {
    page: Arc<Page>,
    pid: u32,
    creation: String,
}
impl Reader {
    pub fn snapshot(&self) -> Sample {
        self.page.snapshot()
    }
    pub fn pid(&self) -> u32 {
        self.pid
    }
    pub fn creation(&self) -> &str {
        &self.creation
    }
}
pub struct Capture {
    budget: Arc<Budget>,
    dropped: AtomicU64,
    readers: Mutex<Vec<Reader>>,
}
impl Capture {
    pub fn new(capacity: usize) -> Result<Arc<Self>> {
        if !(1..=64).contains(&capacity) {
            return Err(Error::Configuration);
        }
        Ok(Arc::new(Self {
            budget: Arc::new(Budget {
                capacity,
                used: AtomicUsize::new(0),
            }),
            dropped: AtomicU64::new(0),
            readers: Mutex::new(Vec::with_capacity(capacity)),
        }))
    }
    pub fn readers(&self) -> Vec<Reader> {
        self.readers.lock().unwrap().clone()
    }
    pub fn dropped(&self) -> u64 {
        self.dropped.load(SeqCst)
    }
    pub(crate) fn reserve(&self) -> Option<Arc<Page>> {
        let mut used = self.budget.used.load(SeqCst);
        loop {
            if used >= self.budget.capacity {
                self.dropped.fetch_add(1, SeqCst);
                return None;
            }
            match self
                .budget
                .used
                .compare_exchange(used, used + 1, SeqCst, SeqCst)
            {
                Ok(_) => break,
                Err(current) => used = current,
            }
        }
        match Page::create(Slot(self.budget.clone())) {
            Ok(page) => Some(page),
            Err(_) => {
                self.dropped.fetch_add(1, SeqCst);
                None
            }
        }
    }
    pub(crate) fn register(&self, page: Arc<Page>, pid: u32, creation: String) {
        self.readers.lock().unwrap().push(Reader {
            page,
            pid,
            creation,
        });
    }
    pub(crate) fn unobserved(&self) {
        self.dropped.fetch_add(1, SeqCst);
    }
}
