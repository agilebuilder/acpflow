//! Independent tests from the reviewed mapping/capture contract, not S3 evidence.
use super::*;
use std::{os::windows::io::IntoRawHandle, sync::Barrier, thread};
use windows_sys::Win32::{
    Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle},
    System::Threading::{CreateEventW, GetCurrentProcess},
};

fn duplicate_inheritable(source: &impl AsRawHandle) -> OwnedHandle {
    let mut raw = std::ptr::null_mut();
    let process = unsafe { GetCurrentProcess() };
    assert_ne!(
        unsafe {
            DuplicateHandle(
                process,
                source.as_raw_handle(),
                process,
                &mut raw,
                0,
                1,
                DUPLICATE_SAME_ACCESS,
            )
        },
        0,
        "private duplicate setup"
    );
    unsafe { OwnedHandle::from_raw_handle(raw) }
}
fn attach_unique(handle: OwnedHandle) -> io::Result<Arc<Page>> {
    let raw = handle.into_raw_handle();
    let result = Page::inherited(raw as usize);
    if result.is_err() {
        let mut flags = 0;
        assert_ne!(
            unsafe { GetHandleInformation(raw, &mut flags) },
            0,
            "invalid attachment stole its caller's handle"
        );
        drop(unsafe { OwnedHandle::from_raw_handle(raw) });
    }
    result
}
struct Section {
    handle: OwnedHandle,
    mapped: MEMORY_MAPPED_VIEW_ADDRESS,
}
impl Section {
    fn new(protect: u32, bytes: u32) -> Self {
        let raw =
            unsafe { CreateFileMappingW(INVALID_HANDLE_VALUE, null(), protect, 0, bytes, null()) };
        assert!(!raw.is_null(), "private section setup");
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mapped = unsafe { MapViewOfFile(raw, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0) };
        assert!(!mapped.Value.is_null(), "private view setup");
        Self { handle, mapped }
    }
    fn header(&self, magic: u64, version: u64, bytes: u64) {
        // The fixture has not published a view/Fields reference to the DUT yet.
        unsafe {
            std::ptr::copy_nonoverlapping(
                [magic, version, bytes].as_ptr(),
                self.mapped.Value.cast::<u64>(),
                3,
            )
        };
    }
}
impl Drop for Section {
    fn drop(&mut self) {
        assert_ne!(
            unsafe { UnmapViewOfFile(self.mapped) },
            0,
            "private view cleanup"
        );
    }
}

#[test]
fn independent_capture_bounds_include_unregistered_and_retained_pages() {
    assert!(Capture::new(0).is_err());
    assert!(Capture::new(65).is_err());
    let capture = Capture::new(2).unwrap();
    let first = capture.reserve().unwrap();
    let second = capture.reserve().unwrap();
    assert!(capture.readers().is_empty());
    assert!(capture.reserve().is_none());
    assert_eq!(capture.dropped(), 1);
    drop(first);
    let third = capture.reserve().unwrap();
    capture.register(third.clone(), 123, "456".into());
    let reader = capture.readers().pop().unwrap();
    assert_eq!(reader.pid(), 123);
    assert_eq!(reader.creation(), "456");
    drop(third);
    assert!(capture.reserve().is_none());
    drop(second);
    let spare = capture.reserve().unwrap();
    assert_eq!(capture.budget.used.load(SeqCst), 2);
    drop(spare);
    drop(reader);
    assert_eq!(capture.budget.used.load(SeqCst), 1);
    // Registry still owns its Reader; the returned Vec is not the sole owner.
    capture.readers.lock().unwrap().clear();
    assert_eq!(capture.budget.used.load(SeqCst), 0);
}
#[test]
fn independent_reader_outlives_capture_without_a_reference_cycle() {
    let capture = Capture::new(1).unwrap();
    let weak = Arc::downgrade(&capture);
    let budget = capture.budget.clone();
    let page = capture.reserve().unwrap();
    let weak_page = Arc::downgrade(&page);
    capture.register(page.clone(), 7, "8".into());
    let reader = capture.readers().pop().unwrap();
    drop(page);
    drop(capture);
    assert!(weak.upgrade().is_none());
    assert_eq!(budget.used.load(SeqCst), 1);
    assert!(weak_page.upgrade().is_some());
    let s = reader.snapshot();
    assert!(s.coherent);
    assert!(!s.active);
    assert_eq!(s.progress, 0);
    drop(reader);
    assert!(weak_page.upgrade().is_none());
    assert_eq!(budget.used.load(SeqCst), 0);
}
#[test]
fn independent_concurrent_reservations_never_allocate_beyond_budget() {
    for (capacity, attempts) in [(1, 7), (2, 11), (64, 80)] {
        let capture = Capture::new(capacity).unwrap();
        let ready = Arc::new(Barrier::new(attempts + 1));
        let release = Arc::new(Barrier::new(attempts + 1));
        let mut tasks = Vec::new();
        for _ in 0..attempts {
            let c = capture.clone();
            let a = ready.clone();
            let b = release.clone();
            tasks.push(thread::spawn(move || {
                let page = c.reserve();
                a.wait();
                b.wait();
                page.is_some()
            }));
        }
        ready.wait();
        let used = capture.budget.used.load(SeqCst);
        let dropped = capture.dropped();
        release.wait();
        let accepted = tasks
            .into_iter()
            .map(|t| usize::from(t.join().unwrap()))
            .sum::<usize>();
        assert_eq!(used, capacity);
        assert_eq!(accepted, capacity);
        assert_eq!(dropped as usize, attempts - capacity);
        assert_eq!(capture.budget.used.load(SeqCst), 0);
    }
}
#[test]
fn independent_call_guard_clears_normal_error_and_unwind_paths() {
    let capture = Capture::new(3).unwrap();
    for mode in 0..3 {
        let page = capture.reserve().unwrap();
        page.tick();
        assert_eq!(page.snapshot().progress, 0);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _call = page.enter().unwrap();
            let s = page.snapshot();
            assert!(s.coherent && s.active);
            assert_eq!(s.generation, 1);
            page.tick();
            page.tick();
            assert!(page.enter().is_none());
            if mode == 2 {
                panic!("independent fixed unwind");
            }
            if mode == 1 { Err(()) } else { Ok(()) }
        }));
        if mode == 2 {
            assert!(result.is_err());
        } else {
            assert_eq!(result.unwrap().is_err(), mode == 1);
        }
        let s = page.snapshot();
        assert!(s.coherent && !s.active);
        assert_eq!(s.progress, 2);
        assert_eq!(s.generation, 1);
        page.tick();
        assert_eq!(page.snapshot().progress, 2);
        assert!(page.enter().is_none());
    }
}
#[test]
fn independent_counter_saturates_without_producing_fresh_progress() {
    let capture = Capture::new(1).unwrap();
    let page = capture.reserve().unwrap();
    page.data().progress.store(u64::MAX - 1, SeqCst);
    let _call = page.enter().unwrap();
    for _ in 0..8 {
        page.tick();
    }
    let s = page.snapshot();
    assert_eq!(s.progress, u64::MAX);
    assert!(s.progress.checked_add(1).is_none());
}
#[test]
fn independent_real_mapping_views_share_atomic_state_and_keep_original_handle() {
    let capture = Capture::new(1).unwrap();
    let page = capture.reserve().unwrap();
    let mut original_flags = 0;
    assert_ne!(
        unsafe { GetHandleInformation(page.as_raw_handle(), &mut original_flags) },
        0
    );
    assert_eq!(original_flags & HANDLE_FLAG_INHERIT, 0);
    let duplicate = duplicate_inheritable(page.as_ref());
    let raw = duplicate.as_raw_handle();
    let child_view = attach_unique(duplicate).unwrap();
    assert_ne!(page.fields, child_view.fields);
    let call = page.enter().unwrap();
    for _ in 0..17 {
        page.tick();
    }
    let s = child_view.snapshot();
    assert!(s.coherent && s.active);
    assert_eq!(s.generation, 1);
    assert_eq!(s.progress, 17);
    drop(call);
    assert!(!child_view.snapshot().active);
    drop(child_view);
    let mut flags = 0;
    assert_eq!(unsafe { GetHandleInformation(raw, &mut flags) }, 0);
    assert_ne!(
        unsafe { GetHandleInformation(page.as_raw_handle(), &mut flags) },
        0
    );
}
#[test]
fn independent_wrong_headers_reject_without_stealing_handle() {
    for (magic, version, bytes) in [
        (0, 1, 4096),
        (MAGIC, 2, 4096),
        (MAGIC, 1, 0),
        (MAGIC, 1, 8192),
    ] {
        let section = Section::new(PAGE_READWRITE, 4096);
        section.header(magic, version, bytes);
        assert!(attach_unique(duplicate_inheritable(&section.handle)).is_err());
    }
}
#[test]
fn independent_invalid_noninheritable_and_wrong_object_handles_reject() {
    for raw in [0, usize::MAX, usize::MAX - 1] {
        assert!(Page::inherited(raw).is_err());
    }
    let capture = Capture::new(1).unwrap();
    let page = capture.reserve().unwrap();
    assert!(Page::inherited(page.as_raw_handle() as usize).is_err());
    let event = unsafe { CreateEventW(null(), 0, 0, null()) };
    assert!(!event.is_null());
    let event = unsafe { OwnedHandle::from_raw_handle(event) };
    assert!(attach_unique(duplicate_inheritable(&event)).is_err());
}
#[test]
fn independent_uncached_section_is_rejected_before_atomic_access() {
    let section = Section::new(PAGE_READWRITE | SEC_NOCACHE | SEC_COMMIT, 4096);
    section.header(MAGIC, 1, 4096);
    assert!(attach_unique(duplicate_inheritable(&section.handle)).is_err());
}
#[test]
fn independent_short_section_with_short_header_rejects() {
    let section = Section::new(PAGE_READWRITE, 24);
    section.header(MAGIC, 1, 24);
    assert!(attach_unique(duplicate_inheritable(&section.handle)).is_err());
}

#[test]
fn independent_readonly_mapping_rights_reject_before_atomic_reference() {
    let raw =
        unsafe { CreateFileMappingW(INVALID_HANDLE_VALUE, null(), PAGE_READONLY, 0, 4096, null()) };
    assert!(!raw.is_null(), "private readonly section setup");
    let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
    assert!(attach_unique(duplicate_inheritable(&handle)).is_err());
}
#[test]
fn independent_incoherent_active_preserves_nonzero_machine_values() {
    let capture = Capture::new(1).unwrap();
    let page = capture.reserve().unwrap();
    page.data().generation.store(7, SeqCst);
    page.data().progress.store(19, SeqCst);
    page.data().active.store(2, SeqCst);
    let sample = page.snapshot();
    assert!(!sample.coherent);
    assert_eq!(sample.generation, 7);
    assert_eq!(sample.progress, 19);
}
#[test]
fn independent_reader_snapshots_and_drop_share_view_until_last_owner() {
    let capture = Capture::new(1).unwrap();
    let budget = capture.budget.clone();
    let page = capture.reserve().unwrap();
    capture.register(page.clone(), 3, "4".into());
    let reader = capture.readers().pop().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let writer = thread::spawn(move || {
        let _call = page.enter().unwrap();
        tx.send(()).unwrap();
        for _ in 0..100_000 {
            page.tick();
        }
    });
    rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
    drop(capture);
    let mut previous = 0;
    for _ in 0..10_000 {
        let temp = reader.clone();
        let sample = temp.snapshot();
        assert!(sample.coherent);
        assert_eq!(sample.generation, 1);
        assert!(sample.progress >= previous && sample.progress <= 100_000);
        previous = sample.progress;
    }
    writer.join().unwrap();
    let sample = reader.snapshot();
    assert!(!sample.active && sample.coherent);
    assert_eq!(sample.progress, 100_000);
    assert_eq!(budget.used.load(SeqCst), 1);
    drop(reader);
    assert_eq!(budget.used.load(SeqCst), 0);
}
