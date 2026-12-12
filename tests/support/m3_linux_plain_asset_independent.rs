//! Independent constructor-only Linux Plain asset components.
//! Synthetic ELF headers calibrate grammar, never executable/helper behavior.
#![cfg(all(
    test,
    target_os = "linux",
    feature = "integration",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use super::PinnedLauncher;
use crate::agent_process::plain_model::{Asset, MAX_ASSET_BYTES};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, PermissionsExt, symlink},
    },
    path::PathBuf,
};

struct Fixture {
    root: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        let retained = tempfile::Builder::new()
            .prefix("acpflow-linux-plain-asset-independent-")
            .tempdir()
            .unwrap()
            .keep();
        let root = fs::canonicalize(retained).unwrap();
        eprintln!("LINUX_PLAIN_ASSET_TASK_ROOT={}", root.display());
        Self { root }
    }
    fn write(&self, name: &str, bytes: &[u8]) -> Asset {
        let path = self.root.join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Asset {
            path: path.to_str().unwrap().into(),
            bytes: bytes.len() as u64,
            sha256: digest(bytes),
        }
    }
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn grammar_image() -> Vec<u8> {
    // Not a loadable program: no program headers or executable body is supplied.
    let mut image = vec![0x4a; 128];
    image[..64].fill(0);
    image[..4].copy_from_slice(b"\x7fELF");
    image[4] = 2;
    image[5] = 1;
    image[6] = 1;
    image[16..18].copy_from_slice(&2u16.to_le_bytes());
    let machine = if cfg!(target_arch = "x86_64") {
        62u16
    } else {
        183u16
    };
    image[18..20].copy_from_slice(&machine.to_le_bytes());
    image[20..24].copy_from_slice(&1u32.to_le_bytes());
    image[52..54].copy_from_slice(&64u16.to_le_bytes());
    image
}
fn image_bytes(pin: &PinnedLauncher) -> Vec<u8> {
    let mut image = pin._image.try_clone().unwrap();
    image.seek(SeekFrom::Start(0)).unwrap();
    let mut bytes = Vec::new();
    image.read_to_end(&mut bytes).unwrap();
    bytes
}
fn reject(asset: &Asset) {
    assert!(
        PinnedLauncher::open(asset).is_err(),
        "invalid fixture was accepted"
    );
}

#[test]
fn independent_linux_plain_asset_sealed_bytes_survive_source_mutation() {
    let fixture = Fixture::new();
    let original = grammar_image();
    let asset = fixture.write("launcher", &original);
    let pin = PinnedLauncher::open(&asset).expect("required executable memfd/seals unavailable");
    assert_eq!(image_bytes(&pin), original);
    assert_eq!(digest(&image_bytes(&pin)), asset.sha256);
    assert_eq!(pin._image.metadata().unwrap().len(), asset.bytes);
    assert_eq!(pin._image.metadata().unwrap().mode() & 0o7777, 0o500);
    let fd = pin._image.as_raw_fd();
    assert!(fd > libc::STDERR_FILENO);
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
    let required = libc::F_SEAL_WRITE
        | libc::F_SEAL_GROW
        | libc::F_SEAL_SHRINK
        | libc::F_SEAL_SEAL
        | libc::F_SEAL_EXEC;
    let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
    assert!(seals >= 0 && seals & required == required);
    let byte = [0x3cu8];
    assert_eq!(unsafe { libc::pwrite(fd, byte.as_ptr().cast(), 1, 0) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    assert_eq!(
        unsafe { libc::ftruncate(fd, asset.bytes as libc::off_t + 1) },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    assert_eq!(
        unsafe { libc::ftruncate(fd, asset.bytes as libc::off_t - 1) },
        -1
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    );
    let source_identity = {
        let metadata = pin._source.metadata().unwrap();
        (metadata.dev(), metadata.ino())
    };
    let image_identity = {
        let metadata = pin._image.metadata().unwrap();
        (metadata.dev(), metadata.ino())
    };
    assert_ne!(source_identity, image_identity);
    let changed = vec![0x6b; original.len()];
    fs::write(&asset.path, &changed).unwrap();
    assert_eq!(fs::read(&asset.path).unwrap(), changed);
    assert_eq!(image_bytes(&pin), original);
    fs::remove_file(&asset.path).unwrap();
    fs::write(&asset.path, b"replacement source pathname").unwrap();
    assert_ne!(digest(&fs::read(&asset.path).unwrap()), asset.sha256);
    assert_eq!(image_bytes(&pin), original);
    let metadata = pin._source.metadata().unwrap();
    assert_eq!((metadata.dev(), metadata.ino()), source_identity);
    assert_eq!(metadata.nlink(), 0);
    assert!(!pin._ancestors.is_empty());
}

#[test]
fn independent_linux_plain_asset_hash_length_and_header_refusals() {
    let fixture = Fixture::new();
    let valid = grammar_image();
    let base = fixture.write("valid", &valid);
    drop(PinnedLauncher::open(&base).expect("constructor calibration requires supported seals"));
    let mut wrong = base.clone();
    wrong.sha256 = "0".repeat(64);
    assert_ne!(wrong.sha256, base.sha256);
    reject(&wrong);
    wrong = base.clone();
    wrong.bytes += 1;
    reject(&wrong);
    wrong = base.clone();
    wrong.bytes -= 1;
    reject(&wrong);
    wrong = base.clone();
    wrong.bytes = 0;
    reject(&wrong);
    wrong = base.clone();
    wrong.bytes = MAX_ASSET_BYTES + 1;
    reject(&wrong);
    wrong = base.clone();
    wrong.sha256 = "g".repeat(64);
    reject(&wrong);

    let mut variants = Vec::new();
    let mut bytes = valid.clone();
    bytes[..2].copy_from_slice(b"#!");
    variants.push(("script", bytes));
    let mut bytes = valid.clone();
    bytes[4] = 1;
    variants.push(("wrong-class", bytes));
    let mut bytes = valid.clone();
    bytes[5] = 2;
    variants.push(("wrong-byte-order", bytes));
    let mut bytes = valid.clone();
    bytes[6] = 0;
    variants.push(("wrong-ident-version", bytes));
    let mut bytes = valid.clone();
    bytes[16..18].copy_from_slice(&1u16.to_le_bytes());
    variants.push(("wrong-object-type", bytes));
    let mut bytes = valid.clone();
    bytes[18..20].copy_from_slice(&u16::MAX.to_le_bytes());
    variants.push(("wrong-machine", bytes));
    variants.push(("short-header", valid[..63].to_vec()));
    for (name, bytes) in variants {
        // Each bad grammar file has its own correct declared hash and length.
        reject(&fixture.write(name, &bytes));
    }
    let mut dynamic = valid;
    dynamic[16..18].copy_from_slice(&3u16.to_le_bytes());
    drop(PinnedLauncher::open(&fixture.write("dynamic-grammar", &dynamic)).unwrap());
    fs::set_permissions(&base.path, fs::Permissions::from_mode(0o600)).unwrap();
    reject(&base);
    fs::set_permissions(&base.path, fs::Permissions::from_mode(0o700)).unwrap();
    drop(PinnedLauncher::open(&base).unwrap());
}

#[test]
fn independent_linux_plain_asset_path_and_link_refusals() {
    let fixture = Fixture::new();
    let valid = grammar_image();
    let base = fixture.write("launcher", &valid);
    drop(PinnedLauncher::open(&base).expect("constructor calibration requires supported seals"));
    for path in [
        "relative-launcher".to_owned(),
        format!("/{}/launcher", fixture.root.display()),
        format!("{}//launcher", fixture.root.display()),
        format!("{}/./launcher", fixture.root.display()),
        format!("{}/missing/../launcher", fixture.root.display()),
        format!("{}/launcher/", fixture.root.display()),
    ] {
        let mut asset = base.clone();
        asset.path = path;
        reject(&asset);
    }
    let leaf_link = fixture.root.join("leaf-link");
    symlink(&base.path, &leaf_link).unwrap();
    let mut linked = base.clone();
    linked.path = leaf_link.to_str().unwrap().into();
    reject(&linked);
    let real_directory = fixture.root.join("real-directory");
    fs::create_dir(&real_directory).unwrap();
    let nested = real_directory.join("launcher");
    fs::write(&nested, &valid).unwrap();
    fs::set_permissions(&nested, fs::Permissions::from_mode(0o700)).unwrap();
    let directory_link = fixture.root.join("directory-link");
    symlink(&real_directory, &directory_link).unwrap();
    linked.path = directory_link.join("launcher").to_str().unwrap().into();
    reject(&linked);
    let second_link = fixture.root.join("hard-link");
    fs::hard_link(&base.path, &second_link).unwrap();
    assert_eq!(fs::metadata(&base.path).unwrap().nlink(), 2);
    reject(&base);
    linked.path = second_link.to_str().unwrap().into();
    reject(&linked);
    fs::remove_file(second_link).unwrap();
    drop(PinnedLauncher::open(&base).unwrap());
    let mut directory = base;
    directory.path = real_directory.to_str().unwrap().into();
    reject(&directory);
}
