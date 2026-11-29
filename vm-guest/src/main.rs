#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
mod boot;
fn main() {
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    boot::entry();
    #[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
    std::process::exit(2);
}
