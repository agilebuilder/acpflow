#![cfg(target_os = "macos")]
use acpflow::agent_process::macos_files::SystemExec;
#[test]
fn fixed_apple_intermediary_is_retained_and_reauthenticated() {
    let system = SystemExec::sandbox_exec().expect("fixed Apple intermediary");
    assert_eq!(system.image_uuid().len(), 32);
    assert!(
        system
            .image_uuid()
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    );
    assert!(system.image_uuid().bytes().any(|byte| byte != b'0'));
    let before = system.image_uuid().to_owned();
    system
        .reauthenticate()
        .expect("original protected system object");
    assert_eq!(system.image_uuid(), before);
}
