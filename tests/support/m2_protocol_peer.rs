//! Bounded native protocol witness, compiled separately by its integration test.
//! Standard library only: no workflow engine, VM, business payload evaluation,
//! inherited diagnostic flags, or host environment lookup.
use std::{
    io::{Read, Write},
    path::Path,
};
fn write_bytes(bytes: &[u8]) {
    let mut output = std::io::stdout().lock();
    output.write_all(bytes).unwrap();
    output.flush().unwrap();
}
fn encoded_frame(text: &str) -> Vec<u8> {
    assert!(text.len() <= 1024);
    let mut bytes = Vec::with_capacity(text.len() + 4);
    bytes.extend_from_slice(&(text.len() as u32).to_le_bytes());
    bytes.extend_from_slice(text.as_bytes());
    bytes
}
fn frame(text: &str) {
    write_bytes(&encoded_frame(text));
}
fn read_frame() -> String {
    let mut input = std::io::stdin().lock();
    let mut header = [0u8; 4];
    input.read_exact(&mut header).unwrap();
    let length = u32::from_le_bytes(header) as usize;
    assert!((1..=8192).contains(&length));
    let mut bytes = vec![0; length];
    input.read_exact(&mut bytes).unwrap();
    String::from_utf8(bytes).unwrap()
}
fn main() {
    #[cfg(any(windows, target_os = "macos"))]
    if std::env::args_os().skip(1).eq(["--check-peer-image"]) {
        return;
    }
    let path = std::env::current_exe().unwrap();
    let mode = Path::new(&path).file_stem().unwrap().to_str().unwrap();
    let ready = concat!(
        "{\"kind\":\"ready\",\"executor\":\"",
        env!("ACPFLOW_PROTOCOL_EXECUTOR"),
        "\"}"
    );
    // A small preparation workload leaves identity observation possible while
    // keeping the real parent authorization rules unchanged.
    std::thread::sleep(std::time::Duration::from_millis(4));
    if mode == "wrong-ready-71" {
        frame("{\"kind\":\"ready\",\"executor\":\"independent-obsolete-protocol\"}");
        std::thread::sleep(std::time::Duration::from_millis(2));
        std::process::exit(71);
    }
    frame(ready);
    let begin = read_frame();
    assert!(begin.contains("\"kind\":\"begin\""));
    let nonce_at = begin.find("\"nonce\":\"").unwrap() + 9;
    let mut nonce = begin[nonce_at..nonce_at + 32].to_owned();
    assert!(nonce.bytes().all(|c| c.is_ascii_hexdigit()));
    let seq_at = begin.find("\"seq\":").unwrap() + 6;
    let mut seq: u64 = begin[seq_at..]
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .unwrap()
        .parse()
        .unwrap();
    loop {
        let message = read_frame();
        if message.contains("\"kind\":\"commit\"") {
            break;
        }
        assert!(message.contains("\"kind\":\"data\"") || message.contains("\"kind\":\"grant\""));
    }
    let code = if mode.ends_with("-70") { 70 } else { 71 };
    if mode == "no-result-71" {
        std::process::exit(code);
    }
    if mode == "malformed-json-71" {
        frame("{broken");
        std::process::exit(code);
    }
    if mode == "zero-length-71" || mode == "oversize-length-71" {
        let size: u32 = if mode == "zero-length-71" {
            0
        } else {
            0x7fffffff
        };
        write_bytes(&size.to_le_bytes());
        std::process::exit(code);
    }
    if mode == "partial-header-71" {
        write_bytes(&44u32.to_le_bytes()[..2]);
        std::process::exit(code);
    }
    if mode == "partial-body-71" {
        write_bytes(&44u32.to_le_bytes());
        write_bytes(b"{}");
        std::process::exit(code);
    }
    if mode == "duplicate-ready-71" {
        frame(ready);
        std::process::exit(code);
    }
    if mode.starts_with("late-") {
        // More than the entire 650ms total, not a platform speed assumption.
        // The fake peer receives no further grants while Journal::dispatched
        // observes its exit. This does not alter any production lease.
        std::thread::sleep(std::time::Duration::from_millis(700));
    }
    if mode.contains("wrong-nonce") {
        nonce.replace_range(..1, if &nonce[..1] == "a" { "b" } else { "a" });
    }
    if mode.contains("unknown-sequence") {
        seq += 700;
    }
    let value = match mode {
        "explicit-worker-71" => "{\"Err\":\"worker\"}",
        "permanent-js-71" | "late-js-71" => "{\"Err\":\"js_error\"}",
        "permanent-schema-71" => "{\"Err\":\"schema\"}",
        "forbidden-lease-71" => "{\"Err\":\"lease_lost\"}",
        _ => "{\"Ok\":{\"proof\":29}}",
    };
    let result = format!(
        "{{\"kind\":\"result\",\"nonce\":\"{nonce}\",\"accepted_seq\":{seq},\"value\":{value}}}"
    );
    // Keep the entire invalid suffix in the same small pipe write. The
    // parent's reader may close immediately upon observing an extra byte;
    // it must not turn the fixture's intended exit71 into a BrokenPipe panic.
    let mut bytes = encoded_frame(&result);
    if mode == "duplicate-result-71" {
        bytes.extend_from_slice(&encoded_frame(&result));
    }
    if mode == "trailing-byte-71" {
        bytes.push(b'x');
    }
    assert!(bytes.len() < 1024);
    write_bytes(&bytes);
    std::process::exit(code);
}
