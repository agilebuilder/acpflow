//! Inert L1a component tests; intended child `agent_process::plain_linux`.
//! No cgroup, Engine, Authority, launch receipt or Closed qualification.
#![cfg(all(test, target_os = "linux", feature = "integration"))]
use super::{release_stdio, stdio_identity};
use crate::{Error, agent_process::credential};
use std::{
    fs::File,
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::net::{UnixListener, UnixStream},
    },
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    time::{Duration, Instant},
};

const ROLE: &str = "M3_LINUX_PLAIN_COMPONENT_ROLE";
const ROOT: &str = "M3_LINUX_PLAIN_COMPONENT_ROOT";

// Own and join only children created by this component. Outer reviewed carrier
// must additionally bound the entire test; no machine-wide process discovery.
struct OwnChild(Child);
impl Drop for OwnChild {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
fn exact_name(function: &str) -> String {
    let module = module_path!().split_once("::").unwrap().1;
    format!("{module}::{function}")
}
fn task_root() -> std::path::PathBuf {
    let temp = tempfile::Builder::new()
        .prefix("acpflow-linux-plain-stdio-independent-")
        .tempdir()
        .unwrap();
    let root = temp.keep();
    eprintln!("LINUX_PLAIN_STDIO_TASK_ROOT={}", root.display());
    root
}
fn child_root() -> std::path::PathBuf {
    std::path::PathBuf::from(std::env::var_os(ROOT).expect("fixed owned fixture root"))
}
fn child_command(function: &str, role: &str, root: &std::path::Path) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([
            "--exact",
            &exact_name(function),
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ROLE, role)
        .env(ROOT, root);
    command
}
fn real_credential(root: &std::path::Path) -> credential::Guard {
    let database = root.join("workflow.db");
    std::fs::write(&database, []).unwrap();
    credential::create(&database, &uuid::Uuid::new_v4().to_string()).unwrap()
}
// Called only inside a separately spawned exact subtest process. The parent
// libtest process never duplicates, closes, owns or changes its fd0/fd1/fd2.
fn install_fd2(guard: &credential::Guard) -> File {
    assert!(guard.file.as_raw_fd() > libc::STDERR_FILENO);
    assert_eq!(
        unsafe { libc::dup2(guard.file.as_raw_fd(), libc::STDERR_FILENO) },
        libc::STDERR_FILENO
    );
    unsafe { File::from_raw_fd(libc::STDERR_FILENO) }
}
fn poll_one(fd: i32, interests: i16, timeout_ms: i32) -> i16 {
    let mut item = libc::pollfd {
        fd,
        events: interests,
        revents: 0,
    };
    assert_eq!(
        unsafe { libc::poll(&mut item, 1, timeout_ms) },
        1,
        "owned transport poll deadline"
    );
    item.revents
}
fn output_reached_eof(output: &mut ChildStdout) -> (bool, Vec<u8>) {
    let fd = output.as_raw_fd();
    let old = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    assert!(old >= 0);
    assert_eq!(
        unsafe { libc::fcntl(fd, libc::F_SETFL, old | libc::O_NONBLOCK) },
        0
    );
    let end = Instant::now() + Duration::from_secs(5);
    let mut all = Vec::new();
    loop {
        let mut bytes = [0u8; 4096];
        match output.read(&mut bytes) {
            Ok(0) => return (true, all),
            Ok(n) => {
                all.extend_from_slice(&bytes[..n]);
                assert!(all.len() <= 65536);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let left = end.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return (false, all);
                }
                let mut item = libc::pollfd {
                    fd,
                    events: libc::POLLIN | libc::POLLHUP,
                    revents: 0,
                };
                let result = unsafe { libc::poll(&mut item, 1, left.as_millis().min(5000) as i32) };
                if result == 0 {
                    return (false, all);
                }
                assert_eq!(result, 1);
                assert_eq!(item.revents & libc::POLLNVAL, 0);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => panic!("owned output read failed"),
        }
    }
}
fn writer_has_no_readers(input: &ChildStdin) -> bool {
    let events = poll_one(input.as_raw_fd(), libc::POLLOUT | libc::POLLERR, 5000);
    events & libc::POLLERR != 0
}

#[test]
fn independent_linux_plain_stdio_release_preserves_fd2_and_transport_eof() {
    const FUNCTION: &str = "independent_linux_plain_stdio_release_preserves_fd2_and_transport_eof";
    match std::env::var(ROLE).as_deref() {
        Ok("runtime-holder") => {
            // A genuine subprocess receives transport fd0/1, but runtime fd2
            // is /dev/null as in production, never the lifetime descriptor.
            assert_eq!(
                unsafe { libc::write(1, b"RUNTIME-HOLDER\n".as_ptr().cast(), 15) },
                15
            );
            return;
        }
        Ok("helper-holder") => {
            let root = child_root();
            let mut control = UnixStream::connect(root.join("control.sock")).unwrap();
            control
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let guard = real_credential(&root);
            let expected = credential::identity(&guard.file).unwrap();
            let credential = install_fd2(&guard);
            assert_eq!(credential::identity(&credential).unwrap(), expected);
            stdio_identity(&credential).unwrap();
            let mut command = child_command(FUNCTION, "runtime-holder", &root);
            command
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::null());
            let mut runtime = OwnChild(command.spawn().unwrap());
            drop(command);
            release_stdio(&credential).unwrap();
            assert_eq!(credential.as_raw_fd(), 2);
            assert_eq!(credential::identity(&credential).unwrap(), expected);
            assert!(runtime.0.wait().unwrap().success());
            // Runtime is truly joined. Helper remains alive and still owns the
            // original empty Guard/fd2 while parent checks its own pipes.
            control.write_all(b"J").unwrap();
            let mut command = [0u8; 1];
            control.read_exact(&mut command).unwrap();
            assert_eq!(command, *b"D");
            assert_eq!(credential::identity(&credential).unwrap(), expected);
            std::fs::write(
                root.join("helper-result.json"),
                b"{\"fd2_unchanged\":true,\"runtime_joined\":true}\n",
            )
            .unwrap();
            return;
        }
        Ok(_) => panic!("unexpected owned component role"),
        Err(_) => {}
    }
    let root = task_root();
    let listener = UnixListener::bind(root.join("control.sock")).unwrap();
    // Parent listener timeout is enforced by the already planned owning carrier;
    // child communicates over this one owned socket, never a machine service.
    let mut command = child_command(FUNCTION, "helper-holder", &root);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut helper = OwnChild(command.spawn().unwrap());
    let (mut control, _) = listener.accept().unwrap();
    control
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut stage = [0u8; 1];
    control.read_exact(&mut stage).unwrap();
    assert_eq!(stage, *b"J");
    let mut output = helper.0.stdout.take().unwrap();
    let (eof, bytes) = output_reached_eof(&mut output);
    let stdin_readers_gone = writer_has_no_readers(helper.0.stdin.as_ref().unwrap());
    // Do not cause EOF by killing/closing the helper. It is alive awaiting D.
    assert!(helper.0.try_wait().unwrap().is_none());
    control.write_all(b"D").unwrap();
    let joined = helper.0.wait().unwrap().success();
    assert!(joined);
    assert!(eof, "helper transport copy delayed runtime stdout EOF");
    assert!(
        stdin_readers_gone,
        "helper transport copy retained runtime stdin reader"
    );
    assert!(bytes.windows(15).any(|b| b == b"RUNTIME-HOLDER\n"));
    assert_eq!(
        std::fs::read(root.join("helper-result.json")).unwrap(),
        b"{\"fd2_unchanged\":true,\"runtime_joined\":true}\n"
    );
}

#[test]
fn independent_linux_plain_stdio_closed_and_credential_alias_refuse() {
    const FUNCTION: &str = "independent_linux_plain_stdio_closed_and_credential_alias_refuse";
    if let Ok(role) = std::env::var(ROLE) {
        let root = child_root();
        let guard = real_credential(&root);
        let expected = credential::identity(&guard.file).unwrap();
        let credential = install_fd2(&guard);
        match role.as_str() {
            "closed-input" => assert_eq!(unsafe { libc::close(0) }, 0),
            "closed-output" => assert_eq!(unsafe { libc::close(1) }, 0),
            "alias-input" => assert_eq!(unsafe { libc::dup2(2, 0) }, 0),
            "alias-output" => assert_eq!(unsafe { libc::dup2(2, 1) }, 1),
            _ => panic!("unexpected owned negative role"),
        }
        assert!(matches!(stdio_identity(&credential), Err(Error::Corrupt)));
        assert!(matches!(release_stdio(&credential), Err(Error::Corrupt)));
        assert_eq!(credential.as_raw_fd(), 2);
        assert_eq!(credential::identity(&credential).unwrap(), expected);
        std::fs::write(
            root.join("rejected.json"),
            b"{\"refused\":true,\"fd2_unchanged\":true}\n",
        )
        .unwrap();
        // fd1 may intentionally be closed/readonly. Skip libtest's own stdout
        // reporting only inside this exact owned child after all assertions.
        std::process::exit(0);
    }
    let root = task_root();
    for role in [
        "closed-input",
        "closed-output",
        "alias-input",
        "alias-output",
    ] {
        let case_root = root.join(role);
        std::fs::create_dir(&case_root).unwrap();
        let mut command = child_command(FUNCTION, role, &case_root);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = OwnChild(command.spawn().unwrap());
        assert!(
            child.0.wait().unwrap().success(),
            "owned negative subtest failed"
        );
        assert_eq!(
            std::fs::read(case_root.join("rejected.json")).unwrap(),
            b"{\"refused\":true,\"fd2_unchanged\":true}\n"
        );
    }
}

#[test]
fn independent_linux_plain_closed_frame_grammar_refuses_before_authority() {
    use crate::agent_process::plain_protocol::{MAX_FRAME_BYTES, PlainAuthorization, PlainPrepare};
    let mut frames: Vec<Vec<u8>> = [0u32, MAX_FRAME_BYTES as u32 + 1, u32::MAX]
        .into_iter()
        .map(|n| n.to_le_bytes().to_vec())
        .collect();
    frames.push(vec![0, 0, 0]); // truncated header
    frames.push(vec![1, 0, 0, 0]); // truncated body
    for bytes in [
        b"null".as_slice(),
        b"[]",
        b"{}",
        b"{\"v\":1,\"v\":1}",
        b"{\"values\":{\"fake\":\"public\"}}",
        &[0xff],
    ] {
        let mut frame = (bytes.len() as u32).to_le_bytes().to_vec();
        frame.extend_from_slice(bytes);
        frames.push(frame);
    }
    for bytes in frames {
        assert!(PlainPrepare::read_frame(&mut std::io::Cursor::new(&bytes)).is_err());
        assert!(PlainAuthorization::read_frame(&mut std::io::Cursor::new(&bytes)).is_err());
    }
}
