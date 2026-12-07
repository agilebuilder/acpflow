//! Standalone C4.1 task-only Runtime/descendant fixture, not a provider.
//! Reads only its closed mode/path arguments and files in that exact task root.
//! No environment/configuration/network reads or argument output.
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

fn await_file(path: &Path, seconds: u64) -> std::io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    loop {
        if path.is_file() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
fn publish_pid(root: &Path, name: &str, pid: u32) -> std::io::Result<()> {
    // Same-directory rename publishes the complete task PID, never a visible
    // partial decimal prefix that could identify an unrelated host process.
    let temporary = root.join(format!(".{name}.{}.tmp", std::process::id()));
    fs::write(&temporary, pid.to_string())?;
    fs::rename(temporary, root.join(name))
}
fn execute(mode: &str, root: &Path) -> std::io::Result<()> {
    if !root.is_absolute() || !root.is_dir() {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    match mode {
        "--once" | "--tree" => {
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(root.join("launches.log"))?
                .write_all(b"runtime-started\n")?;
            publish_pid(root, "runtime.pid", std::process::id())?;
            if mode == "--tree" {
                let mut command = Command::new(std::env::current_exe()?);
                command
                    .args(["--child"])
                    .arg(root)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                #[cfg(windows)]
                command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW, no breakaway.
                let child = command.spawn()?;
                publish_pid(root, "spawned-child.pid", child.id())?;
                await_file(&root.join("descendant.pid"), 60)?;
                await_file(&root.join("release-parent"), 60)?;
                // Intentionally leave the ordinary descendant alive on natural
                // Runtime exit. The real original Job, not this file, owns it.
                drop(child);
            } else {
                // The task controller first acquires actual birth/synchronize
                // handles, then releases natural exit without a PID race.
                await_file(&root.join("release-parent"), 60)?;
            }
            fs::write(root.join("runtime-returning"), b"natural-return\n")?;
            Ok(())
        }
        "--child" => {
            publish_pid(root, "descendant.pid", std::process::id())?;
            await_file(&root.join("stop-child"), 180)?;
            fs::write(root.join("descendant-returning"), b"requested-return\n")?;
            Ok(())
        }
        _ => Err(std::io::ErrorKind::InvalidInput.into()),
    }
}
fn main() {
    let mut arguments = std::env::args_os().skip(1);
    let Some(mode) = arguments.next() else {
        std::process::exit(2)
    };
    let Some(root) = arguments.next() else {
        std::process::exit(2)
    };
    if arguments.next().is_some() {
        std::process::exit(2);
    }
    let Some(mode) = mode.to_str() else {
        std::process::exit(2)
    };
    if execute(mode, Path::new(&root)).is_err() {
        std::process::exit(3);
    }
}
