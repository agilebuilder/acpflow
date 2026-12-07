//! Closed stdio-only fixture. No Runtime, protocol grant, descendants or environment reads.
use std::{
    fs,
    io::{self, Read, Write},
    path::PathBuf,
    time::{Duration, Instant},
};

fn run() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mode = args.next().ok_or(io::ErrorKind::InvalidInput)?;
    let directory = PathBuf::from(args.next().ok_or(io::ErrorKind::InvalidInput)?);
    if args.next().is_some() || !directory.is_absolute() || !directory.is_dir() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if mode == "echo" {
        let mut request = [0u8; 12];
        io::stdin().lock().read_exact(&mut request)?;
        if request != *b"independent!" {
            return Err(io::ErrorKind::InvalidData.into());
        }
        io::stdout().lock().write_all(b"stdio-reply!")?;
        io::stdout().lock().flush()?;
        fs::write(directory.join("completed"), b"echo")?;
    } else if mode == "park" {
        // Keep actual stdin/stdout open without reading/writing while the parent
        // establishes pending operations. Release is a task-private fixed file.
        let _input = io::stdin().lock();
        let _output = io::stdout().lock();
        fs::write(directory.join("ready"), b"park")?;
        let started = Instant::now();
        while !directory.join("release").is_file() {
            if started.elapsed() > Duration::from_secs(60) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            // Lifecycle readiness only: parent cancellation assertions already
            // established Pending before publishing release, independent of this.
            std::thread::sleep(Duration::from_millis(10));
        }
        fs::write(directory.join("completed"), b"park")?;
    } else {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}

fn main() {
    if run().is_err() {
        // Never print inputs, inherited environment or OS error contents.
        std::process::exit(2);
    }
}
