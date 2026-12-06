//! Standalone task-only Runtime oracle, compiled/frozen by the executor.
//! No environment/configuration/network reads and no argument output.
fn main() {
    let mut arguments = std::env::args_os().skip(1);
    let Some(path) = arguments.next() else {
        std::process::exit(2);
    };
    if arguments.next().is_some() {
        std::process::exit(2);
    }
    if std::fs::write(path, b"ACPFlow C3 Runtime sentinel executed\n").is_err() {
        std::process::exit(3);
    }
}
