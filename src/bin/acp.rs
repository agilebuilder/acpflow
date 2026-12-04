//! Stdout is reserved for ACP JSON-lines. Bootstrap errors contain no paths.
use acpflow::integration::{acp, profile::LaunchProfile};
#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let Some(command) = args
        .first()
        .and_then(|s| s.to_str())
        .filter(|s| *s != "serve")
    {
        match acpflow::integration::bootstrap::command(command, &args[1..]) {
            Ok(value) => {
                println!("{value}");
                return;
            }
            Err(_) => {
                eprintln!("integration_bootstrap_refused");
                std::process::exit(2);
            }
        }
    }
    if args.len() != 3 || args[0] != "serve" || args[1] != "--profile" {
        eprintln!("usage: acpflow-acp serve --profile <protected-profile>");
        std::process::exit(2);
    }
    let profile = match LaunchProfile::open(std::path::Path::new(&args[2])) {
        Ok(profile) => profile,
        Err(_) => {
            eprintln!("integration_bootstrap_refused");
            std::process::exit(2);
        }
    };
    let reason = acp::serve(profile, tokio::io::stdin(), tokio::io::stdout()).await;
    if reason != acpflow::integration::wire::Disconnect::Eof {
        eprintln!("integration_connection_closed");
        std::process::exit(1);
    }
}
