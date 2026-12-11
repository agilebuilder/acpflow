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
    let usage = || {
        eprintln!(
            "usage: acpflow-acp serve --profile <protected-profile> [--plain-agent-host <protected-host> | --plain-code-host <protected-host>]"
        );
        std::process::exit(2);
    };
    if args.first().is_none_or(|arg| arg != "serve") || !matches!(args.len(), 3 | 5) {
        usage();
    }
    let mut profile = None;
    let mut host = None;
    let mut mixed = None;
    for pair in args[1..].as_chunks::<2>().0 {
        match pair[0].to_str() {
            Some("--profile") if profile.is_none() => {
                profile = Some(std::path::Path::new(&pair[1]))
            }
            Some("--plain-agent-host") if host.is_none() && mixed.is_none() => {
                host = Some(std::path::Path::new(&pair[1]))
            }
            Some("--plain-code-host") if mixed.is_none() && host.is_none() => {
                mixed = Some(std::path::Path::new(&pair[1]));
            }
            _ => usage(),
        }
    }
    let Some(profile) = profile else {
        usage();
        return;
    };
    let result = if let Some(host) = mixed {
        acp::serve_with_plain_code_host(profile, host, tokio::io::stdin(), tokio::io::stdout())
            .await
    } else if let Some(host) = host {
        acp::serve_with_plain_host(profile, host, tokio::io::stdin(), tokio::io::stdout()).await
    } else {
        match LaunchProfile::open(profile) {
            Ok(profile) => Ok(acp::serve(profile, tokio::io::stdin(), tokio::io::stdout()).await),
            Err(error) => Err(error),
        }
    };
    let reason = match result {
        Ok(reason) => reason,
        Err(_) => {
            eprintln!("integration_bootstrap_refused");
            std::process::exit(2);
        }
    };
    if reason != acpflow::integration::wire::Disconnect::Eof {
        eprintln!("integration_connection_closed");
        std::process::exit(1);
    }
}
