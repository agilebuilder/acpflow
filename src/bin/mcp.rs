//! MCP stdio credentials are loaded exclusively from an explicit protected file.
#[tokio::main]
async fn main() {
    let mut args = std::env::args_os().skip(1);
    let mut profile = None;
    let mut host = None;
    while let Some(flag) = args.next() {
        let slot = if flag == "--profile" && profile.is_none() {
            &mut profile
        } else if flag == "--plain-agent-host" && host.is_none() {
            &mut host
        } else {
            eprintln!("mcp_profile_required");
            std::process::exit(2);
        };
        *slot = Some(std::path::PathBuf::from(args.next().unwrap_or_else(|| {
            eprintln!("mcp_profile_required");
            std::process::exit(2);
        })));
    }
    let path = profile.unwrap_or_else(|| {
        eprintln!("mcp_profile_required");
        std::process::exit(2);
    });
    let result = if let Some(host) = host {
        acpflow::integration::mcp_stdio::run_with_plain_host(
            &path,
            &host,
            tokio::io::stdin(),
            tokio::io::stdout(),
        )
        .await
    } else {
        acpflow::integration::mcp_stdio::run(&path, tokio::io::stdin(), tokio::io::stdout()).await
    };
    if result.is_err() {
        eprintln!("mcp_transport_refused");
        std::process::exit(2);
    }
}
