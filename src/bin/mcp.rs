//! MCP stdio credentials are loaded exclusively from an explicit protected file.
#[tokio::main]
async fn main() {
    let mut args = std::env::args_os().skip(1);
    let path = match (args.next(), args.next(), args.next()) {
        (Some(flag), Some(path), None) if flag == "--profile" => std::path::PathBuf::from(path),
        _ => {
            eprintln!("mcp_profile_required");
            std::process::exit(2);
        }
    };
    if acpflow::integration::mcp_stdio::run(&path, tokio::io::stdin(), tokio::io::stdout())
        .await
        .is_err()
    {
        eprintln!("mcp_transport_refused");
        std::process::exit(2);
    }
}
