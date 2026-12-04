//! Paired loopback service. Credentials are read only from protected files.
#[tokio::main]
async fn main() {
    if acpflow::integration::sidecar::command(std::env::args_os().skip(1).collect())
        .await
        .is_err()
    {
        eprintln!("integration_sidecar_refused");
        std::process::exit(2);
    }
}
