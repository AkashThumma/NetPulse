use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

#[tokio::main]
async fn main() {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8787);
    let data_dir = PathBuf::from("data");
    if let Err(err) = netpulse_server::run_server(addr, data_dir, false).await {
        eprintln!("NetPulse server error: {err}");
        std::process::exit(1);
    }
}
