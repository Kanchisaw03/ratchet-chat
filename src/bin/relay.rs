use ratchet_chat::relay;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:9000".to_string());
    let listener = TcpListener::bind(&addr).await?;
    eprintln!("relay listening on ws://{addr} (sees ciphertext only)");
    relay::run(listener, None).await
}
