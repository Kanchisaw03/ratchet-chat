use ratchet_chat::client::{Client, Event};
use tokio::io::{AsyncBufReadExt, BufReader};

fn usage() -> ! {
    eprintln!("usage: chat <username> [ws://host:port]");
    std::process::exit(2);
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let user = args.next().unwrap_or_else(|| usage());
    let url = args
        .next()
        .unwrap_or_else(|| "ws://127.0.0.1:9000".to_string());

    let mut client = match Client::connect(&url, &user).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    println!("connected as {user}. commands: /msg <user> <text>  /safety <user>  /quit");

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    loop {
        tokio::select! {
            line = lines.next_line() => {
                let Ok(Some(line)) = line else { break };
                let line = line.trim();
                if line.is_empty() { continue; }
                if line == "/quit" { break; }
                if let Some(rest) = line.strip_prefix("/msg ") {
                    match rest.split_once(' ') {
                        Some((to, text)) => {
                            if let Err(e) = client.send_text(to, text).await {
                                println!("! send failed: {e}");
                            }
                        }
                        None => println!("! usage: /msg <user> <text>"),
                    }
                } else if let Some(peer) = line.strip_prefix("/safety ") {
                    match client.safety_number(peer.trim()) {
                        Some(n) => println!("safety number with {}: {n}", peer.trim()),
                        None => println!("! no session with {} yet", peer.trim()),
                    }
                } else {
                    println!("! unknown command");
                }
            }
            ev = client.next_event() => {
                match ev {
                    Ok(Event::Message { from, text }) => println!("[{from}] {text}"),
                    Ok(Event::Warn(w)) => println!("! {w}"),
                    Err(e) => { println!("! disconnected: {e}"); break; }
                }
            }
        }
    }
}
