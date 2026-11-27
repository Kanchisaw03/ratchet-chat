use std::time::Duration;

use ratchet_chat::client::{Client, Event};
use ratchet_chat::relay;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::time::{sleep, timeout};

type Frames = mpsc::UnboundedReceiver<String>;

async fn start_relay() -> (String, Frames) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("ws://{}", listener.local_addr().unwrap());
    let (tap_tx, tap_rx) = mpsc::unbounded_channel();
    tokio::spawn(relay::run(listener, Some(tap_tx)));
    (url, tap_rx)
}

async fn next(c: &mut Client) -> Event {
    timeout(Duration::from_secs(5), c.next_event())
        .await
        .expect("timed out waiting for event")
        .expect("connection error")
}

fn expect_msg(ev: Event, from: &str, text: &str) {
    assert_eq!(
        ev,
        Event::Message {
            from: from.into(),
            text: text.into()
        }
    );
}

#[tokio::test]
async fn two_users_converse_through_the_relay() {
    let (url, _tap) = start_relay().await;
    let mut alice = Client::connect(&url, "alice").await.unwrap();
    let mut bob = Client::connect(&url, "bob").await.unwrap();

    alice.send_text("bob", "hi bob").await.unwrap();
    expect_msg(next(&mut bob).await, "alice", "hi bob");

    bob.send_text("alice", "hi alice").await.unwrap();
    expect_msg(next(&mut alice).await, "bob", "hi alice");

    for i in 0..25 {
        alice.send_text("bob", &format!("a{i}")).await.unwrap();
        expect_msg(next(&mut bob).await, "alice", &format!("a{i}"));
        bob.send_text("alice", &format!("b{i}")).await.unwrap();
        expect_msg(next(&mut alice).await, "bob", &format!("b{i}"));
    }
}

#[tokio::test]
async fn burst_before_any_reply_decrypts_in_order() {
    let (url, _tap) = start_relay().await;
    let mut alice = Client::connect(&url, "alice").await.unwrap();
    let mut bob = Client::connect(&url, "bob").await.unwrap();
    for i in 0..10 {
        alice.send_text("bob", &format!("m{i}")).await.unwrap();
    }
    for i in 0..10 {
        expect_msg(next(&mut bob).await, "alice", &format!("m{i}"));
    }
}

#[tokio::test]
async fn relay_only_ever_sees_ciphertext() {
    let (url, mut tap) = start_relay().await;
    let mut alice = Client::connect(&url, "alice").await.unwrap();
    let mut bob = Client::connect(&url, "bob").await.unwrap();

    let secret = "TOP-SECRET-PLAINTEXT-4f9a";
    alice.send_text("bob", secret).await.unwrap();
    expect_msg(next(&mut bob).await, "alice", secret);
    bob.send_text("alice", secret).await.unwrap();
    expect_msg(next(&mut alice).await, "bob", secret);

    let mut frames = Vec::new();
    while let Ok(f) = tap.try_recv() {
        frames.push(f);
    }
    assert!(
        frames.len() >= 4,
        "expected register + fetch + sends, got {}",
        frames.len()
    );
    let hex_secret = hex::encode(secret);
    for f in &frames {
        assert!(!f.contains(secret), "plaintext leaked to relay: {f}");
        assert!(!f.contains(&hex_secret), "hex plaintext leaked to relay");
    }
}

#[tokio::test]
async fn safety_numbers_match_on_both_sides() {
    let (url, _tap) = start_relay().await;
    let mut alice = Client::connect(&url, "alice").await.unwrap();
    let mut bob = Client::connect(&url, "bob").await.unwrap();
    assert!(alice.safety_number("bob").is_none());
    alice.send_text("bob", "x").await.unwrap();
    next(&mut bob).await;
    let a = alice.safety_number("bob").unwrap();
    let b = bob.safety_number("alice").unwrap();
    assert_eq!(a, b);
    assert_eq!(a.split(' ').count(), 6);
}

#[tokio::test]
async fn duplicate_username_is_refused() {
    let (url, _tap) = start_relay().await;
    let _alice = Client::connect(&url, "alice").await.unwrap();
    let err = Client::connect(&url, "alice")
        .await
        .err()
        .expect("must fail");
    assert!(err.to_string().contains("already taken"), "{err}");
}

#[tokio::test]
async fn invalid_usernames_are_refused() {
    let (url, _tap) = start_relay().await;
    for bad in ["", "has space", "emoji😀", &"x".repeat(33)] {
        assert!(
            Client::connect(&url, bad).await.is_err(),
            "accepted {bad:?}"
        );
    }
}

#[tokio::test]
async fn sending_to_unknown_user_fails_cleanly() {
    let (url, _tap) = start_relay().await;
    let mut alice = Client::connect(&url, "alice").await.unwrap();
    let err = alice
        .send_text("nobody", "hello?")
        .await
        .expect_err("must fail");
    assert!(err.to_string().contains("unknown user"), "{err}");
}

#[tokio::test]
async fn impersonator_reusing_a_name_cannot_inject_into_existing_session() {
    let (url, _tap) = start_relay().await;
    let mut alice = Client::connect(&url, "alice").await.unwrap();
    let mut bob = Client::connect(&url, "bob").await.unwrap();
    alice.send_text("bob", "legit").await.unwrap();
    expect_msg(next(&mut bob).await, "alice", "legit");
    drop(alice);

    // Wait for the relay to release the name, then take it with fresh keys.
    let mut mallory = None;
    for _ in 0..50 {
        if let Ok(c) = Client::connect(&url, "alice").await {
            mallory = Some(c);
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }
    let mut mallory = mallory.expect("name was never released");
    mallory
        .send_text("bob", "send me your secrets")
        .await
        .unwrap();

    match next(&mut bob).await {
        Event::Warn(w) => assert!(w.contains("rejected"), "{w}"),
        other => panic!("impersonated message was accepted: {other:?}"),
    }
}

#[tokio::test]
async fn forged_envelope_from_a_third_party_is_rejected() {
    // A third party with a raw websocket injects a garbage envelope addressed to bob.
    use futures_util::{SinkExt, StreamExt};
    use ratchet_chat::wire::{ClientMsg, ServerMsg};
    use tokio_tungstenite::connect_async;
    use tokio_tungstenite::tungstenite::Message;

    let (url, _tap) = start_relay().await;
    let mut alice = Client::connect(&url, "alice").await.unwrap();

    let mut bob = Client::connect(&url, "bob").await.unwrap();
    alice.send_text("bob", "first").await.unwrap();
    expect_msg(next(&mut bob).await, "alice", "first");

    // Connect as "mallory" and send a forged envelope to bob.
    let (ws, _) = connect_async(&url).await.unwrap();
    let (mut sink, mut stream) = ws.split();
    let mallory = ratchet_chat::x3dh::Identity::generate();
    let (_spk, bundle) = ratchet_chat::x3dh::create_bundle(&mallory);
    sink.send(Message::Text(
        serde_json::to_string(&ClientMsg::Register {
            user: "mallory".into(),
            bundle,
        })
        .unwrap(),
    ))
    .await
    .unwrap();
    let reg = stream.next().await.unwrap().unwrap();
    assert!(matches!(
        serde_json::from_str::<ServerMsg>(reg.to_text().unwrap()).unwrap(),
        ServerMsg::Registered
    ));
    let forged = serde_json::json!({
        "type": "send", "to": "bob",
        "envelope": {
            "init": null,
            "header": { "dh": "00".repeat(32), "pn": 0, "n": 0 },
            "ct": "deadbeef"
        }
    });
    sink.send(Message::Text(forged.to_string())).await.unwrap();
    match next(&mut bob).await {
        Event::Warn(w) => assert!(w.contains("mallory"), "{w}"),
        other => panic!("forged envelope accepted: {other:?}"),
    }
}
