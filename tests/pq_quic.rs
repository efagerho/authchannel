use std::{io::ErrorKind, time::Duration};

use channelauth::identity::{Identity, PeerPin};

async fn pin(identity: &Identity) -> PeerPin {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("peer.falcon.pub");
    identity.publish(&path).unwrap();
    assert_eq!(
        identity.publish(&path).unwrap_err().kind(),
        ErrorKind::AlreadyExists,
    );
    PeerPin::wait_for_file(&path).await.unwrap()
}

async fn exchange(server_pin_matches: bool, client_pin_matches: bool) -> bool {
    let server = Identity::generate();
    let client = Identity::generate();
    let other = Identity::generate();
    let server_pin = pin(if server_pin_matches { &server } else { &other }).await;
    let client_pin = pin(if client_pin_matches { &client } else { &other }).await;

    let server_endpoint = quinn::Endpoint::server(
        server.server_config(client_pin).unwrap(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let address = server_endpoint.local_addr().unwrap();
    let server_task = tokio::spawn(channelauth::run_echo_server(server_endpoint.clone()));

    let mut client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client_endpoint.set_default_client_config(client.client_config(server_pin).unwrap());

    let result = tokio::time::timeout(Duration::from_secs(5), async {
        let connection = client_endpoint
            .connect(address, "channelauth.test")
            .unwrap()
            .await?;
        for (seq, size) in [0, 64, 4096].into_iter().enumerate() {
            channelauth::ping(&connection, &channelauth::ping_payload(seq as u64, size)).await?;
        }
        Ok::<_, channelauth::Error>(())
    })
    .await
    .expect("loopback exchange timed out");

    client_endpoint.close(0u32.into(), b"test complete");
    server_endpoint.close(0u32.into(), b"test complete");
    server_task.await.unwrap();
    result.is_ok()
}

#[tokio::test]
async fn authenticated_peers_exchange_pings_and_pongs() {
    assert!(exchange(true, true).await);
}

#[tokio::test]
async fn client_rejects_an_unpinned_server() {
    assert!(!exchange(false, true).await);
}

#[tokio::test]
async fn server_rejects_an_unpinned_client() {
    assert!(!exchange(true, false).await);
}
