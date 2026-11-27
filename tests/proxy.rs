use std::time::Duration;

use miki::config::Config;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};

fn config(transport: &str) -> Config {
    toml::from_str(&format!("secret_key_file = 'unused.key'\n[interface]\naddresses = ['10.42.0.1/32']\n[transport]\n{transport}\n")).unwrap()
}

#[test]
fn proxy_validation_round_trip_conflicts_and_credential_redaction() {
    for url in [
        "socks5://127.0.0.1:1080",
        "socks5h://[::1]:9050",
        "socks5://proxy.example",
        "socks5h://private-user:private-password@proxy.example:1080",
    ] {
        let c = config(&format!("socks_proxy = '{url}'"));
        c.validate().unwrap();
        let debug = format!("{c:?}");
        assert!(!debug.contains("private-user") && !debug.contains("private-password"));
        let round_trip: Config = toml::from_str(&toml::to_string(&c).unwrap()).unwrap();
        round_trip.validate().unwrap();
    }
    for url in [
        "socks4://proxy:1080",
        "https://private-user:private-password@proxy:1080",
        "socks5://proxy:0",
        "socks5://proxy/path",
        "socks5://proxy?q=1",
        "socks5://proxy#fragment",
        "socks5://0.0.0.0:1080",
        "socks5://user@proxy:1080",
        "socks5://:password@proxy:1080",
    ] {
        let error = config(&format!("socks_proxy = '{url}'"))
            .validate()
            .unwrap_err();
        assert!(!format!("{error:#}").contains("private"));
    }
    assert!(
        config("socks_proxy = 'socks5://localhost:1080'\nbind = '127.0.0.1:0'")
            .validate()
            .is_err()
    );
    assert!(
        config("socks_proxy = 'socks5://localhost:1080'\nrelay = 'disabled'")
            .validate()
            .is_err()
    );
    let too_long = format!("socks5://{}:password@proxy:1080", "x".repeat(256));
    assert!(
        config(&format!("socks_proxy = '{too_long}'"))
            .validate()
            .is_err()
    );
}

async fn header(socket: &mut TcpStream) -> String {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        bytes.push(socket.read_u8().await.unwrap());
        assert!(bytes.len() <= 16384);
    }
    String::from_utf8(bytes).unwrap()
}

/// Exercise Iroh's actual HTTP relay probes and CONNECT/WebSocket connection,
/// using a SOCKS-only hostname that the local machine cannot resolve.
#[tokio::test]
async fn iroh_relay_traffic_and_tokens_traverse_socks_with_no_udp_transport() {
    for authenticated in [false, true] {
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_address = relay.local_addr().unwrap();
        let (seen, mut received) = mpsc::channel(16);
        let relay_server = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    result = relay.accept() => {
                        let (mut socket, _) = result.unwrap(); let seen = seen.clone();
                        tasks.spawn(async move {
                            let request = header(&mut socket).await;
                            if request.lines().any(|line| line.eq_ignore_ascii_case("upgrade: websocket")) {
                                seen.send(request).await.unwrap();
                                socket.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                            } else {
                                socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
                            }
                        });
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
        });
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_address = proxy.local_addr().unwrap();
        let socks_server = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    result = proxy.accept() => {
                        let (mut client, _) = result.unwrap();
                        tasks.spawn(async move {
                            let mut hello = [0; 3]; client.read_exact(&mut hello).await.unwrap();
                            assert_eq!(hello, [5, 1, if authenticated { 2 } else { 0 }]);
                            client.write_all(&[5, hello[2]]).await.unwrap();
                            if authenticated {
                                let expected = b"\x01\x04user\x04pass"; let mut auth = vec![0; expected.len()];
                                client.read_exact(&mut auth).await.unwrap(); assert_eq!(auth, expected);
                                client.write_all(&[1, 0]).await.unwrap();
                            }
                            let mut command = [0; 5]; client.read_exact(&mut command).await.unwrap(); assert_eq!(&command[..4], &[5, 1, 0, 3]);
                            let mut host = vec![0; command[4] as usize]; client.read_exact(&mut host).await.unwrap();
                            let port = client.read_u16().await.unwrap();
                            if host != b"relay.socks.test" || port != relay_address.port() {
                                // Reject public discovery; never perform real external IO in this test.
                                client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap(); return;
                            }
                            let mut target = TcpStream::connect(relay_address).await.unwrap();
                            client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.unwrap();
                            let _ = copy_bidirectional(&mut client, &mut target).await;
                        });
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
        });
        let url = format!(
            "socks5h://{}{proxy_address}",
            if authenticated { "user:pass@" } else { "" }
        );
        let c: Config = toml::from_str(&format!("secret_key_file = 'unused.key'\nrelay.mode = 'custom'\n[[relays]]\nurl = 'http://relay.socks.test:{}/private'\ntoken = 'relay-secret'\n[interface]\naddresses = ['10.42.0.1/32']\n[transport]\nsocks_proxy = '{url}'\n", relay_address.port())).unwrap();
        let endpoint = miki::transport::bind(&c, iroh::SecretKey::generate())
            .await
            .unwrap();
        assert!(
            endpoint.bound_sockets().is_empty(),
            "proxy mode must not bind direct UDP sockets"
        );
        let request = timeout(Duration::from_secs(10), received.recv())
            .await
            .expect("Iroh did not contact relay through SOCKS")
            .unwrap();
        assert!(request.starts_with("GET /private/relay "));
        assert!(
            request
                .lines()
                .any(|line| line.eq_ignore_ascii_case("authorization: Bearer relay-secret"))
        );
        assert!(!request.to_ascii_lowercase().contains("proxy-authorization"));
        endpoint.close().await;
        relay_server.abort();
        socks_server.abort();
    }
}
