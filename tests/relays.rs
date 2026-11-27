use miki::{
    config::{Config, Relay},
    relay,
};

/// Exercise the actual Iroh relay connection, inspecting the HTTP upgrade rather
/// than merely checking that configuration structs contain the right strings.
#[tokio::test]
async fn relay_connections_send_only_the_effective_bearer_token() {
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        sync::mpsc,
        task::JoinSet,
        time::timeout,
    };

    for (global, per_relay, expected) in [
        (Some("global-token"), None, Some("Bearer global-token")),
        (
            Some("global-token"),
            Some("relay-override"),
            Some("Bearer relay-override"),
        ),
        (None, None, None),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (seen, mut requests) = mpsc::channel(8);
        let server = tokio::spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    result = listener.accept() => {
                        let (mut socket, _) = result.unwrap();
                        let seen = seen.clone();
                        tasks.spawn(async move {
                            let mut header = Vec::new();
                            let read = timeout(Duration::from_secs(3), async {
                                let mut buffer = [0;1024];
                                while !header.windows(4).any(|b| b == b"\r\n\r\n") {
                                    let n = socket.read(&mut buffer).await?;
                                    if n == 0 || header.len() + n > 16384 { return Err(std::io::ErrorKind::InvalidData.into()); }
                                    header.extend_from_slice(&buffer[..n]);
                                }
                                Ok::<_, std::io::Error>(())
                            }).await;
                            if !matches!(read, Ok(Ok(()))) { return; }
                            let header = String::from_utf8(header).unwrap();
                            if header.lines().any(|line| line.eq_ignore_ascii_case("upgrade: websocket")) {
                                let token = header.lines().filter_map(|line| line.split_once(':'))
                                    .find(|(name,_)| name.eq_ignore_ascii_case("authorization"))
                                    .map(|(_, value)| value.trim().to_owned());
                                let path = header.lines().next().unwrap().split_whitespace().nth(1).unwrap().to_owned();
                                let _ = seen.send((token, path)).await;
                                let _ = socket.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                            } else {
                                // Allow Iroh's HTTP reachability probe to select this relay.
                                let _ = socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                            }
                        });
                    }
                    _ = tasks.join_next(), if !tasks.is_empty() => {}
                }
            }
        });
        let mut text = String::from("relay.mode = 'custom'\n");
        if let Some(token) = global {
            text.push_str(&format!("relay.default_token = '{token}'\n"));
        }
        text.push_str(&format!("[[relays]]\nurl = 'http://{address}/private'\n"));
        if let Some(token) = per_relay {
            text.push_str(&format!("token = '{token}'\n"));
        }
        let config = config(&text);
        let endpoint = miki::transport::bind(&config, iroh::SecretKey::generate())
            .await
            .unwrap();
        let received = timeout(Duration::from_secs(10), requests.recv()).await;
        endpoint.close().await;
        server.abort();
        let _ = server.await;
        let (token, path) = received
            .expect("Iroh did not contact the custom relay")
            .unwrap();
        assert_eq!(token.as_deref(), expected);
        assert_eq!(path, "/private/relay");
    }
}

fn config(relay_toml: &str) -> Config {
    toml::from_str(&format!(
        "secret_key_file = 'unused.key'\n{relay_toml}\n[interface]\naddresses = ['10.42.0.1/32']\n"
    ))
    .unwrap()
}

fn relay_map(config: &Config) -> iroh::RelayMap {
    config.validate().unwrap();
    match relay::build_mode(
        config.relay_mode(),
        config.default_relay_token(),
        &config.relays,
    )
    .unwrap()
    {
        iroh::RelayMode::Custom(map) => map,
        _ => panic!("expected a custom map"),
    }
}

#[test]
fn custom_tokens_and_bare_hostnames_match_requested_toml() {
    let c = config(
        r#"
relay.mode = "custom"
[[relays]]
url = "relay1.lol"
token = "tokenforrelay1"
[[relays]]
url = "relay2.lol"
token = "tokenforrelay2"
"#,
    );
    let map = relay_map(&c);
    assert_eq!(map.len(), 2);
    assert_eq!(
        map.get(&"https://relay1.lol/".parse().unwrap())
            .unwrap()
            .auth_token
            .as_deref(),
        Some("tokenforrelay1")
    );
    assert_eq!(
        map.get(&"https://relay2.lol/".parse().unwrap())
            .unwrap()
            .auth_token
            .as_deref(),
        Some("tokenforrelay2")
    );
    let debug = format!("{c:?}");
    assert!(!debug.contains("tokenforrelay1") && !debug.contains("tokenforrelay2"));
}

#[test]
fn default_token_only_fills_missing_per_relay_tokens() {
    let c = config(
        r#"
relay.mode = "custom"
relay.default_token = "tokenforallbydefault"
[[relays]]
url = "relay1.lol"
[[relays]]
url = "https://relay2.lol:8443/prefix"
token = "tokenforrelay2"
"#,
    );
    let map = relay_map(&c);
    assert_eq!(
        map.get(&"https://relay1.lol/".parse().unwrap())
            .unwrap()
            .auth_token
            .as_deref(),
        Some("tokenforallbydefault")
    );
    assert_eq!(
        map.get(&"https://relay2.lol:8443/prefix/".parse().unwrap())
            .unwrap()
            .auth_token
            .as_deref(),
        Some("tokenforrelay2")
    );
    assert!(!format!("{c:?}").contains("tokenforallbydefault"));
    let c = config("relay.mode = 'custom'\n[[relays]]\nurl = 'relay1.lol'");
    assert!(
        relay_map(&c)
            .get(&c.relays[0].url)
            .unwrap()
            .auth_token
            .is_none()
    );
}

#[test]
fn rejects_empty_duplicate_or_unused_configuration_and_invalid_tokens() {
    for text in [
        "relay.mode = 'custom'",
        "relay.mode = 'custom'\n[[relays]]\nurl = 'relay1.lol'\n[[relays]]\nurl = 'https://relay1.lol/'",
        "relay.mode = 'disabled'\n[[relays]]\nurl = 'relay1.lol'",
        "relay.default_token = 'unused'",
        "relay.mode = 'custom'\nrelay.default_token = ''\n[[relays]]\nurl = 'relay1.lol'",
        "relay.mode = 'custom'\n[[relays]]\nurl = 'relay1.lol'\ntoken = ''",
        "relay.mode = 'custom'\n[[relays]]\nurl = 'relay1.lol'\ntoken = 'space in token'",
    ] {
        assert!(
            config(text).validate().is_err(),
            "configuration should be rejected"
        );
    }
    for url in [
        "",
        "ftp://relay1.lol",
        "https://user:password@relay1.lol/",
        "https://relay1.lol/?token=secret",
        "https://relay1.lol/#secret",
    ] {
        let text = format!("url = '{url}'");
        assert!(toml::from_str::<relay::Server>(&text).is_err());
    }
}

#[test]
fn root_settings_override_legacy_transport_relay() {
    let c = config("[transport]\nrelay = 'disabled'");
    assert_eq!(c.relay_mode(), Relay::Disabled);
    let c = config(
        "relay.mode = 'custom'\n[[relays]]\nurl = 'relay1.lol'\n[transport]\nrelay = 'disabled'",
    );
    assert_eq!(c.relay_mode(), Relay::Custom);
    relay_map(&c);
    let c = config("[relay]\nmode = 'default'");
    assert_eq!(c.relay_mode(), Relay::Default);
    c.validate().unwrap();
}

#[test]
fn invalid_config_errors_do_not_echo_token_source_lines() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("miki.toml");
    let secret = "DO_NOT_PRINT_THIS_TOKEN";
    std::fs::write(&path, format!("secret_key_file = 'unused.key'\nrelay.mode = 'custom'\nrelay.default_token = ['{secret}']\n")).unwrap();
    let error = Config::load(&path).unwrap_err();
    assert!(!format!("{error:#}").contains(secret));
}
