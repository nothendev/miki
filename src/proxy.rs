//! SOCKS5 CONNECT support for Iroh's HTTP proxy interface. A private,
//! authenticated loopback bridge forwards HTTP(S), including relay tunnels.
use std::{fmt, net::IpAddr, sync::Arc, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use url::{Host, Url};

const HEADER_LIMIT: usize = 16 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);
const CONNECTION_LIMIT: usize = 64;

/// A SOCKS5 URL. Debug and validation errors never include credentials.
#[derive(Clone, Deserialize, Serialize)]
#[serde(transparent)]
pub struct SocksProxy(String);

impl fmt::Debug for SocksProxy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SocksProxy([REDACTED])")
    }
}

struct Settings {
    host: String,
    port: u16,
    credentials: Option<(Vec<u8>, Vec<u8>)>,
}

impl SocksProxy {
    pub fn validate(&self) -> Result<()> {
        self.settings().map(|_| ())
    }

    fn settings(&self) -> Result<Settings> {
        let url = Url::parse(&self.0).map_err(|_| anyhow::anyhow!("invalid SOCKS proxy URL"))?;
        ensure!(
            matches!(url.scheme(), "socks5" | "socks5h"),
            "SOCKS proxy URL must use socks5:// or socks5h://"
        );
        ensure!(
            matches!(url.path(), "" | "/") && url.query().is_none() && url.fragment().is_none(),
            "SOCKS proxy URL must not contain a path, query or fragment"
        );
        let host = host(&url).context("SOCKS proxy URL must include a host")?;
        ensure!(
            !host.is_empty()
                && host.is_ascii()
                && !host.bytes().any(|byte| byte.is_ascii_whitespace()),
            "invalid SOCKS proxy host"
        );
        if let Ok(ip) = host.parse::<IpAddr>() {
            ensure!(
                !ip.is_unspecified() && !ip.is_multicast(),
                "invalid SOCKS proxy address"
            );
        } else {
            ensure!(
                host.len() <= 253
                    && host
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)),
                "invalid SOCKS proxy hostname"
            );
        }
        let port = url.port().unwrap_or(1080);
        ensure!(port != 0, "SOCKS proxy port must not be zero");
        let credentials = if !url.username().is_empty() || url.password().is_some() {
            let user: Vec<_> = percent_decode_str(url.username()).collect();
            let password: Vec<_> = percent_decode_str(url.password().unwrap_or_default()).collect();
            ensure!(
                (1..=255).contains(&user.len()) && (1..=255).contains(&password.len()),
                "SOCKS username and password must each contain 1–255 bytes after URL decoding"
            );
            Some((user, password))
        } else {
            None
        };
        Ok(Settings {
            host,
            port,
            credentials,
        })
    }
}

fn host(url: &Url) -> Option<String> {
    Some(match url.host()? {
        Host::Domain(host) => host.to_owned(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    })
}

/// Drops its listener and active connections on failed/cancelled startup or
/// once the associated endpoint closes. It never keeps the endpoint alive.
pub(crate) struct Bridge {
    pub(crate) url: Url,
    task: JoinHandle<()>,
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Bridge {
    pub(crate) async fn start(proxy: &SocksProxy) -> Result<Self> {
        let settings = Arc::new(proxy.settings()?);
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .context("bind local SOCKS bridge")?;
        let secret = hex::encode(iroh::SecretKey::generate().to_bytes());
        let authorization = Arc::new(format!(
            "Basic {}",
            STANDARD.encode(format!("miki:{secret}"))
        ));
        let mut url: Url = format!("http://{}/", listener.local_addr()?).parse()?;
        url.set_username("miki")
            .expect("HTTP URL supports credentials");
        url.set_password(Some(&secret))
            .expect("HTTP URL supports credentials");
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    incoming = listener.accept() => {
                        let Ok((socket, _)) = incoming else { break; };
                        if connections.len() >= CONNECTION_LIMIT { continue; }
                        let settings = settings.clone();
                        let authorization = authorization.clone();
                        connections.spawn(async move { let _ = handle(socket, &settings, &authorization).await; });
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                }
            }
        });
        Ok(Self { url, task })
    }
}

struct Request {
    host: String,
    port: u16,
    connect: bool,
    forward: Vec<u8>,
    prefetched: Vec<u8>,
}

async fn request(socket: &mut TcpStream, authorization: &str) -> Result<Request> {
    let mut bytes = Vec::new();
    let mut buffer = [0; 1024];
    let end = loop {
        let size = socket.read(&mut buffer).await?;
        ensure!(size != 0, "proxy request closed");
        bytes.extend_from_slice(&buffer[..size]);
        if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
            ensure!(end + 4 <= HEADER_LIMIT, "proxy request header too large");
            break end + 4;
        }
        ensure!(bytes.len() < HEADER_LIMIT, "proxy request header too large");
    };
    let text = std::str::from_utf8(&bytes[..end]).context("invalid proxy request header")?;
    let mut lines = text.split("\r\n");
    let mut first = lines
        .next()
        .context("missing proxy request")?
        .split_whitespace();
    let method = first.next().context("missing proxy method")?;
    let target = first.next().context("missing proxy target")?;
    let version = first.next().context("missing proxy HTTP version")?;
    ensure!(
        first.next().is_none() && matches!(version, "HTTP/1.0" | "HTTP/1.1"),
        "invalid proxy request"
    );
    ensure!(
        method.bytes().all(|byte| byte.is_ascii_uppercase()),
        "invalid proxy method"
    );
    let connect = method == "CONNECT";
    let url = Url::parse(&if connect {
        format!("http://{target}")
    } else {
        target.to_owned()
    })
    .map_err(|_| anyhow::anyhow!("invalid proxy destination"))?;
    ensure!(
        url.scheme() == "http"
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "invalid proxy destination"
    );
    if connect {
        // Url normalizes an explicit :80 away, so check the original authority.
        let explicit_port = target
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok());
        ensure!(
            url.path() == "/"
                && url.query().is_none()
                && explicit_port.is_some_and(|port| port != 0),
            "invalid CONNECT destination"
        );
    }
    let host = host(&url).context("missing proxy destination host")?;
    let port = url
        .port_or_known_default()
        .context("missing proxy destination port")?;
    ensure!(port != 0, "invalid proxy destination port");
    let mut authenticated = false;
    let mut forward = format!(
        "{method} {} {version}\r\n",
        &url[url::Position::BeforePath..url::Position::AfterQuery]
    );
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').context("invalid proxy header")?;
        ensure!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
            "invalid proxy header name"
        );
        if name.eq_ignore_ascii_case("proxy-authorization") {
            ensure!(
                !authenticated && equal(value.trim().as_bytes(), authorization.as_bytes()),
                "proxy authorization failed"
            );
            authenticated = true;
        } else if !name.eq_ignore_ascii_case("connection")
            && !name.eq_ignore_ascii_case("proxy-connection")
        {
            forward.push_str(line);
            forward.push_str("\r\n");
        }
    }
    ensure!(authenticated, "proxy authorization required");
    forward.push_str("Connection: close\r\n\r\n");
    Ok(Request {
        host,
        port,
        connect,
        forward: forward.into_bytes(),
        prefetched: bytes[end..].to_vec(),
    })
}

fn equal(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            == 0
}

async fn handle(mut client: TcpStream, settings: &Settings, authorization: &str) -> Result<()> {
    let request = match timeout(HANDSHAKE_TIMEOUT, request(&mut client, authorization)).await {
        Ok(Ok(request)) => request,
        _ => {
            client.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"miki\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?;
            return Ok(());
        }
    };
    let mut upstream = match timeout(
        HANDSHAKE_TIMEOUT,
        connect(settings, &request.host, request.port),
    )
    .await
    {
        Ok(Ok(socket)) => socket,
        _ => {
            client
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
            return Ok(());
        }
    };
    if request.connect {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
    } else {
        upstream.write_all(&request.forward).await?;
    }
    upstream.write_all(&request.prefetched).await?;
    copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}

async fn connect(settings: &Settings, host: &str, port: u16) -> Result<TcpStream> {
    let mut socket = TcpStream::connect((settings.host.as_str(), settings.port))
        .await
        .context("connect to SOCKS proxy")?;
    socket.set_nodelay(true)?;
    let method = if settings.credentials.is_some() { 2 } else { 0 };
    socket.write_all(&[5, 1, method]).await?;
    let mut answer = [0; 2];
    socket.read_exact(&mut answer).await?;
    ensure!(
        answer == [5, method],
        "SOCKS proxy rejected authentication method"
    );
    if let Some((user, password)) = &settings.credentials {
        let mut auth = vec![1, user.len() as u8];
        auth.extend_from_slice(user);
        auth.push(password.len() as u8);
        auth.extend_from_slice(password);
        socket.write_all(&auth).await?;
        socket.read_exact(&mut answer).await?;
        ensure!(answer == [1, 0], "SOCKS proxy authentication failed");
    }
    let mut command = vec![5, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            command.push(1);
            command.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            command.push(4);
            command.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            ensure!(
                !host.is_empty() && host.is_ascii() && host.len() <= 255,
                "invalid SOCKS destination hostname"
            );
            command.extend_from_slice(&[3, host.len() as u8]);
            command.extend_from_slice(host.as_bytes());
        }
    }
    command.extend_from_slice(&port.to_be_bytes());
    socket.write_all(&command).await?;
    let mut reply = [0; 4];
    socket.read_exact(&mut reply).await?;
    ensure!(
        reply[0] == 5 && reply[1] == 0 && reply[2] == 0,
        "SOCKS proxy refused CONNECT"
    );
    let length = match reply[3] {
        1 => 4,
        4 => 16,
        3 => socket.read_u8().await? as usize,
        _ => bail!("invalid SOCKS proxy response address"),
    };
    let mut bound = vec![0; length + 2];
    socket.read_exact(&mut bound).await?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn header(stream: &mut TcpStream) -> Vec<u8> {
        let mut bytes = Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(stream.read_u8().await.unwrap());
            assert!(bytes.len() <= HEADER_LIMIT);
        }
        bytes
    }

    fn auth(url: &Url) -> String {
        format!(
            "Basic {}",
            STANDARD.encode(format!("{}:{}", url.username(), url.password().unwrap()))
        )
    }

    #[tokio::test]
    async fn socks_wire_authentication_remote_dns_ip_families_and_reply_addresses() {
        for (destination, command, bound) in [
            (
                "relay.test",
                [vec![5, 1, 0, 3, 10], b"relay.test".to_vec(), vec![1, 187]].concat(),
                vec![5, 0, 0, 1, 127, 0, 0, 1, 0, 0],
            ),
            (
                "192.0.2.1",
                vec![5, 1, 0, 1, 192, 0, 2, 1, 1, 187],
                [vec![5, 0, 0, 3, 4], b"bind".to_vec(), vec![0, 0]].concat(),
            ),
            (
                "::1",
                [
                    vec![5, 1, 0, 4],
                    std::net::Ipv6Addr::LOCALHOST.octets().to_vec(),
                    vec![1, 187],
                ]
                .concat(),
                [vec![5, 0, 0, 4], vec![0; 18]].concat(),
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy = SocksProxy(format!(
                "socks5h://u%40ser:p%3Aass@{}",
                listener.local_addr().unwrap()
            ));
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut greeting = [0; 3];
                socket.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 2]);
                socket.write_all(&[5, 2]).await.unwrap();
                let expected = b"\x01\x05u@ser\x05p:ass";
                let mut authentication = vec![0; expected.len()];
                socket.read_exact(&mut authentication).await.unwrap();
                assert_eq!(authentication, expected);
                socket.write_all(&[1, 0]).await.unwrap();
                let mut received = vec![0; command.len()];
                socket.read_exact(&mut received).await.unwrap();
                assert_eq!(received, command);
                socket.write_all(&bound).await.unwrap();
                socket.write_all(b"hello").await.unwrap();
                let mut reply = [0; 5];
                socket.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"world");
            });
            timeout(Duration::from_secs(3), async {
                let mut socket = connect(&proxy.settings().unwrap(), destination, 443)
                    .await
                    .unwrap();
                let mut hello = [0; 5];
                socket.read_exact(&mut hello).await.unwrap();
                assert_eq!(&hello, b"hello");
                socket.write_all(b"world").await.unwrap();
                server.await.unwrap();
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn bridge_auth_connect_port_80_prefetch_and_shutdown() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bridge = Bridge::start(&SocksProxy(format!(
            "socks5://{}",
            listener.local_addr().unwrap()
        )))
        .await
        .unwrap();
        let address = bridge.url.socket_addrs(|| None).unwrap()[0];
        let mut unauthorized = TcpStream::connect(address).await.unwrap();
        unauthorized
            .write_all(b"CONNECT relay.test:80 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        assert!(header(&mut unauthorized).await.starts_with(b"HTTP/1.1 407"));
        assert!(
            timeout(Duration::from_millis(30), listener.accept())
                .await
                .is_err()
        );
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            socket.write_all(&[5, 0]).await.unwrap();
            let expected = b"\x05\x01\x00\x03\x0arelay.test\x00\x50";
            let mut command = vec![0; expected.len()];
            socket.read_exact(&mut command).await.unwrap();
            assert_eq!(command, expected);
            socket
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut prefetch = [0; 8];
            socket.read_exact(&mut prefetch).await.unwrap();
            assert_eq!(&prefetch, b"prefetch");
            socket.write_all(b"reply").await.unwrap();
            assert_eq!(
                socket.read_u8().await.unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof
            );
        });
        let mut client = TcpStream::connect(address).await.unwrap();
        client
            .write_all(
                format!(
                    "CONNECT relay.test:80 HTTP/1.1\r\nProxy-Authorization: {}\r\n\r\nprefetch",
                    auth(&bridge.url)
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        assert!(header(&mut client).await.starts_with(b"HTTP/1.1 200"));
        let mut reply = [0; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
        drop(bridge);
        timeout(Duration::from_secs(2), async {
            assert_eq!(
                client.read_u8().await.unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof
            );
            server.await.unwrap();
            assert!(TcpStream::connect(address).await.is_err());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn rejects_socks_authentication_downgrade_without_sending_credentials() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = SocksProxy(format!(
            "socks5://private-user:private-password@{}",
            listener.local_addr().unwrap()
        ));
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 2]);
            socket.write_all(&[5, 0]).await.unwrap();
            assert_eq!(
                socket.read_u8().await.unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof
            );
        });
        let error = connect(&proxy.settings().unwrap(), "relay.test", 443)
            .await
            .unwrap_err();
        assert!(!format!("{error:#}").contains("private"));
        server.await.unwrap();
    }
}
