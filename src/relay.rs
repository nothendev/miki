//! Relay selection and credentials. Tokens are never included in Debug output or URLs.
use std::{collections::HashSet, fmt};

use anyhow::{Result, ensure};
use iroh::{RelayConfig, RelayMap, RelayMode, RelayUrl};
use serde::{Deserialize, Deserializer, Serialize};

use crate::config::Relay;

#[derive(Clone, Deserialize, Serialize)]
#[serde(transparent)]
pub struct Token(String);

impl Token {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    #[serde(default)]
    pub mode: Relay,
    pub default_token: Option<Token>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    #[serde(deserialize_with = "deserialize_url")]
    pub url: RelayUrl,
    pub token: Option<Token>,
}

fn deserialize_url<'de, D: Deserializer<'de>>(deserializer: D) -> Result<RelayUrl, D::Error> {
    let raw = String::deserialize(deserializer)?;
    let raw = raw.trim();
    let normalized = if raw.contains("://") {
        raw.to_owned()
    } else {
        format!("https://{raw}")
    };
    let url: url::Url = normalized
        .parse()
        .map_err(|_| serde::de::Error::custom("invalid relay URL"))?;
    validate_url(&url).map_err(serde::de::Error::custom)?;
    Ok(RelayUrl::from(url))
}

fn validate_url(url: &url::Url) -> Result<()> {
    ensure!(
        matches!(url.scheme(), "https" | "http") && url.host_str().is_some(),
        "relay URL must use HTTP or HTTPS and include a host"
    );
    ensure!(
        url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "relay URL must not contain credentials, a query or a fragment; use the token field for authentication"
    );
    Ok(())
}

fn validate_token(token: &Token) -> Result<()> {
    ensure!(
        !token.0.is_empty() && token.0.bytes().all(|b| b.is_ascii_graphic()),
        "relay tokens must be nonempty ASCII without whitespace or control characters"
    );
    Ok(())
}

pub fn validate(mode: Relay, default_token: Option<&Token>, servers: &[Server]) -> Result<()> {
    if mode != Relay::Custom {
        ensure!(
            servers.is_empty() && default_token.is_none(),
            "[[relays]] and relay.default_token require relay.mode = \"custom\""
        );
        return Ok(());
    }
    ensure!(
        !servers.is_empty(),
        "relay.mode = \"custom\" requires at least one [[relays]] entry"
    );
    if let Some(token) = default_token {
        validate_token(token)?;
    }
    let mut urls = HashSet::new();
    for server in servers {
        validate_url(&server.url)?;
        ensure!(urls.insert(&server.url), "duplicate relay URL");
        if let Some(token) = &server.token {
            validate_token(token)?;
        }
    }
    Ok(())
}

pub fn build_mode(
    mode: Relay,
    default_token: Option<&Token>,
    servers: &[Server],
) -> Result<RelayMode> {
    validate(mode, default_token, servers)?;
    Ok(match mode {
        Relay::Default => RelayMode::Default,
        Relay::Disabled => RelayMode::Disabled,
        Relay::Custom => {
            let map: RelayMap = servers
                .iter()
                .map(|server| {
                    let config = RelayConfig::from(server.url.clone());
                    match server.token.as_ref().or(default_token) {
                        Some(token) => config.with_auth_token(token.as_str()),
                        None => config,
                    }
                })
                .collect();
            RelayMode::Custom(map)
        }
    })
}
