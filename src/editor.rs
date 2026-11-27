//! Apply form edits without rewriting unrelated TOML settings and comments.
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value as Json};
use toml_edit::{Array, ArrayOfTables, DocumentMut, Item, Table, TableLike, Value};

pub fn model(text: &str) -> Result<String> {
    let value: toml::Value =
        toml::from_str(text).map_err(|error| anyhow::anyhow!("parse TOML: {}", error.message()))?;
    Ok(serde_json::to_string(&value)?)
}

fn value(json: &Json) -> Result<Value> {
    Ok(match json {
        Json::String(text) => Value::from(text.as_str()),
        Json::Number(number) => Value::from(number.as_i64().context("expected an integer")?),
        Json::Bool(boolean) => Value::from(*boolean),
        Json::Array(values) => {
            let mut array = Array::new();
            for entry in values {
                array.push(value(entry)?);
            }
            Value::Array(array)
        }
        _ => bail!("unsupported form field value"),
    })
}

fn fields(table: &mut dyn TableLike, patch: &Map<String, Json>, allowed: &[&str]) -> Result<()> {
    for (key, json) in patch {
        if key == "_index" {
            continue;
        }
        ensure!(
            allowed.contains(&key.as_str()),
            "unsupported form field {key}"
        );
        if json.is_null() {
            table.remove(key);
            continue;
        }
        let mut next = value(json)?;
        if let Some(old) = table.get(key).and_then(Item::as_value) {
            *next.decor_mut() = old.decor().clone();
        }
        if let Some(old) = table.get_mut(key) {
            // Inserting an existing key reformats its key decoration, which can
            // carry a leading comment. Replace only the value instead.
            *old = Item::Value(next);
        } else {
            table.insert(key, Item::Value(next));
        }
    }
    Ok(())
}

fn tables(item: Option<&Item>) -> Result<Vec<Table>> {
    match item {
        None | Some(Item::None) => Ok(Vec::new()),
        Some(Item::ArrayOfTables(tables)) => Ok(tables.iter().cloned().collect()),
        Some(Item::Value(Value::Array(array))) => array
            .iter()
            .map(|entry| {
                Item::Value(entry.clone())
                    .into_table()
                    .map_err(|_| anyhow::anyhow!("expected a table in configuration list"))
            })
            .collect(),
        _ => bail!("expected a list of configuration tables"),
    }
}

pub fn apply(text: &str, patch: &str) -> Result<String> {
    let mut document: DocumentMut = text.parse().map_err(|_: toml_edit::TomlError| {
        anyhow::anyhow!("invalid TOML; fix it in the raw editor first")
    })?;
    let patch: Map<String, Json> = serde_json::from_str(patch).context("invalid form changes")?;
    for (section, json) in patch {
        match section.as_str() {
            "interface" | "transport" | "relay" => {
                let changes = json.as_object().context("expected form section")?;
                if changes.is_empty() {
                    continue;
                }
                if !document.contains_key(&section) {
                    document[&section] = Item::Table(Table::new());
                }
                let table = document[&section]
                    .as_table_like_mut()
                    .context("expected a TOML section")?;
                let allowed: &[&str] = match section.as_str() {
                    "interface" => &["addresses", "mtu"],
                    "transport" => &["bind", "socks_proxy"],
                    _ => &["mode", "default_token"],
                };
                fields(table, changes, allowed)?;
            }
            "peers" | "relays" => {
                let changes = json.as_array().context("expected form entries")?;
                ensure!(changes.len() <= 256, "at most 256 entries are supported");
                let original = tables(document.get(&section))?;
                let mut used = std::collections::HashSet::new();
                let mut next = ArrayOfTables::new();
                for entry in changes {
                    let entry = entry.as_object().context("expected form entry")?;
                    let mut table = match entry.get("_index").filter(|index| !index.is_null()) {
                        Some(index) => {
                            let index =
                                index.as_u64().context("invalid original entry index")? as usize;
                            ensure!(used.insert(index), "duplicate original entry index");
                            original
                                .get(index)
                                .context("original entry no longer exists")?
                                .clone()
                        }
                        None => Table::new(),
                    };
                    let allowed: &[&str] = if section == "peers" {
                        &[
                            "name",
                            "endpoint_id",
                            "allowed_ips",
                            "connect",
                            "relay_url",
                            "direct_addresses",
                        ]
                    } else {
                        &["url", "token"]
                    };
                    fields(&mut table, entry, allowed)?;
                    next.push(table);
                }
                if next.is_empty() {
                    document.remove(&section);
                } else {
                    document[&section] = Item::ArrayOfTables(next);
                }
            }
            _ => bail!("unsupported form section"),
        }
    }
    Ok(document.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_keep_comments_unexposed_settings_and_the_correct_peer_after_removal() {
        let text = "# profile\nsecret_key_file = 'device.key'\n[interface]\naddresses = ['10.42.0.3/32']\nmtu = 1500 # ceiling\ndynamic_mtu = false\n[windows]\nauto_setup = true\n[[peers]]\nname = 'remove'\nendpoint_id = 'first'\n[[peers]]\n# keep this peer\nname = 'keep'\nendpoint_id = 'second'\nallowed_ips = ['10.42.0.2/32']\n";
        let output = apply(
            text,
            r#"{"interface":{"mtu":1400},"peers":[{"_index":1,"name":"renamed"}]}"#,
        )
        .unwrap();
        assert!(output.contains("# profile"));
        assert!(output.contains("1400 # ceiling"));
        assert!(output.contains("# keep this peer"));
        assert!(output.contains("dynamic_mtu = false"));
        assert!(output.contains("auto_setup = true"));
        let parsed: toml::Value = toml::from_str(&output).unwrap();
        assert_eq!(parsed["peers"].as_array().unwrap().len(), 1);
        assert_eq!(parsed["peers"][0]["endpoint_id"].as_str(), Some("second"));
        assert_eq!(parsed["peers"][0]["name"].as_str(), Some("renamed"));
        assert_eq!(apply(text, "{}").unwrap(), text);
    }

    #[test]
    fn handles_inline_tables_new_entries_escaping_and_optional_removal() {
        let text = "peers = [{name = 'old', endpoint_id = 'id', allowed_ips = ['10.0.0.1/32'], connect = 'passive'}]\ninterface = {addresses = ['10.0.0.2/32'], mtu = 1500}\n[relay]\nmode = 'custom'\ndefault_token = 'private-token'\n";
        let output = apply(text, r#"{"interface":{"mtu":1280},"relay":{"default_token":null},"peers":[{"_index":0,"name":"quote\"and\\slash"},{"_index":null,"name":"new","endpoint_id":"another","allowed_ips":["fd42::1/128"]}]}"#).unwrap();
        let parsed: toml::Value = toml::from_str(&output).unwrap();
        assert_eq!(parsed["interface"]["mtu"].as_integer(), Some(1280));
        assert!(parsed["relay"].get("default_token").is_none());
        assert_eq!(
            parsed["peers"][0]["name"].as_str(),
            Some("quote\"and\\slash")
        );
        assert_eq!(parsed["peers"][0]["connect"].as_str(), Some("passive"));
        assert_eq!(parsed["peers"].as_array().unwrap().len(), 2);
        assert!(apply(text, r#"{"peers":[{"_index":20}]}"#).is_err());
        assert!(apply(text, r#"{"secret_key_file":"elsewhere"}"#).is_err());
    }

    #[test]
    fn socks_proxy_form_changes_preserve_other_transport_options() {
        let text = "[transport]\n# choose a proxy\nsocks_proxy = 'socks5://localhost:1080' # remote access\nrelay = 'custom'\n";
        let updated = apply(
            text,
            r#"{"transport":{"socks_proxy":"socks5h://user:p%40ss@127.0.0.1:9050"}}"#,
        )
        .unwrap();
        assert!(updated.contains("# choose a proxy"));
        assert!(updated.contains("# remote access"));
        let model: serde_json::Value = serde_json::from_str(&model(&updated).unwrap()).unwrap();
        assert_eq!(
            model["transport"]["socks_proxy"],
            "socks5h://user:p%40ss@127.0.0.1:9050"
        );
        assert_eq!(model["transport"]["relay"], "custom");
        let removed = apply(&updated, r#"{"transport":{"socks_proxy":null}}"#).unwrap();
        let parsed: toml::Value = toml::from_str(&removed).unwrap();
        assert!(parsed["transport"].get("socks_proxy").is_none());
        assert_eq!(parsed["transport"]["relay"].as_str(), Some("custom"));
    }
}
