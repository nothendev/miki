use std::process::Command;

fn miki() -> Command {
    Command::new(env!("CARGO_BIN_EXE_miki"))
}

#[cfg(target_os = "linux")]
#[test]
fn quick_creates_and_reuses_an_identity_without_toml() {
    let dir = tempfile::tempdir().unwrap();
    let remote = iroh::SecretKey::from_bytes(&[42; 32]).public().to_string();
    let quick = |local: &str, peer: &str| {
        miki()
            .args(["quick", local, &remote, peer])
            .current_dir(dir.path())
            // Make startup stop at the Linux interface setup without needing privileges.
            .env("PATH", dir.path())
            .output()
            .unwrap()
    };

    let first = quick("10.42.0.1", "10.42.0.2");
    assert!(!first.status.success());
    let stderr = String::from_utf8_lossy(&first.stderr);
    assert!(stderr.contains("execute ip"), "{stderr}");
    let key_path = dir.path().join("miki.key");
    let key = miki::identity::load(&key_path).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&first.stdout).trim(),
        format!("Endpoint ID: {}", key.public())
    );
    assert!(!dir.path().join("miki.toml").exists());

    let second = quick("fd42::1/128", "fd42::2");
    assert!(!second.status.success());
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(stderr.contains("execute ip"), "{stderr}");
    assert_eq!(first.stdout, second.stdout);
    assert_eq!(
        key.to_bytes(),
        miki::identity::load(&key_path).unwrap().to_bytes()
    );
}

#[test]
fn init_check_id_and_no_overwrite_work_from_another_directory() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.toml");
    let init = miki()
        .args(["init", "--address", "10.42.0.1/32", "--config"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let identity = miki()
        .arg("id")
        .arg("--config")
        .arg(&path)
        .current_dir("/")
        .output()
        .unwrap();
    assert!(identity.status.success());
    let id = String::from_utf8(identity.stdout).unwrap();
    assert!(String::from_utf8(init.stdout).unwrap().contains(id.trim()));
    let check = miki()
        .arg("check")
        .arg("--config")
        .arg(&path)
        .current_dir("/")
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    let key = std::fs::read(dir.path().join("node.key")).unwrap();
    let repeat = miki()
        .arg("init")
        .arg("--config")
        .arg(&path)
        .output()
        .unwrap();
    assert!(!repeat.status.success());
    assert_eq!(key, std::fs::read(dir.path().join("node.key")).unwrap());
}

#[test]
fn generated_config_accepts_custom_relay_and_peer_tables() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("node.toml");
    let init = miki()
        .arg("init")
        .arg("--config")
        .arg(&path)
        .output()
        .unwrap();
    assert!(init.status.success());
    let original = std::fs::read_to_string(&path).unwrap();
    assert!(original.contains("mode = \"default\""));
    let mut config = original.replacen(
        "mode = \"default\"",
        "mode = \"custom\"\ndefault_token = \"global-test-token\"",
        1,
    );
    config.push_str("\n[[relays]]\nurl = 'relay1.lol'\n[[relays]]\nurl = 'relay2.lol'\ntoken = 'override-test-token'\n");
    let remote = iroh::SecretKey::from_bytes(&[42; 32]).public();
    config.push_str(&format!(
        "\n[[peers]]\nname = 'remote'\nendpoint_id = '{remote}'\nallowed_ips = ['10.42.0.2/32']\n"
    ));
    std::fs::write(&path, config).unwrap();
    let check = miki()
        .arg("check")
        .arg("--config")
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&check.stdout),
        String::from_utf8_lossy(&check.stderr)
    );
    assert!(!output.contains("global-test-token") && !output.contains("override-test-token"));
}
