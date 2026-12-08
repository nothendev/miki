use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    path::Path,
};

use anyhow::{Context, Result, ensure};
use iroh::SecretKey;

pub fn load(path: &Path) -> Result<SecretKey> {
    let text = std::fs::read_to_string(path).with_context(|| {
        format!(
            "read identity {}; run `miki keygen --out {}` to generate it",
            path.display(),
            path.display()
        )
    })?;
    // Keep key material and parser errors out of logs.
    let bytes = hex::decode(text.trim())
        .ok()
        .filter(|b| b.len() == 32)
        .context("identity must contain a 32-byte hex-encoded secret key")?;
    Ok(SecretKey::from_bytes(bytes.as_slice().try_into().unwrap()))
}

pub fn load_or_generate(path: &Path) -> Result<SecretKey> {
    match load(path) {
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.kind() == io::ErrorKind::NotFound) =>
        {
            generate(path)
        }
        result => result,
    }
}

pub fn create_new_file(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).with_context(|| {
        format!(
            "create {} (existing files are never overwritten)",
            path.display()
        )
    })
}

pub fn generate(path: &Path) -> Result<SecretKey> {
    ensure!(path.file_name().is_some(), "identity path must name a file");
    let mut file = create_new_file(path)?;
    let key = SecretKey::generate();
    writeln!(file, "{}", hex::encode(key.to_bytes())).context("write identity")?;
    file.sync_all().context("save identity")?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_round_trip_no_clobber_and_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node.key");
        let key = generate(&path).unwrap();
        assert_eq!(key.public(), load(&path).unwrap().public());
        assert!(generate(&path).is_err());
        assert_eq!(key.public(), load(&path).unwrap().public());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
