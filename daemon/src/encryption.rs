//! age public-key encryption for finished recordings.
//!
//! The device holds only a public key and cannot decrypt its own captures.
//! Decryption happens off-device with the private half. No passphrase is
//! required at boot, so the headless plug-in-and-forget model survives.

use std::io::Write;
use std::path::{Path, PathBuf};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum EncryptionError {
    #[error("invalid age recipient: {0}")]
    InvalidRecipient(String),
    #[error("failed to read plaintext: {0}")]
    ReadError(std::io::Error),
    #[error("failed to write ciphertext: {0}")]
    WriteError(std::io::Error),
    #[error("age encryption failed: {0}")]
    AgeError(String),
}

/// Encrypts `plaintext` to `recipient`, writing `<plaintext>.age` alongside it.
///
/// Leaves the plaintext in place — shredding is the caller's job, so that a
/// failed write never destroys the only copy of a capture.
///
/// Synchronous on purpose: this runs once per recording close, and the caller
/// wraps it in `spawn_blocking`. Using the sync age API avoids depending on the
/// crate's async feature for a once-per-session operation.
pub fn encrypt_file(plaintext: &Path, recipient: &str) -> Result<PathBuf, EncryptionError> {
    let recipient: age::x25519::Recipient = recipient
        .parse()
        .map_err(|e| EncryptionError::InvalidRecipient(format!("{e:?}")))?;

    let data = std::fs::read(plaintext).map_err(EncryptionError::ReadError)?;

    let mut out_path = plaintext.as_os_str().to_owned();
    out_path.push(".age");
    let out_path = PathBuf::from(out_path);

    // Write to a temp file and rename, so an interrupted encryption never
    // leaves a truncated .age that looks complete.
    let tmp_path = {
        let mut p = out_path.as_os_str().to_owned();
        p.push(".partial");
        PathBuf::from(p)
    };

    let result = (|| -> Result<(), EncryptionError> {
        let out_file = std::fs::File::create(&tmp_path).map_err(EncryptionError::WriteError)?;
        let encryptor =
            age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                .map_err(|e| EncryptionError::AgeError(format!("{e:?}")))?;
        let mut writer = encryptor
            .wrap_output(out_file)
            .map_err(|e| EncryptionError::AgeError(format!("{e:?}")))?;
        writer
            .write_all(&data)
            .map_err(EncryptionError::WriteError)?;
        writer
            .finish()
            .map_err(|e| EncryptionError::AgeError(format!("{e:?}")))?;
        Ok(())
    })();

    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    std::fs::rename(&tmp_path, &out_path).map_err(EncryptionError::WriteError)?;
    Ok(out_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    /// A throwaway keypair per test. Generated rather than hardcoded: what
    /// matters is the round-trip property, not any particular key, and a
    /// literal would only invite someone to reuse it somewhere real.
    fn test_identity() -> age::x25519::Identity {
        age::x25519::Identity::generate()
    }

    #[test]
    fn test_encrypt_file_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let plaintext_path = dir.path().join("capture.qmdl");
        std::fs::write(&plaintext_path, b"sensitive imsi bytes").unwrap();

        let identity = test_identity();
        let recipient = identity.to_public().to_string();

        let encrypted_path = encrypt_file(&plaintext_path, &recipient).unwrap();
        assert_eq!(encrypted_path, dir.path().join("capture.qmdl.age"));
        assert!(
            plaintext_path.exists(),
            "encrypt_file must leave the plaintext for the caller to shred",
        );

        let ciphertext = std::fs::read(&encrypted_path).unwrap();
        assert_ne!(
            ciphertext.as_slice(),
            b"sensitive imsi bytes".as_slice(),
            "output must not be plaintext",
        );

        let decryptor = age::Decryptor::new(&ciphertext[..]).unwrap();
        let mut reader = decryptor
            .decrypt(std::iter::once(&identity as &dyn age::Identity))
            .unwrap();
        let mut decrypted = Vec::new();
        reader.read_to_end(&mut decrypted).unwrap();
        assert_eq!(decrypted.as_slice(), b"sensitive imsi bytes".as_slice());
    }

    #[test]
    fn test_encrypt_file_rejects_a_malformed_recipient() {
        let dir = tempfile::tempdir().unwrap();
        let plaintext_path = dir.path().join("capture.qmdl");
        std::fs::write(&plaintext_path, b"data").unwrap();

        let err = encrypt_file(&plaintext_path, "not-an-age-key").unwrap_err();
        assert!(
            matches!(err, EncryptionError::InvalidRecipient(_)),
            "expected InvalidRecipient, got {err:?}",
        );
        assert!(
            !dir.path().join("capture.qmdl.age").exists(),
            "a failed encryption must not leave a partial .age file",
        );
        assert!(
            plaintext_path.exists(),
            "a failed encryption must not destroy the plaintext",
        );
    }
}
