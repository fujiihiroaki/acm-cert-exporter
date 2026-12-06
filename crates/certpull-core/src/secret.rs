use std::fmt;

use pkcs8::{
    EncryptedPrivateKeyInfoRef, LineEnding, PrivateKeyInfoRef,
    der::{Decode, SecretDocument, pem},
};
use rand::{TryRng, rngs::SysRng};
use zeroize::Zeroizing;

use crate::ExportError;

pub struct Passphrase(Zeroizing<Vec<u8>>);

impl Passphrase {
    /// OS の乱数源から取得した 32 バイトを、64 バイトの ASCII 16 進文字列にする。
    pub fn generate() -> Result<Self, ExportError> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut entropy = Zeroizing::new([0; 32]);
        SysRng
            .try_fill_bytes(entropy.as_mut())
            .map_err(|_| ExportError::PassphraseGeneration)?;
        let mut encoded = Zeroizing::new(vec![0; 64]);
        let (pairs, _) = encoded.as_chunks_mut::<2>();
        for (&byte, pair) in entropy.iter().zip(pairs) {
            pair[0] = HEX[usize::from(byte >> 4)];
            pair[1] = HEX[usize::from(byte & 0xf)];
        }
        Ok(Self(encoded))
    }

    /// ACM に渡すために借用する。ログやファイルに出力してはならない。
    pub fn expose_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Passphrase([REDACTED])")
    }
}

pub struct SecretPem(Zeroizing<String>);

impl SecretPem {
    /// テスト用の消去処理付き PEM バッファの所有権を受け取る。
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(pem: Zeroizing<String>) -> Self {
        Self(pem)
    }

    /// 権限を制限したファイルへの保存用に借用する。ログには出力しない。
    pub fn expose_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// ACM の暗号化 PKCS#8 PEM を、暗号化されていない PKCS#8 PEM に変換する。
    pub fn decrypt(encrypted_pem: &str, passphrase: &Passphrase) -> Result<Self, ExportError> {
        // pkcs8 0.11 の直接の PEM 解析を避け、PEM のラベルと DER を別々に検証する。
        let (label, der) = SecretDocument::from_pem(encrypted_pem.trim_end())
            .map_err(|_| ExportError::KeyDecrypt)?;
        if label != "ENCRYPTED PRIVATE KEY" {
            return Err(ExportError::KeyDecrypt);
        }
        let encrypted = EncryptedPrivateKeyInfoRef::from_der(der.as_bytes())
            .map_err(|_| ExportError::KeyDecrypt)?;
        // 復号に失敗した場合も、平文になり得るバッファを消去する。
        let mut buffer = Zeroizing::new(encrypted.encrypted_data.as_ref().to_vec());
        let plaintext = encrypted
            .encryption_algorithm
            .decrypt_in_place(passphrase.expose_bytes(), &mut buffer)
            .map_err(|_| ExportError::KeyDecrypt)?;
        PrivateKeyInfoRef::from_der(plaintext).map_err(|_| ExportError::KeyDecrypt)?;
        let pem = pem::encode_string("PRIVATE KEY", LineEnding::LF, plaintext)
            .map_err(|_| ExportError::KeyDecrypt)?;
        Ok(Self(Zeroizing::new(pem)))
    }
}

impl fmt::Debug for SecretPem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretPem([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use zeroize::{Zeroize, ZeroizeOnDrop};

    // .NET で生成した合成鍵。PBES2、PBKDF2-HMAC-SHA1（2,048 回）、AES-256-CBC。
    const ENCRYPTED: &str = "\
-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIBBjBRBgkqhkiG9w0BBQ0wRDAjBgkqhkiG9w0BBQwwFgQQq9l387k+N0FGFPqr
Yl/NLQICCAAwHQYJYIZIAWUDBAEqBBA5z/QarmtjxfBK98KdguyFBIGw8Oq2CmgQ
o5IffdhkXs/YPIJCanH3r0Y3P+rjili7TZN/dvW9fsMOtudzute+OJYIaPVgyDAs
wNY/Yeg5fbB7IWIKSnn+ALYfQJbXRT6BOWfB7XPxvHZj0C0qyXVX9FdVp6vrwacZ
/CtJVVbzMoqw7WZ6KK01xuAB5kAmOy6A3XortkaJ0V07cWaArDx9qQtog5+RDh89
I1u9FN5hxIEd8vLkkAdv9hO+2+UT8VTopBo=
-----END ENCRYPTED PRIVATE KEY-----
";

    fn test_passphrase(bytes: &[u8]) -> Passphrase {
        Passphrase(Zeroizing::new(bytes.to_vec()))
    }

    #[test]
    fn debug_redacts_secrets() {
        let passphrase = test_passphrase(b"synthetic-passphrase");
        let key = SecretPem::new(Zeroizing::new("synthetic-private-key".into()));
        assert_eq!(format!("{passphrase:?}"), "Passphrase([REDACTED])");
        assert_eq!(format!("{key:?}"), "SecretPem([REDACTED])");
    }

    #[test]
    fn secrets_use_zeroize_on_drop() {
        // 解放後のメモリは参照せず、Drop の契約と消去処理を検証する。
        fn check<T: ZeroizeOnDrop + Zeroize>(secret: &mut T) {
            secret.zeroize();
        }
        let mut passphrase = test_passphrase(b"synthetic-passphrase");
        let mut key = SecretPem::new(Zeroizing::new("synthetic-private-key".into()));
        check(&mut passphrase.0);
        check(&mut key.0);
        assert!(passphrase.expose_bytes().is_empty());
        assert!(key.expose_bytes().is_empty());
    }

    #[test]
    fn generated_passphrases_are_distinct_and_acm_compatible() {
        let first = Passphrase::generate().unwrap();
        let second = Passphrase::generate().unwrap();
        for passphrase in [&first, &second] {
            let bytes = passphrase.expose_bytes();
            assert_eq!(bytes.len(), 64);
            assert!(bytes.iter().all(u8::is_ascii_hexdigit));
        }
        assert!(first.expose_bytes() != second.expose_bytes());
    }

    #[test]
    fn decrypts_acm_compatible_pkcs8() {
        let key = SecretPem::decrypt(ENCRYPTED, &test_passphrase(b"synthetic-demo-only")).unwrap();
        let (label, der) =
            SecretDocument::from_pem(std::str::from_utf8(key.expose_bytes()).unwrap()).unwrap();
        assert_eq!(label, "PRIVATE KEY");
        // 期待値は .NET の PBKDF2 と AES-CBC で復号した DER の SHA-256。
        assert_eq!(
            Sha256::digest(der.as_bytes()).as_slice(),
            [
                0x00, 0x02, 0xc9, 0xef, 0xda, 0x5f, 0x73, 0xf6, 0xbf, 0x98, 0xce, 0xaf, 0xa7, 0x90,
                0xe5, 0x8d, 0x86, 0xb7, 0x86, 0xfa, 0x08, 0x6c, 0x53, 0x33, 0x50, 0xc1, 0x6c, 0x8e,
                0xa8, 0x3d, 0x53, 0x5f,
            ]
        );
    }

    #[test]
    fn rejects_wrong_passphrase_and_wrong_pem_label() {
        assert!(matches!(
            SecretPem::decrypt(ENCRYPTED, &test_passphrase(b"synthetic-wrong-password")),
            Err(ExportError::KeyDecrypt)
        ));
        let wrong_label = ENCRYPTED.replace("ENCRYPTED PRIVATE KEY", "PRIVATE KEY");
        assert!(matches!(
            SecretPem::decrypt(&wrong_label, &test_passphrase(b"synthetic-demo-only")),
            Err(ExportError::KeyDecrypt)
        ));
    }
}
