use std::fmt::Write;

use x509_parser::prelude::{parse_x509_certificate, parse_x509_pem};

use crate::ExportError;

/// 最初の証明書のシリアル番号を ACM と同じコロン区切りの 16 進数で返す。
pub fn certificate_serial(pem: &[u8]) -> Result<String, ExportError> {
    let (_, pem) = parse_x509_pem(pem).map_err(|_| ExportError::InvalidCertificate)?;
    if pem.label != "CERTIFICATE" {
        return Err(ExportError::InvalidCertificate);
    }
    let (remaining, cert) =
        parse_x509_certificate(&pem.contents).map_err(|_| ExportError::InvalidCertificate)?;
    if !remaining.is_empty() {
        return Err(ExportError::InvalidCertificate);
    }
    // DER INTEGER の符号用バイトは ACM のシリアル番号表記に含めない。
    let raw = cert.raw_serial();
    let serial = match raw {
        [0, next, ..] if next & 0x80 != 0 => &raw[1..],
        [first, ..] if first & 0x80 == 0 => raw,
        _ => return Err(ExportError::InvalidCertificate),
    };
    let mut formatted = String::with_capacity(3 * serial.len() - 1);
    for (i, byte) in serial.iter().enumerate() {
        if i != 0 {
            formatted.push(':');
        }
        write!(formatted, "{byte:02x}").map_err(|_| ExportError::InvalidCertificate)?;
    }
    Ok(formatted)
}

#[cfg(test)]
mod tests {
    use super::*;

    // .NET でシリアル番号 0x8001 を指定して生成した合成証明書。
    const CERTIFICATE: &str = "\
-----BEGIN CERTIFICATE-----
MIIBHjCBxaADAgECAgMAgAEwCgYIKoZIzj0EAwIwGDEWMBQGA1UEAxMNY2VydHB1
bGwudGVzdDAeFw0yNTAxMDEwMDAwMDBaFw0yNTAyMDEwMDAwMDBaMBgxFjAUBgNV
BAMTDWNlcnRwdWxsLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQM1i5P
XXM8voj5/GjLHfhY4BRJWR6sGXsT6k4qnsQkqVZafGX75YhVCKQOFXmWhw1uLs2q
0qqqfVcF1n7Pacl1MAoGCCqGSM49BAMCA0gAMEUCIQD+EPAxxXncOCZE4hLkZxRC
wP0m0j3hQxaIC027F+w8igIgdzm8wEXKV5NN7thIhJmtEWQJsUPmKqShB8HXKbRt
Owg=
-----END CERTIFICATE-----
";

    #[test]
    fn reads_known_serial_without_der_sign_padding() {
        assert_eq!(certificate_serial(CERTIFICATE.as_bytes()).unwrap(), "80:01");
    }

    #[test]
    fn rejects_invalid_certificate_and_wrong_label() {
        let wrong_label = CERTIFICATE.replace("CERTIFICATE", "PUBLIC KEY");
        for invalid in ["not PEM", &wrong_label] {
            assert!(matches!(
                certificate_serial(invalid.as_bytes()),
                Err(ExportError::InvalidCertificate)
            ));
        }
    }
}
