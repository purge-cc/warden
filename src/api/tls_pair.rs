//! The certificate and key the API listener serves, read from the files that
//! `[api] tls_cert` and `tls_key` name.
//!
//! The listener reads them again on every start and reload, so a renewed
//! pair applies without a restart. The fingerprint is the value an agent
//! client pins, so it must equal what `openssl x509 -fingerprint -sha256`
//! prints: SHA-256 over the full DER of the first certificate, as
//! `cluster::certgen` computes it for a primary.
//!
//! Everything here runs on operator files, and a release build aborts on a
//! panic, so the module denies the panicking shortcuts outside its tests.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use anyhow::{anyhow, bail, ensure, Context};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::config::settings::ApiConfig;

/// A certificate this close to its notAfter makes the listener warn.
pub const EXPIRY_WARN_DAYS: i64 = 30;

/// A PEM private key is a few KiB; a bigger file is no key.
const MAX_KEY_BYTES: u64 = 64 * 1024;

/// A certificate and key pair read from disk, both checked to parse.
#[derive(Clone)]
pub struct TlsPair {
    pub cert_pem: Vec<u8>,
    pub key_pem: Zeroizing<Vec<u8>>,
    /// Lowercase hex SHA-256 over the DER of the first certificate.
    pub sha256_hex: String,
    /// notAfter of the first certificate, in Unix seconds.
    pub not_after_unix: i64,
    /// The DNS names in the first certificate's subjectAltName, lowercase
    /// and without a trailing dot.
    pub dns_names: Vec<String>,
}

// The key never reaches a log line or a test failure message.
impl std::fmt::Debug for TlsPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsPair")
            .field("sha256_hex", &self.sha256_hex)
            .field("not_after_unix", &self.not_after_unix)
            .field("dns_names", &self.dns_names)
            .finish_non_exhaustive()
    }
}

/// The pair `[api]` names, or `None` when neither path is set (plain HTTP,
/// which the validator allows only on loopback).
///
/// The key-mode rule applies only with agent access on: a REST pair kept at
/// 0640 for a group that reads it keeps working until the operator turns
/// agent access on.
pub fn load_configured(api: &ApiConfig) -> anyhow::Result<Option<TlsPair>> {
    match (&api.tls_cert, &api.tls_key) {
        (Some(cert), Some(key)) => load_pair(cert, key, api.mcp_enabled).map(Some),
        (None, None) => Ok(None),
        _ => bail!("API TLS requires both tls_cert and tls_key"),
    }
}

/// Read and check a pair. With `require_private_key_mode`, a key file that
/// group or other users can access is refused, as ssh refuses such a key.
pub fn load_pair(
    cert: &Path,
    key: &Path,
    require_private_key_mode: bool,
) -> anyhow::Result<TlsPair> {
    let cert_pem = std::fs::read(cert)
        .with_context(|| format!("failed to read API certificate {}", cert.display()))?;
    let key_pem = read_key(key, require_private_key_mode)?;

    let der = first_certificate(&cert_pem)
        .with_context(|| format!("API certificate {}", cert.display()))?;
    let not_after_unix =
        not_after_der(&der).with_context(|| format!("API certificate {}", cert.display()))?;
    let dns_names =
        dns_names_der(&der).with_context(|| format!("API certificate {}", cert.display()))?;
    PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|error| {
            anyhow!(
                "API private key {} holds no usable PEM private key ({error})",
                key.display()
            )
        })?
        // Only a parse check: the listener decodes its own copy.
        .zeroize();

    Ok(TlsPair {
        sha256_hex: hex::encode(Sha256::digest(&der)),
        not_after_unix,
        dns_names,
        cert_pem,
        key_pem,
    })
}

/// Lowercase hex SHA-256 over the DER of the first certificate in `cert_pem`.
pub fn fingerprint_pem(cert_pem: &[u8]) -> anyhow::Result<String> {
    Ok(hex::encode(Sha256::digest(first_certificate(cert_pem)?)))
}

/// notAfter of the first certificate in `cert_pem`, in Unix seconds.
pub fn not_after_pem(cert_pem: &[u8]) -> anyhow::Result<i64> {
    not_after_der(&first_certificate(cert_pem)?)
}

/// The iPAddress entries of the subjectAltName of the first certificate in
/// `cert_pem`; empty without one.
pub fn ip_addresses_pem(cert_pem: &[u8]) -> anyhow::Result<Vec<IpAddr>> {
    ip_addresses(general_names_der(&first_certificate(cert_pem)?)?)
}

// The mode is read from the open file, so a swap between the check and the
// read cannot slip a looser file past it.
fn read_key(key: &Path, require_private_key_mode: bool) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let failed = || format!("failed to read API private key {}", key.display());
    let mut file = std::fs::File::open(key).with_context(failed)?;
    let metadata = file.metadata().with_context(failed)?;
    if require_private_key_mode {
        let mode = metadata.permissions().mode();
        ensure!(
            mode & 0o077 == 0,
            "API private key {} has mode {:04o}: group or other users can access it. \
             Agent access needs the key readable by its owner only: chmod 600 {}",
            key.display(),
            mode & 0o7777,
            key.display()
        );
    }
    ensure!(
        metadata.len() <= MAX_KEY_BYTES,
        "API private key {} is larger than 64 KiB, which no PEM private key is",
        key.display()
    );
    // Sized once and filled in place: a buffer that grew while reading
    // would leave copies of the key in freed memory.
    let mut pem = Zeroizing::new(vec![0; usize::try_from(metadata.len())?]);
    file.read_exact(&mut pem).with_context(failed)?;
    Ok(pem)
}

fn first_certificate(cert_pem: &[u8]) -> anyhow::Result<CertificateDer<'static>> {
    match CertificateDer::pem_slice_iter(cert_pem).next() {
        Some(Ok(der)) => Ok(der),
        Some(Err(error)) => bail!("is not valid PEM ({error})"),
        None => bail!("contains no CERTIFICATE block"),
    }
}

const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const OCTET_STRING: u8 = 0x04;
const OBJECT_IDENTIFIER: u8 = 0x06;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const SEQUENCE: u8 = 0x30;
const DNS_NAME: u8 = 0x82;
const IP_ADDRESS: u8 = 0x87;
const VERSION: u8 = 0xa0;
const EXTENSIONS: u8 = 0xa3;
/// 2.5.29.17, id-ce-subjectAltName.
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

/// The `tbsCertificate` fields from `validity` on (RFC 5280 §4.1). The lock
/// holds no X.509 parser, and notAfter and the subjectAltName entries are
/// all the listener, status and `warden agent cert show` need.
fn from_validity(der: &[u8]) -> anyhow::Result<&[u8]> {
    let certificate = expect_element(der, SEQUENCE)?.0;
    let tbs = expect_element(certificate, SEQUENCE)?.0;
    let mut rest = tbs;
    let (tag, _, after) = der_element(rest)?;
    if tag == VERSION {
        rest = after;
    }
    rest = expect_element(rest, INTEGER)?.1; // serialNumber
    rest = expect_element(rest, SEQUENCE)?.1; // signature
    rest = expect_element(rest, SEQUENCE)?.1; // issuer
    Ok(rest)
}

fn not_after_der(der: &[u8]) -> anyhow::Result<i64> {
    let validity = expect_element(from_validity(der)?, SEQUENCE)?.0;
    let (_, _, after_not_before) = der_element(validity)?;
    let (tag, time, _) = der_element(after_not_before)?;
    asn1_time(tag, time)
}

/// The dNSName entries of the subjectAltName extension (RFC 5280
/// §4.2.1.6), lowercase and without a trailing dot; empty without one.
fn dns_names_der(der: &[u8]) -> anyhow::Result<Vec<String>> {
    dns_names(general_names_der(der)?)
}

/// The contents of the subjectAltName GeneralNames sequence; empty without
/// the extension.
fn general_names_der(der: &[u8]) -> anyhow::Result<&[u8]> {
    let mut rest = expect_element(from_validity(der)?, SEQUENCE)?.1; // validity
    rest = expect_element(rest, SEQUENCE)?.1; // subject
    rest = expect_element(rest, SEQUENCE)?.1; // subjectPublicKeyInfo
                                              // The two optional unique IDs, then the optional extensions.
    while !rest.is_empty() {
        let (tag, body, after) = der_element(rest)?;
        rest = after;
        if tag != EXTENSIONS {
            continue;
        }
        let mut extensions = expect_element(body, SEQUENCE)?.0;
        while !extensions.is_empty() {
            let (extension, after) = expect_element(extensions, SEQUENCE)?;
            extensions = after;
            let (oid, mut value) = expect_element(extension, OBJECT_IDENTIFIER)?;
            if oid != SUBJECT_ALT_NAME {
                continue;
            }
            let (tag, _, after) = der_element(value)?;
            if tag == BOOLEAN {
                value = after; // critical
            }
            let general_names = expect_element(value, OCTET_STRING)?.0;
            return Ok(expect_element(general_names, SEQUENCE)?.0);
        }
    }
    Ok(&[])
}

fn dns_names(mut general_names: &[u8]) -> anyhow::Result<Vec<String>> {
    let mut names = Vec::new();
    while !general_names.is_empty() {
        let (tag, body, after) = der_element(general_names)?;
        general_names = after;
        let name = body.strip_suffix(b".").unwrap_or(body);
        // A dNSName is ASCII; an empty one would match an empty Host header.
        if tag == DNS_NAME && name.is_ascii() && !name.is_empty() {
            names.push(
                name.iter()
                    .map(|byte| char::from(byte.to_ascii_lowercase()))
                    .collect(),
            );
        }
    }
    Ok(names)
}

/// An iPAddress entry of another length than an IPv4 or IPv6 address names
/// no address, so it is skipped.
fn ip_addresses(mut general_names: &[u8]) -> anyhow::Result<Vec<IpAddr>> {
    let mut addresses = Vec::new();
    while !general_names.is_empty() {
        let (tag, body, after) = der_element(general_names)?;
        general_names = after;
        if tag != IP_ADDRESS {
            continue;
        }
        if let Ok(octets) = <[u8; 4]>::try_from(body) {
            addresses.push(IpAddr::V4(Ipv4Addr::from(octets)));
        } else if let Ok(octets) = <[u8; 16]>::try_from(body) {
            addresses.push(IpAddr::V6(Ipv6Addr::from(octets)));
        }
    }
    Ok(addresses)
}

fn expect_element(input: &[u8], want: u8) -> anyhow::Result<(&[u8], &[u8])> {
    let (tag, body, rest) = der_element(input)?;
    ensure!(
        tag == want,
        "certificate DER has tag {tag:#04x} where {want:#04x} belongs"
    );
    Ok((body, rest))
}

/// One DER element: its tag, its contents and the bytes after it.
fn der_element(input: &[u8]) -> anyhow::Result<(u8, &[u8], &[u8])> {
    let truncated = || anyhow!("certificate DER is truncated");
    let (&tag, rest) = input.split_first().ok_or_else(truncated)?;
    ensure!(tag & 0x1f != 0x1f, "certificate DER uses a multi-byte tag");
    let (&first, rest) = rest.split_first().ok_or_else(truncated)?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        ensure!(
            (1..=4).contains(&count),
            "certificate DER has an unsupported length form"
        );
        let (bytes, rest) = rest.split_at_checked(count).ok_or_else(truncated)?;
        let len = bytes
            .iter()
            .fold(0usize, |len, byte| (len << 8) | usize::from(*byte));
        (len, rest)
    };
    let (body, rest) = rest.split_at_checked(len).ok_or_else(truncated)?;
    Ok((tag, body, rest))
}

/// UTCTime `YYMMDDHHMMSSZ` (years 1950-2049, RFC 5280 §4.1.2.5.1) or
/// GeneralizedTime `YYYYMMDDHHMMSSZ`, the only forms RFC 5280 allows.
fn asn1_time(tag: u8, text: &[u8]) -> anyhow::Result<i64> {
    let (year, at) = match (tag, text.len()) {
        (UTC_TIME, 13) => {
            let yy = digits(text, 0, 2)?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2)
        }
        (GENERALIZED_TIME, 15) => (digits(text, 0, 4)?, 4),
        _ => bail!("certificate notAfter is not a UTC time in a form RFC 5280 allows"),
    };
    ensure!(
        text.last() == Some(&b'Z'),
        "certificate notAfter is not in UTC"
    );
    let month = u8::try_from(digits(text, at, 2)?)?;
    let day = u8::try_from(digits(text, at + 2, 2)?)?;
    let hour = u8::try_from(digits(text, at + 4, 2)?)?;
    let minute = u8::try_from(digits(text, at + 6, 2)?)?;
    let second = u8::try_from(digits(text, at + 8, 2)?)?;
    let date =
        time::Date::from_calendar_date(i32::try_from(year)?, time::Month::try_from(month)?, day)?;
    let clock = time::Time::from_hms(hour, minute, second)?;
    Ok(time::PrimitiveDateTime::new(date, clock)
        .assume_utc()
        .unix_timestamp())
}

fn digits(text: &[u8], at: usize, count: usize) -> anyhow::Result<u32> {
    let field = text
        .get(at..at + count)
        .context("certificate notAfter is too short")?;
    field.iter().try_fold(0u32, |value, byte| {
        ensure!(
            byte.is_ascii_digit(),
            "certificate notAfter holds a non-digit"
        );
        Ok(value * 10 + u32::from(byte - b'0'))
    })
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// Made with `openssl req -x509 -newkey ec -pkeyopt
    /// ec_paramgen_curve:prime256v1 -days 3650` (OpenSSL 3.5.5); the two
    /// values below are what OpenSSL printed for it.
    const OPENSSL_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBmDCCAT+gAwIBAgIUW5nokWxx2vfgPYH+NvRlVc8jivowCgYIKoZIzj0EAwIw
IjEgMB4GA1UEAwwXd2FyZGVuIHRsc19wYWlyIGZpeHR1cmUwHhcNMjYxMDI4MTE0
MzA5WhcNMzYxMDI1MTE0MzA5WjAiMSAwHgYDVQQDDBd3YXJkZW4gdGxzX3BhaXIg
Zml4dHVyZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABJLLwM3vH85ukuvSaEXv
xqVdg3r8w9b5uHAKMhBC3kdDGRneXginFc/PvHIN/i2nSR5Y6VAf5Sk2KsBg7rsE
nUKjUzBRMB0GA1UdDgQWBBRwA5HoiWhSHs7Os3MpaLdIszKqejAfBgNVHSMEGDAW
gBRwA5HoiWhSHs7Os3MpaLdIszKqejAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49
BAMCA0cAMEQCICYZ47k7Kvz+jXcnjUzpzUhmapo9n50wJyGH3VMSHxsoAiARxjMn
H2C8Cv5koRlrwb1j1BmaMtrGEG3Ej43pbH15Vw==
-----END CERTIFICATE-----
";
    /// `openssl x509 -noout -fingerprint -sha256`
    const OPENSSL_FINGERPRINT: &str = "sha256 Fingerprint=B4:12:A5:97:C9:B4:41:5C:C6:7A:F1:39:\
        F5:B7:B1:12:1A:4C:65:72:44:E9:50:53:BB:7F:CC:D0:F9:EC:F5:B1";
    /// `notAfter=Oct 25 11:43:09 2036 GMT`, through `date -u +%s`.
    const OPENSSL_NOT_AFTER: i64 = 2_108_547_789;
    /// Made as above (OpenSSL 3.6.5) with `-addext
    /// "subjectAltName=DNS:Warden.Example.,IP:192.0.2.7,DNS:api.example"`:
    /// the names follow three other extensions, one of them critical.
    const OPENSSL_SAN_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIB0jCCAXigAwIBAgIUB1xK0viYrsW4v3UOaskzc1GtPbMwCgYIKoZIzj0EAwIw
JjEkMCIGA1UEAwwbd2FyZGVuIHRsc19wYWlyIFNBTiBmaXh0dXJlMB4XDTI2MTAy
ODE1MTI1MVoXDTM2MTAyNTE1MTI1MVowJjEkMCIGA1UEAwwbd2FyZGVuIHRsc19w
YWlyIFNBTiBmaXh0dXJlMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEB5yByuj+
VWzuxubI90k4DNNUqX2Xxz6nNpPgNqA3e1bslBb7aPH6gNACgU56Gsdm4kxrXbOL
+H35xWke/CLUuKOBgzCBgDAdBgNVHQ4EFgQUbmVavyuBL8Us3L0t2D/y34Mm6Kkw
HwYDVR0jBBgwFoAUbmVavyuBL8Us3L0t2D/y34Mm6KkwDwYDVR0TAQH/BAUwAwEB
/zAtBgNVHREEJjAkgg9XYXJkZW4uRXhhbXBsZS6HBMAAAgeCC2FwaS5leGFtcGxl
MAoGCCqGSM49BAMCA0gAMEUCIAmfUCOfddNu3fkaa4pSMiPG9CTrL8GChyXwCp0H
7d4+AiEAmMHuMVD/Q37ZzQKfKPW1bmyiXUyX+1UM+TJjNFC4+hs=
-----END CERTIFICATE-----
";

    fn rcgen_pair(not_after: time::OffsetDateTime) -> (String, String) {
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.not_after = not_after;
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn write(dir: &Path, name: &str, body: &[u8], mode: u32) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    #[test]
    fn fingerprint_matches_the_der_rcgen_signed() {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let expected = hex::encode(Sha256::digest(certified.cert.der()));
        let got = fingerprint_pem(certified.cert.pem().as_bytes()).unwrap();
        assert_eq!(got, expected);
        assert_eq!(got.len(), 64);
        assert!(got
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn fingerprint_and_not_after_match_the_cluster_generator() {
        let now = time::OffsetDateTime::now_utc();
        let generated = crate::cluster::certgen::generate_self_signed(
            &[crate::cluster::certgen::San::Dns("warden.lan".to_string())],
            3650,
            now,
        )
        .unwrap();
        let pem = generated.cert_pem.as_bytes();
        assert_eq!(fingerprint_pem(pem).unwrap(), generated.fingerprint_sha256);
        assert_eq!(
            not_after_pem(pem).unwrap(),
            generated.not_after.unix_timestamp()
        );
    }

    #[test]
    fn fingerprint_and_not_after_match_openssl() {
        let expected = OPENSSL_FINGERPRINT
            .strip_prefix("sha256 Fingerprint=")
            .unwrap()
            .replace(':', "")
            .to_ascii_lowercase();
        assert_eq!(fingerprint_pem(OPENSSL_CERT.as_bytes()).unwrap(), expected);
        assert_eq!(
            not_after_pem(OPENSSL_CERT.as_bytes()).unwrap(),
            OPENSSL_NOT_AFTER
        );
    }

    #[test]
    fn not_after_reads_both_time_forms() {
        // RFC 5280 encodes 2049 and earlier as UTCTime, 2050 on as
        // GeneralizedTime.
        for when in [
            time::macros::datetime!(2035-06-15 13:14:15 UTC),
            time::macros::datetime!(2049-12-31 23:59:59 UTC),
            time::macros::datetime!(2051-01-02 03:04:05 UTC),
        ] {
            let (cert, _) = rcgen_pair(when);
            assert_eq!(
                not_after_pem(cert.as_bytes()).unwrap(),
                when.unix_timestamp(),
                "{when}"
            );
        }
    }

    #[test]
    fn load_pair_fills_every_field() {
        let dir = tempfile::tempdir().unwrap();
        let when = time::macros::datetime!(2036-01-01 0:00 UTC);
        let (cert, key) = rcgen_pair(when);
        let cert_path = write(dir.path(), "api.crt", cert.as_bytes(), 0o644);
        let key_path = write(dir.path(), "api.key", key.as_bytes(), 0o600);

        let pair = load_pair(&cert_path, &key_path, true).unwrap();
        assert_eq!(pair.cert_pem, cert.as_bytes());
        assert_eq!(pair.key_pem.as_slice(), key.as_bytes());
        assert_eq!(pair.sha256_hex, fingerprint_pem(cert.as_bytes()).unwrap());
        assert_eq!(pair.not_after_unix, when.unix_timestamp());
        assert_eq!(pair.dns_names, ["localhost"]);
        assert!(!format!("{pair:?}").contains("PRIVATE KEY"));
    }

    #[test]
    fn dns_names_are_the_dns_entries_of_the_subject_alt_name() {
        let names = ["warden.example", "API.Example", "192.0.2.7"].map(String::from);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(names)
            .unwrap()
            .self_signed(&key)
            .unwrap();
        assert_eq!(
            dns_names_der(cert.der()).unwrap(),
            ["warden.example", "api.example"]
        );

        let der = first_certificate(OPENSSL_SAN_CERT.as_bytes()).unwrap();
        assert_eq!(
            dns_names_der(&der).unwrap(),
            ["warden.example", "api.example"]
        );
        let der = first_certificate(OPENSSL_CERT.as_bytes()).unwrap();
        assert_eq!(dns_names_der(&der).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn ip_addresses_are_the_ip_entries_of_the_subject_alt_name() {
        let names = ["warden.example", "192.0.2.7", "2001:db8::1"].map(String::from);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(names)
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let ip = |text: &str| text.parse::<IpAddr>().unwrap();
        assert_eq!(
            ip_addresses_pem(cert.pem().as_bytes()).unwrap(),
            [ip("192.0.2.7"), ip("2001:db8::1")]
        );
        assert_eq!(
            ip_addresses_pem(OPENSSL_SAN_CERT.as_bytes()).unwrap(),
            [ip("192.0.2.7")]
        );
        assert_eq!(
            ip_addresses_pem(OPENSSL_CERT.as_bytes()).unwrap(),
            Vec::<IpAddr>::new()
        );
    }

    #[test]
    fn an_ip_address_entry_of_another_length_is_skipped() {
        // Tag, length, contents: iPAddress entries of 5, 0, 4 and 3 bytes.
        let names = [
            0x87, 5, 192, 0, 2, 1, 9, //
            0x87, 0, //
            0x87, 4, 192, 0, 2, 7, //
            0x87, 3, 192, 0, 2,
        ];
        assert_eq!(
            ip_addresses(&names).unwrap(),
            [IpAddr::from([192, 0, 2, 7])]
        );
        // An entry cut short is an error, not a panic.
        assert!(ip_addresses(&[0x87, 16, 0x20, 0x01]).is_err());
    }

    #[test]
    fn key_mode_is_checked_only_when_asked() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = rcgen_pair(time::macros::datetime!(2036-01-01 0:00 UTC));
        let cert_path = write(dir.path(), "api.crt", cert.as_bytes(), 0o644);
        for mode in [0o640, 0o604, 0o644, 0o660, 0o620, 0o602, 0o610] {
            let key_path = write(dir.path(), "api.key", key.as_bytes(), mode);
            let error = load_pair(&cert_path, &key_path, true).unwrap_err();
            let text = format!("{error:#}");
            assert!(text.contains(&format!("mode {mode:04o}")), "{text}");
            assert!(text.contains("chmod 600"), "{text}");
            // A REST-only pair keeps working at the same mode.
            assert!(load_pair(&cert_path, &key_path, false).is_ok());
        }
    }

    #[test]
    fn load_configured_follows_the_api_section() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = rcgen_pair(time::macros::datetime!(2036-01-01 0:00 UTC));
        let cert_path = write(dir.path(), "api.crt", cert.as_bytes(), 0o644);
        let key_path = write(dir.path(), "api.key", key.as_bytes(), 0o640);

        let mut api = ApiConfig::default();
        assert!(load_configured(&api).unwrap().is_none());

        api.tls_cert = Some(cert_path.clone());
        let half = format!("{:#}", load_configured(&api).unwrap_err());
        assert!(half.contains("both tls_cert and tls_key"), "{half}");
        api.tls_cert = None;
        api.tls_key = Some(key_path.clone());
        assert!(load_configured(&api).is_err());

        api.tls_cert = Some(cert_path);
        assert!(load_configured(&api).unwrap().is_some());
        api.mcp_enabled = true;
        let mode = format!("{:#}", load_configured(&api).unwrap_err());
        assert!(mode.contains("mode 0640"), "{mode}");
    }

    #[test]
    fn bad_files_error_without_panicking() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = rcgen_pair(time::macros::datetime!(2036-01-01 0:00 UTC));
        let cert_path = write(dir.path(), "api.crt", cert.as_bytes(), 0o644);
        let key_path = write(dir.path(), "api.key", key.as_bytes(), 0o600);
        let missing = dir.path().join("missing");
        // A real key padded past 64 KiB: it parses, but no key file is that big.
        let mut padded = key.clone().into_bytes();
        padded.resize(64 * 1024 + 1, b'\n');

        let cases: [(&str, PathBuf, PathBuf, &str); 7] = [
            (
                "missing cert",
                missing.clone(),
                key_path.clone(),
                "failed to read",
            ),
            ("missing key", cert_path.clone(), missing, "failed to read"),
            (
                "key in the cert file",
                write(dir.path(), "key-as-cert", key.as_bytes(), 0o644),
                key_path.clone(),
                "no CERTIFICATE block",
            ),
            (
                "garbage cert",
                write(dir.path(), "garbage.crt", b"\x00\xffnot pem", 0o644),
                key_path.clone(),
                "no CERTIFICATE block",
            ),
            (
                "garbage key",
                cert_path.clone(),
                write(dir.path(), "garbage.key", b"\x00\xffnot pem", 0o600),
                "no usable PEM private key",
            ),
            (
                "cert in the key file",
                cert_path.clone(),
                write(dir.path(), "cert-as-key", cert.as_bytes(), 0o600),
                "no usable PEM private key",
            ),
            (
                "oversized key",
                cert_path.clone(),
                write(dir.path(), "padded.key", &padded, 0o600),
                "larger than 64 KiB",
            ),
        ];
        for (name, cert, key, want) in cases {
            let text = format!("{:#}", load_pair(&cert, &key, true).unwrap_err());
            assert!(text.contains(want), "{name}: {text}");
        }
    }

    #[test]
    fn broken_der_inside_valid_pem_errors_without_panicking() {
        // Every truncation and every single-byte corruption of a real
        // certificate either reads its fields or errors; none panics.
        for pem in [OPENSSL_CERT, OPENSSL_SAN_CERT] {
            let der = first_certificate(pem.as_bytes()).unwrap();
            for end in 0..der.len() {
                assert!(not_after_der(&der[..end]).is_err(), "prefix {end}");
                assert!(dns_names_der(&der[..end]).is_err(), "prefix {end}");
            }
            for at in 0..der.len() {
                for byte in [0x00, 0x7f, 0x80, 0x84, 0x85, 0xff] {
                    let mut bad = der.to_vec();
                    bad[at] = byte;
                    let _ = not_after_der(&bad);
                    let _ = dns_names_der(&bad);
                }
            }
        }
        // A CERTIFICATE block whose base64 holds only the first bytes.
        let wrapped = "-----BEGIN CERTIFICATE-----\nMIIBmDCC\n-----END CERTIFICATE-----\n";
        assert!(not_after_pem(wrapped.as_bytes()).is_err());
        assert!(fingerprint_pem(b"").is_err());
    }
}
