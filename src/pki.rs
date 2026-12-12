//! PKI: CA, server and client certificates, CRL and tls-crypt-v2 keys.

use std::path::Path;

use anyhow::{Context, Result, bail};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DistinguishedName,
    DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, RevocationReason, RevokedCertParams, SerialNumber,
};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

use crate::fsutil::log_remove_error;

/// CA certificate lifetime (20 years).
pub const CA_DAYS: i64 = 7300;
/// Server certificate lifetime.
pub const SERVER_CERT_DAYS: i64 = 1825;
/// Default client certificate lifetime (10 years).
pub const CLIENT_CERT_DAYS: i64 = 3650;
/// CRL lifetime. The daemon signs a new CRL each day.
pub const CRL_DAYS: i64 = 180;
/// Make a new server certificate this many days before the old one expires.
pub const SERVER_RENEW_DAYS: i64 = 30;
/// Restart OpenVPN to use the new server certificate this many days before expiry.
pub const SERVER_FORCE_RESTART_DAYS: i64 = 7;

/// Certificates are valid from a short time in the past, to allow clock skew.
const BACKDATE: Duration = Duration::hours(1);

/// A new certificate with its private key.
pub struct Issued {
    pub cert_pem: String,
    pub key_pem: Zeroizing<String>,
    /// Serial in normal form (lowercase hex, no separators).
    pub serial: String,
    /// SHA-256 fingerprint in normal form (lowercase hex, no separators).
    pub fingerprint: String,
    /// Expiry (Unix seconds).
    pub not_after: i64,
}

/// Make a new self-signed CA.
pub fn generate_ca() -> Result<Issued> {
    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    params.distinguished_name = dn("tiny-ovpn-server CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    params.not_before = now - BACKDATE;
    params.not_after = now + Duration::days(CA_DAYS);
    params.serial_number = Some(random_serial()?);
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let cert = params.self_signed(&key)?;
    finish(cert.pem(), cert.der(), &key, params.not_after)
}

/// Make a new server certificate (CN `tiny-ovpn-server`, EKU serverAuth).
pub fn issue_server(ca_cert: &str, ca_key: &str) -> Result<Issued> {
    issue(
        ca_cert,
        ca_key,
        crate::SERVER_CN,
        SERVER_CERT_DAYS,
        ExtendedKeyUsagePurpose::ServerAuth,
    )
}

/// Make a new client certificate (CN = profile ID, EKU clientAuth).
pub fn issue_client(ca_cert: &str, ca_key: &str, profile_id: &str, days: i64) -> Result<Issued> {
    issue(
        ca_cert,
        ca_key,
        profile_id,
        days,
        ExtendedKeyUsagePurpose::ClientAuth,
    )
}

fn issue(
    ca_cert: &str,
    ca_key: &str,
    cn: &str,
    days: i64,
    eku: ExtendedKeyUsagePurpose,
) -> Result<Issued> {
    let issuer = load_issuer(ca_cert, ca_key)?;
    let now = OffsetDateTime::now_utc();
    let mut params = CertificateParams::default();
    params.distinguished_name = dn(cn);
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![eku];
    params.use_authority_key_identifier_extension = true;
    params.not_before = now - BACKDATE;
    params.not_after = now + Duration::days(days);
    params.serial_number = Some(random_serial()?);
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let cert = params.signed_by(&key, &issuer)?;
    finish(cert.pem(), cert.der(), &key, params.not_after)
}

fn finish(
    cert_pem: String,
    der: &[u8],
    key: &KeyPair,
    not_after: OffsetDateTime,
) -> Result<Issued> {
    let (_, parsed) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| anyhow::anyhow!("cannot parse the new certificate: {e}"))?;
    Ok(Issued {
        cert_pem,
        key_pem: Zeroizing::new(key.serialize_pem()),
        serial: normalize_hex(&hex::encode(parsed.raw_serial())),
        fingerprint: hex::encode(Sha256::digest(der)),
        not_after: not_after.unix_timestamp(),
    })
}

fn load_issuer(ca_cert: &str, ca_key: &str) -> Result<Issuer<'static, KeyPair>> {
    let key = KeyPair::from_pem(ca_key).context("cannot read the CA key")?;
    Issuer::from_ca_cert_pem(ca_cert, key).context("cannot read the CA certificate")
}

fn dn(cn: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn
}

/// 16 random bytes. The first byte is 0x01..=0x7f, so that the DER integer is
/// positive and has no leading zero byte.
fn random_serial() -> Result<SerialNumber> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("no random data: {e}"))?;
    b[0] = (b[0] & 0x7f).max(1);
    Ok(SerialNumber::from(b.to_vec()))
}

/// Normal form of a hex string from OpenVPN (`0a:1b:...`) or from this module:
/// lowercase, no separators, no leading zeros.
pub fn normalize_hex(s: &str) -> String {
    // One pass over the bytes, as in normalize_fingerprint. Skip the zeros
    // before the first other digit. Kani is slow on a slice at a computed index.
    let mut out = String::new();
    for b in s.bytes().filter(u8::is_ascii_hexdigit) {
        if b == b'0' && out.is_empty() {
            continue;
        }
        out.push(char::from(b.to_ascii_lowercase()));
    }
    if out.is_empty() {
        out.push('0');
    }
    out
}

/// Normal form of a fingerprint: lowercase hex, no separators.
pub fn normalize_fingerprint(s: &str) -> String {
    // Filter bytes, not chars: hex digits are ASCII, and no byte of a
    // multi-byte UTF-8 character is ASCII. Kani is slow on UTF-8 decoding.
    s.bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|b| char::from(b.to_ascii_lowercase()))
        .collect()
}

/// Expiry of a PEM certificate (Unix seconds).
pub fn cert_not_after(cert_pem: &str) -> Result<i64> {
    let (_, pem) =
        x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()).context("invalid PEM certificate")?;
    let cert = pem.parse_x509().context("invalid certificate")?;
    Ok(cert.validity().not_after.timestamp())
}

/// A certificate in the CRL.
pub struct CrlEntry {
    /// Serial in normal form.
    pub serial: String,
    /// Revocation time (Unix seconds).
    pub revoked_at: i64,
    /// True for a certificate of an inactive profile (reason `certificateHold`).
    /// False for a certificate that `renew` replaced (reason `superseded`).
    pub on_hold: bool,
}

/// Sign a CRL with the CA.
pub fn build_crl(
    ca_cert: &str,
    ca_key: &str,
    crl_number: i64,
    entries: &[CrlEntry],
) -> Result<String> {
    let issuer = load_issuer(ca_cert, ca_key)?;
    let now = OffsetDateTime::now_utc();
    let mut revoked = Vec::with_capacity(entries.len());
    for e in entries {
        let serial = hex::decode(pad_even(&e.serial))
            .with_context(|| format!("invalid serial '{}'", e.serial))?;
        revoked.push(RevokedCertParams {
            serial_number: SerialNumber::from(serial),
            revocation_time: OffsetDateTime::from_unix_timestamp(e.revoked_at)?,
            reason_code: Some(if e.on_hold {
                RevocationReason::CertificateHold
            } else {
                RevocationReason::Superseded
            }),
            invalidity_date: None,
        });
    }
    let params = CertificateRevocationListParams {
        this_update: now - Duration::minutes(5),
        next_update: now + Duration::days(CRL_DAYS),
        crl_number: SerialNumber::from(u64::try_from(crl_number).context("invalid CRL number")?),
        issuing_distribution_point: None,
        revoked_certs: revoked,
        key_identifier_method: KeyIdMethod::Sha256,
    };
    Ok(params.signed_by(&issuer)?.pem()?)
}

fn pad_even(s: &str) -> String {
    if s.len() % 2 == 1 {
        format!("0{s}")
    } else {
        s.to_string()
    }
}

/// Make a tls-crypt-v2 server key with `openvpn --genkey`.
///
/// `tmp_dir` must be a private directory (the daemon uses `/run/tovpn`).
pub async fn genkey_tls_crypt_v2_server(
    openvpn: &str,
    tmp_dir: &Path,
) -> Result<Zeroizing<String>> {
    let out = tmp_dir.join(format!(".tc2-server.{}.key", std::process::id()));
    let result = run_genkey(openvpn, &["--genkey", "tls-crypt-v2-server"], &out).await;
    remove_file_logged_async(&out).await;
    result
}

/// Make a tls-crypt-v2 client key with `openvpn --genkey`.
///
/// The server key is written to a temp file in `tmp_dir` and deleted after use.
pub async fn genkey_tls_crypt_v2_client(
    openvpn: &str,
    tmp_dir: &Path,
    server_key: &str,
) -> Result<Zeroizing<String>> {
    let id = format!("{}.{}", std::process::id(), random_hex(4)?);
    let srv = tmp_dir.join(format!(".tc2-srv.{id}.key"));
    let out = tmp_dir.join(format!(".tc2-cli.{id}.key"));
    let result = async {
        crate::fsutil::atomic_write(&srv, server_key.as_bytes(), 0o600)?;
        let srv_arg = srv.to_string_lossy().into_owned();
        run_genkey(
            openvpn,
            &[
                "--tls-crypt-v2",
                &srv_arg,
                "--genkey",
                "tls-crypt-v2-client",
            ],
            &out,
        )
        .await
    }
    .await;
    remove_file_logged_async(&srv).await;
    remove_file_logged_async(&out).await;
    result
}

/// Delete a temporary key file. Log errors with the path only.
async fn remove_file_logged_async(path: &Path) {
    log_remove_error(path, tokio::fs::remove_file(path).await);
}

async fn run_genkey(openvpn: &str, args: &[&str], out: &Path) -> Result<Zeroizing<String>> {
    let output = tokio::process::Command::new(openvpn)
        .args(args)
        .arg(out)
        .output()
        .await
        .with_context(|| format!("cannot run {openvpn}"))?;
    if !output.status.success() {
        bail!(
            "{openvpn} --genkey failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let key = tokio::fs::read_to_string(out)
        .await
        .context("cannot read the new tls-crypt-v2 key")?;
    Ok(Zeroizing::new(key))
}

/// Random lowercase hex string with `bytes` random bytes.
pub fn random_hex(bytes: usize) -> Result<String> {
    let mut b = vec![0u8; bytes];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("no random data: {e}"))?;
    Ok(hex::encode(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_normal_form() {
        assert_eq!(normalize_hex("0a:1B:ff"), "a1bff");
        assert_eq!(normalize_hex("00"), "0");
        assert_eq!(normalize_hex(""), "0");
        assert_eq!(normalize_hex("00:0a:00"), "a00");
        assert_eq!(normalize_fingerprint("AA:bb:0C"), "aabb0c");
    }

    #[test]
    fn issued_certs_have_expected_fields() {
        let ca = generate_ca().unwrap();
        let srv = issue_server(&ca.cert_pem, &ca.key_pem).unwrap();
        let cli = issue_client(&ca.cert_pem, &ca.key_pem, "abc123", 30).unwrap();
        assert_ne!(srv.serial, cli.serial);
        assert_eq!(srv.fingerprint.len(), 64);
        assert!(!cli.serial.starts_with('0'));
        let now = OffsetDateTime::now_utc().unix_timestamp();
        assert!((cli.not_after - now - 30 * 86400).abs() < 60);
        assert_eq!(cert_not_after(&cli.cert_pem).unwrap(), cli.not_after);

        let (_, pem) = x509_parser::pem::parse_x509_pem(cli.cert_pem.as_bytes()).unwrap();
        let x = pem.parse_x509().unwrap();
        assert_eq!(
            x.subject()
                .iter_common_name()
                .next()
                .unwrap()
                .as_str()
                .unwrap(),
            "abc123"
        );
        let eku = x.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.client_auth && !eku.server_auth);
        assert!(x.key_usage().unwrap().unwrap().value.digital_signature());
        assert_eq!(normalize_hex(&x.raw_serial_as_string()), cli.serial);
    }

    /// Run with `TOVPN_TEST_OPENVPN=/path/to/openvpn`.
    #[tokio::test]
    #[ignore = "needs the openvpn binary"]
    async fn tls_crypt_v2_keys_with_openvpn() {
        let Some(bin) = std::env::var_os("TOVPN_TEST_OPENVPN") else {
            return;
        };
        let bin = bin.to_string_lossy().into_owned();
        let dir = tempfile::tempdir().unwrap();
        let srv = genkey_tls_crypt_v2_server(&bin, dir.path()).await.unwrap();
        assert!(srv.starts_with("-----BEGIN OpenVPN tls-crypt-v2 server key-----"));
        let cli = genkey_tls_crypt_v2_client(&bin, dir.path(), &srv)
            .await
            .unwrap();
        assert!(cli.starts_with("-----BEGIN OpenVPN tls-crypt-v2 client key-----"));
        // No temp files stay behind.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn crl_lists_revoked_serials() {
        use x509_parser::prelude::FromDer;
        let ca = generate_ca().unwrap();
        let cli = issue_client(&ca.cert_pem, &ca.key_pem, "p1", 30).unwrap();
        let pem = build_crl(
            &ca.cert_pem,
            &ca.key_pem,
            7,
            &[CrlEntry {
                serial: cli.serial.clone(),
                revoked_at: 1_700_000_000,
                on_hold: true,
            }],
        )
        .unwrap();
        let der = ::pem::parse(pem.as_bytes()).unwrap();
        let (_, crl) =
            x509_parser::revocation_list::CertificateRevocationList::from_der(der.contents())
                .unwrap();
        let revoked: Vec<_> = crl.iter_revoked_certificates().collect();
        assert_eq!(revoked.len(), 1);
        assert_eq!(
            normalize_hex(&hex::encode(revoked[0].raw_serial())),
            cli.serial
        );
        let reason = revoked[0].reason_code().unwrap().1;
        assert_eq!(reason, x509_parser::x509::ReasonCode::CertificateHold);
        assert_eq!(crl.crl_number().unwrap().to_string(), "7");
    }
}

#[cfg(kani)]
mod verification {
    use super::*;
    use crate::kani_util::any_str;

    fn is_lower_hex(s: &str) -> bool {
        s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }

    /// No panic for any input. The result is lowercase hex with no leading
    /// zero, or `0`.
    #[kani::proof]
    #[kani::unwind(5)]
    fn normalize_hex_no_panic() {
        let bytes: [u8; 3] = kani::any();
        let Some(s) = any_str(&bytes) else { return };
        let once = normalize_hex(s);
        assert!(!once.is_empty() && is_lower_hex(&once));
        assert!(once == "0" || !once.starts_with('0'));
        kani::cover!(s == "0Ab" && once == "ab");
    }

    /// An arbitrary lowercase hex string of exactly N bytes. The length is
    /// fixed, because Kani is much faster on a fixed length.
    fn any_lower_hex<const N: usize>() -> [u8; N] {
        kani::any_where(|b: &[u8; N]| b.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
    }

    fn hex_fixed_point<const N: usize>() {
        let bytes = any_lower_hex::<N>();
        kani::assume(N == 1 || bytes[0] != b'0');
        let Ok(s) = std::str::from_utf8(&bytes) else {
            return;
        };
        assert_eq!(normalize_hex(s), s);
    }

    /// `normalize_hex` does not change a string of 1 or 2 bytes in its result
    /// set (see `normalize_hex_no_panic`). The result of an input of up to 2
    /// bytes has at most 2 bytes, so `f(f(x)) == f(x)` for these inputs. This
    /// proof does not call the function two times, because Kani is slow on
    /// that. Kissat uses less memory than the default solver here.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(kissat)]
    fn normalize_hex_idempotent() {
        hex_fixed_point::<1>();
        hex_fixed_point::<2>();
    }

    /// No panic for any input. The result is lowercase hex.
    #[kani::proof]
    #[kani::unwind(5)]
    fn normalize_fingerprint_no_panic() {
        let bytes: [u8; 3] = kani::any();
        let Some(s) = any_str(&bytes) else { return };
        let once = normalize_fingerprint(s);
        assert!(is_lower_hex(&once) && once.len() <= s.len());
        kani::cover!(s == "0A:" && once == "0a");
    }

    fn fingerprint_fixed_point<const N: usize>() {
        let bytes = any_lower_hex::<N>();
        let Ok(s) = std::str::from_utf8(&bytes) else {
            return;
        };
        assert_eq!(normalize_fingerprint(s), s);
    }

    /// `normalize_fingerprint` does not change a string of 0 to 2 bytes in
    /// its result set (lowercase hex). Thus `f(f(x)) == f(x)` for inputs of up
    /// to 2 bytes, as for `normalize_hex`.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(kissat)]
    fn normalize_fingerprint_idempotent() {
        fingerprint_fixed_point::<0>();
        fingerprint_fixed_point::<1>();
        fingerprint_fixed_point::<2>();
    }
}
