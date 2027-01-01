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

/// Prefix of the temporary key files in the runtime directory.
pub const TEMP_KEY_PREFIX: &str = ".tc2-";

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
    // before the first other digit.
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
    // multi-byte UTF-8 character is ASCII.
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
    let out = tmp_dir.join(format!(
        "{TEMP_KEY_PREFIX}server.{}.key",
        std::process::id()
    ));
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
    let srv = tmp_dir.join(format!("{TEMP_KEY_PREFIX}srv.{id}.key"));
    let out = tmp_dir.join(format!("{TEMP_KEY_PREFIX}cli.{id}.key"));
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
        .kill_on_drop(true)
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
    use crate::test_util::{all_bytes, each_str};

    #[test]
    fn hex_normal_form() {
        assert_eq!(normalize_hex("0a:1B:ff"), "a1bff");
        assert_eq!(normalize_hex("00"), "0");
        assert_eq!(normalize_hex(""), "0");
        assert_eq!(normalize_hex("00:0a:00"), "a00");
        assert_eq!(normalize_fingerprint("AA:bb:0C"), "aabb0c");
    }

    /// For all inputs up to 3 bytes, and for longer inputs from hex digits,
    /// separators and other characters: the result agrees with the normal
    /// form written with chars, and does not change when the function is
    /// applied again.
    #[test]
    fn hex_normal_form_all_short_inputs() {
        let check = |s: &str| {
            let fp_spec: String = s
                .chars()
                .filter(char::is_ascii_hexdigit)
                .map(|c| c.to_ascii_lowercase())
                .collect();
            let hex_spec = match fp_spec.trim_start_matches('0') {
                "" => "0",
                rest => rest,
            };
            let fp = normalize_fingerprint(s);
            assert_eq!(fp, fp_spec, "{s:?}");
            assert_eq!(normalize_fingerprint(&fp), fp, "{s:?}");
            let hex = normalize_hex(s);
            assert_eq!(hex, hex_spec, "{s:?}");
            assert_eq!(normalize_hex(&hex), hex, "{s:?}");
        };
        each_str(&all_bytes(), 3, check);
        each_str(b"0aF:g \xc3\xa9", 6, check);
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

    /// This uses `openvpn` from `PATH`. To use a different program file, set
    /// `TOVPN_TEST_OPENVPN=/path/to/openvpn`.
    #[tokio::test]
    #[ignore = "needs the openvpn binary"]
    async fn tls_crypt_v2_keys_with_openvpn() {
        let bin = std::env::var("TOVPN_TEST_OPENVPN").unwrap_or_else(|_| "openvpn".into());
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
