use rcgen::string::Ia5String;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType, date_time_ymd,
};
use std::fs;
use std::str::FromStr;

fn main() {
    // 2. Open Fjall keyspace
    let issuer: Issuer<'_, KeyPair> = if let Some(issuer) = load_ca_crt() {
        issuer
    } else if let Some(issuer) = generate_ca_crt() {
        issuer
    } else {
        panic!("Could not generate or load a ca cert");
    };

    generate_server_certs(issuer).unwrap()
}

pub fn generate_ca_crt() -> Option<Issuer<'static, KeyPair>> {
    let mut params = CertificateParams::default();

    // 1. Set Distinguished Name
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "Root CA");
    params.distinguished_name = dn;
    params.not_after = date_time_ymd(2060, 1, 1);
    params.not_before = date_time_ymd(2026, 1, 1);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

    let signing_key = KeyPair::generate().ok()?;
    let cert = params.self_signed(&signing_key).ok()?;

    let cert_pem = cert.pem();
    let key_pem = signing_key.serialize_pem();

    fs::write("ca-crt.pem", &cert_pem).ok()?;
    fs::write("ca-key.pem", key_pem).ok()?;

    Issuer::from_ca_cert_pem(&cert_pem, signing_key).ok()
}

pub fn load_ca_crt() -> Option<Issuer<'static, KeyPair>> {
    let ca_key_pem = fs::read_to_string("ca-key.pem").ok()?;
    let ca_cert_pem = fs::read_to_string("ca-crt.pem").ok()?;

    // 2. Create KeyPair and CA Certificate objects
    let ca_key_pair = KeyPair::from_pem(&ca_key_pem).ok()?;
    Issuer::from_ca_cert_pem(&ca_cert_pem, ca_key_pair).ok()
}

pub fn generate_server_certs(issuer: Issuer<'static, KeyPair>) -> Option<()> {
    let mut params = CertificateParams::default();

    // 1. Set Distinguished Name
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "certs");
    params.distinguished_name = dn;
    params.not_after = date_time_ymd(2060, 1, 1);
    params.not_before = date_time_ymd(2026, 1, 1);
    params.subject_alt_names = vec![
        SanType::DnsName(Ia5String::from_str("localhost").unwrap()),
        SanType::IpAddress("127.0.0.1".parse().unwrap()),
    ];

    let signing_key = KeyPair::generate().ok()?;
    let cert = params.signed_by(&signing_key, &issuer).ok()?;

    let cert_pem = cert.pem();
    let key_pem = signing_key.serialize_pem();

    // Save to files
    fs::write("server.crt", cert_pem).ok()?;
    fs::write("server-key.pem", key_pem).ok()?;

    Some(())
}
