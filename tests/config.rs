#![allow(clippy::unwrap_used)]

use dyndns_rfc2136::config::{Config, Secrets};
use std::fs;
use std::os::unix::fs::PermissionsExt;

const PUBLIC: &str = r#"
listen = "[::]:443"
acme_domain = "dyndns.example.org"
acme_contact = "mailto:admin@example.org"
acme_directory = "staging"
acme_cache_dir = "/var/lib/dyndns-rfc2136/acme"
dns_server = "192.0.2.53:53"

[[hosts]]
hostname = "home.example.org"
zone = "example.org"
username = "router"
allow_ipv4 = true
allow_ipv6 = true
"#;

const PRIVATE: &str = r#"
[tsig]
key_name = "dyndns-key.example.org"
secret_base64 = "c2VjcmV0"
algorithm = "hmac-sha256"

[[credentials]]
username = "router"
password = "long-secret"
"#;

#[test]
fn loads_split_public_and_private_configuration() {
    let directory = tempfile::tempdir().unwrap();
    let public = directory.path().join("public.toml");
    let private = directory.path().join("private.toml");
    fs::write(&public, PUBLIC).unwrap();
    fs::write(&private, PRIVATE).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).unwrap();
    let config = Config::load(&public).unwrap();
    let secrets = Secrets::load(&private, &config).unwrap();
    assert_eq!(config.hosts.len(), 1);
    assert_eq!(secrets.credentials.len(), 1);
}

#[test]
fn rejects_world_readable_secret_file() {
    let directory = tempfile::tempdir().unwrap();
    let public = directory.path().join("public.toml");
    let private = directory.path().join("private.toml");
    fs::write(&public, PUBLIC).unwrap();
    fs::write(&private, PRIVATE).unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o644)).unwrap();
    let config = Config::load(&public).unwrap();
    assert!(Secrets::load(&private, &config).is_err());
}

#[test]
fn validates_acme_and_owner_boundaries() {
    let invalid = PUBLIC.replace(
        "acme_directory = \"staging\"",
        "acme_directory = \"ftp://ca.example.org/dir\"",
    );
    let config: Config = toml::from_str(&invalid).unwrap();
    assert!(config.validate().is_err());

    let invalid = PUBLIC.replace(
        "acme_directory = \"staging\"",
        "acme_directory = \"http://ca.example.org/dir\"",
    );
    let config: Config = toml::from_str(&invalid).unwrap();
    assert!(config.validate().is_err());

    let invalid = PUBLIC.replace("zone = \"example.org\"", "zone = \"other.example\"");
    let config: Config = toml::from_str(&invalid).unwrap();
    assert!(config.validate().is_err());

    let duplicate_username = format!(
        "{PUBLIC}\n[[hosts]]\nhostname = \"other.example.org\"\nzone = \"example.org\"\nusername = \"router\"\n"
    );
    let config: Config = toml::from_str(&duplicate_username).unwrap();
    assert!(config.validate().is_err());
}

#[test]
fn accepts_custom_acme_directory_and_test_ca() {
    let custom = PUBLIC
        .replace(
            "acme_directory = \"staging\"",
            "acme_directory = \"https://127.0.0.1:14000/dir\"",
        )
        .replace(
            "dns_server =",
            "acme_ca_certificate = \"/etc/pebble/ca.pem\"\ndns_server =",
        );
    let config: Config = toml::from_str(&custom).unwrap();
    config.validate().unwrap();
}

#[test]
fn rejects_invalid_base64_tsig_in_validate_plan_and_secrets() {
    use dyndns_rfc2136::config::ProbeTsigSecrets;

    let directory = tempfile::tempdir().unwrap();
    let bad_tsig = directory.path().join("bad-tsig.toml");
    fs::write(
        &bad_tsig,
        "[tsig]\nkey_name = \"dyndns-key.example.org\"\nsecret_base64 = \"not!!!valid===base64\"\nalgorithm = \"hmac-sha256\"\n",
    )
    .unwrap();
    let err = ProbeTsigSecrets::load_for_build_validation(&bad_tsig).unwrap_err();
    assert!(
        err.to_string().contains("base64"),
        "expected base64 error, got: {err}"
    );
}

#[test]
fn supports_split_tsig_and_probe_tsig_files() {
    use dyndns_rfc2136::config::ProbeTsigSecrets;

    let directory = tempfile::tempdir().unwrap();
    let public = directory.path().join("public.toml");
    let tsig_path = directory.path().join("probe-tsig.toml");
    let creds_path = directory.path().join("bridge-credentials.toml");
    fs::write(&public, PUBLIC).unwrap();
    fs::write(
        &tsig_path,
        "[tsig]\nkey_name = \"dyndns-key.example.org\"\nsecret_base64 = \"c2VjcmV0\"\nalgorithm = \"hmac-sha256\"\n",
    )
    .unwrap();
    fs::set_permissions(&tsig_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(
        &creds_path,
        "[[credentials]]\nusername = \"router\"\npassword = \"long-secret\"\n",
    )
    .unwrap();
    fs::set_permissions(&creds_path, fs::Permissions::from_mode(0o600)).unwrap();

    let config = Config::load(&public).unwrap();
    let probe = ProbeTsigSecrets::load(&tsig_path).unwrap();
    assert_eq!(probe.tsig.key_name, "dyndns-key.example.org");

    let split = Secrets::load_split(&tsig_path, &creds_path, &config).unwrap();
    assert_eq!(split.credentials.len(), 1);
    assert_eq!(split.tsig.key_name, "dyndns-key.example.org");

    // Combined file containing [[credentials]] must be rejected as probe-tsig.toml.
    let combined = directory.path().join("combined.toml");
    fs::write(&combined, PRIVATE).unwrap();
    fs::set_permissions(&combined, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(ProbeTsigSecrets::load(&combined).is_err());
}

#[test]
fn custom_acme_ca_replaces_public_roots_by_default() {
    use dyndns_rfc2136::tls::build_acme_root_store;

    let directory = tempfile::tempdir().unwrap();
    let ca_path = directory.path().join("ca.pem");
    // Minimal valid self-signed X.509 v3 DER certificate encoded as PEM (generated for test).
    // Extract one well-formed DER root from webpki_roots to test root count replacement vs append.
    let mut base_config: Config = toml::from_str(PUBLIC).unwrap();
    assert!(build_acme_root_store(&base_config).unwrap().is_none());

    // Write an empty file to ensure InvalidCertificate is returned cleanly.
    fs::write(&ca_path, "").unwrap();
    base_config.acme_ca_certificate = Some(ca_path.clone());
    assert!(build_acme_root_store(&base_config).is_err());

    // Self-signed test cert PEM (1 cert) must yield root store len == 1 (NOT 100+ public roots).
    let valid_cert_pem = concat!(
        "-----BEGIN CERTIFICATE-----\n",
        "MIIBRjCB+aADAgECAhRdCUSYriOXTpmwOG5gSB/GLbH5nTAFBgMrZXAwGTEXMBUG\n",
        "A1UEAwwOZHluZG5zLXRlc3QtY2EwHhcNMjYxMjI2MTE0NjM5WhcNMzYxMjIzMTE0\n",
        "NjM5WjAZMRcwFQYDVQQDDA5keW5kbnMtdGVzdC1jYTAqMAUGAytlcAMhAH5/Tp1q\n",
        "O99aJh7dtlWC7Ty5MwbztZhy6+BuNdG03Xpyo1MwUTAdBgNVHQ4EFgQUakFPYy0B\n",
        "A10kahqraU/9Kv1/9OQwHwYDVR0jBBgwFoAUakFPYy0BA10kahqraU/9Kv1/9OQw\n",
        "DwYDVR0TAQH/BAUwAwEB/zAFBgMrZXADQQDlnnHz3kyb+EkjzfU/ftQWhU9id0nS\n",
        "WqHPRmeymrYW2cK9iw602KGIunlLJDmNOx2+pAgAeBkRjeMKR1c/404M\n",
        "-----END CERTIFICATE-----\n"
    );
    fs::write(&ca_path, valid_cert_pem).unwrap();
    let replaced = build_acme_root_store(&base_config).unwrap().unwrap();
    assert_eq!(
        replaced.len(),
        1,
        "custom acme_ca_certificate must unconditionally replace public WebPKI roots"
    );

    // Invalid DER inside PEM must still be rejected cleanly.
    let bad_cert_pem = concat!(
        "-----BEGIN CERTIFICATE-----\n",
        "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0Z3VS5JJcds3xfn/ygWy\n",
        "-----END CERTIFICATE-----\n"
    );
    fs::write(&ca_path, bad_cert_pem).unwrap();
    assert!(build_acme_root_store(&base_config).is_err());
}
