/*

use detee_qvl::{
    error::QvlError,
    get_enclave_version, get_fmspc, get_qe_cert_data, get_qe_cert_data_size, get_version,
    utils::{
        fetch_root_ca_cert, fetch_root_ca_crl_der_hex, fetch_tcb_cert_chain,
        parse_quote_from_x509_cert, split_certs_from_blob,
    },
    verify_enclave_identity, verify_pck_certificate, verify_pck_revokation_list, verify_tcb_info,
    QuotingEnclaveCertDataType,
};

 */

use detee_qvl::{get_fmspc, utils::parse_quote_from_x509_cert};

const CERTIFICATE_DATA_PATH: &str = "tests/fixtures/ratls_self_signed_x509_cert_with_quote.bin";

#[test]
fn get_fmspc_works() {
    let pem_file = std::fs::read_to_string("tests/fixtures/pckCert.pem").unwrap();
    let pem_file_trimmed = pem_file.trim().to_string();
    let fmspc = get_fmspc(pem_file_trimmed).unwrap_or_default();
    assert_eq!(fmspc, [0u8, 160u8, 103u8, 17u8, 0u8, 0u8]);
}

/*
#[test]
fn get_version_returns_non_empty_string() {
    let sgx_version = get_version();
    assert!(!sgx_version.is_empty());
}

#[test]
fn get_enclave_version_returns_non_empty_string() {
    let enc_version = get_enclave_version();
    assert!(!enc_version.is_empty());
    assert_ne!(enc_version, "0.0.0"); // This is the default while unwrapping
}

 */

#[test]
fn verify_quote_test() {
    let certificate_data = std::fs::read(CERTIFICATE_DATA_PATH).unwrap();

    let quote = parse_quote_from_x509_cert(certificate_data).unwrap();

    let result = detee_qvl::verify_quote(quote.as_slice());
    assert!(result.is_ok());
    // assert_eq!(result.unwrap(), detee_qvl::QvlStatus::TcbSwHardeningNeeded);
    assert_eq!(result.unwrap(), detee_qvl::QvlStatus::StatusOk);
}
/*

#[test]
fn get_version_test() {
    let version = get_version();
    assert!(!version.is_empty());

    assert!(version.starts_with("1."));
}

#[test]
fn get_enclave_version_test() {
    let version = get_enclave_version();
    assert!(version.starts_with("1."));
}

#[test]
fn get_qe_certification_data_size_test() {
    let certificate_data = std::fs::read(CERTIFICATE_DATA_PATH).unwrap();
    let quote = parse_quote_from_x509_cert(certificate_data).unwrap();
    let result = get_qe_cert_data_size(&quote).unwrap();

    assert_ne!(result, 0);
}

#[test]
fn get_qe_certification_data_test() {
    let certificate_data =
        std::fs::read("tests/fixtures/ratls_self_signed_x509_cert_with_quote.bin").unwrap();
    let quote = parse_quote_from_x509_cert(certificate_data).unwrap();

    let result = get_qe_cert_data(&quote);

    assert!(result.is_ok());
    assert!(result.unwrap().data_type == QuotingEnclaveCertDataType::PCKCertificate);
}

#[test]
fn verify_pck_certificate_test() {
    let certificate_data = std::fs::read(CERTIFICATE_DATA_PATH).unwrap();

    let quote = parse_quote_from_x509_cert(certificate_data).unwrap();
    let certs = split_certs_from_blob(&quote).unwrap();
    let cert_chain = certs.join("\n");
    let result = verify_pck_certificate(cert_chain);

    assert!(result.is_ok());
}

#[test]
fn verify_tcb_info_test() {
    let certificate_data = std::fs::read(CERTIFICATE_DATA_PATH).unwrap();
    let quote = parse_quote_from_x509_cert(certificate_data).unwrap();
    let certs = split_certs_from_blob(&quote).unwrap();

    let pem_pck_cert = certs[0].clone();

    let result = verify_tcb_info(pem_pck_cert);

    assert!(result.is_ok());
}

#[test]
fn verify_enclave_identity_test() -> Result<(), QvlError> {
    let certificate_data = std::fs::read(CERTIFICATE_DATA_PATH).unwrap();
    let quote = parse_quote_from_x509_cert(certificate_data).unwrap();

    let certs = split_certs_from_blob(&quote).unwrap();

    let pem_pck_cert = certs[0].clone();

    let fmspc = get_fmspc(pem_pck_cert)?;
    let pem_tcb_cert_chain = fetch_tcb_cert_chain(fmspc)?;

    let result = verify_enclave_identity(pem_tcb_cert_chain);

    assert!(result.is_ok());

    Ok(())
}

#[test]
fn verify_pck_revokation_list_test() -> Result<(), QvlError> {
    let crl = fetch_root_ca_crl_der_hex()?;
    let pem_ca_cert = fetch_root_ca_cert()?;
    let result = verify_pck_revokation_list(crl, pem_ca_cert.clone(), pem_ca_cert);

    assert!(result.is_ok());
    Ok(())
}

#[tokio::test]
async fn test_async_init() -> Result<(), Box<dyn std::error::Error>> {
    use detee_qvl::cache::FsCACHE;
    FsCACHE::default().init().await?;

    Ok(())
}

#[tokio::test]
async fn async_init_saves_all_cache_index() -> Result<(), Box<dyn std::error::Error>> {
    use detee_qvl::cache::FsCACHE;
    FsCACHE::default().init().await?;

    let home = home::home_dir().unwrap().to_string_lossy().into_owned();
    let cache_path = home + "/.detee/cache/cached.json";
    let cache_index_str = std::fs::read_to_string(cache_path).unwrap();
    let cache_data = serde_json::from_str::<Vec<serde_json::Value>>(&cache_index_str).unwrap();

    assert!(cache_data.len() >= 47);

    Ok(())
}

#[tokio::test]
async fn async_init_saves_cache_index_on_custom_path() -> Result<(), Box<dyn std::error::Error>> {
    std::env::set_var("DETEE_DIR", "./tests/temp");

    use detee_qvl::cache::FsCACHE;
    FsCACHE::default().init().await?;

    let cache_path = "./tests/temp/cache/cached.json";
    let cache_index_str = std::fs::read_to_string(cache_path).unwrap();
    let cache_data = serde_json::from_str::<Vec<serde_json::Value>>(&cache_index_str).unwrap();

    assert!(cache_data.len() >= 47);

    let _ = std::fs::remove_dir_all("./tests/temp");

    Ok(())
}

 */
