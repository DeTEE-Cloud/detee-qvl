use detee_qvl::{
    error::QvlError,
    get_enclave_version, get_fmspc, get_qe_cert_data, get_qe_cert_data_size, get_version,
    utils::{
        fetch_crl_der_from_cert, fetch_enclave_identity, fetch_root_ca_cert, fetch_tcb_cert_chain,
        parse_quote_from_x509_cert, split_certs_from_blob,
    },
    verify_enclave_identity, verify_pck_certificate, verify_tcb_info, QuotingEnclaveCertDataType,
};

const CERTIFICATE_DATA_PATH: &str = "tests/fixtures/ratls_self_signed_x509_cert_with_quote.bin";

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

#[test]
fn verify_quote_test() {
    let certificate_data = std::fs::read(CERTIFICATE_DATA_PATH).unwrap();

    let quote = parse_quote_from_x509_cert(certificate_data).unwrap();

    let result = detee_qvl::verify_quote(quote.as_slice());
    assert!(result.is_ok());
}

/*
#[test]
fn verify_enclave_report_test() {
    let certificate_data =
        std::fs::read("tests/fixtures/ratls_self_signed_x509_cert_with_quote.bin").unwrap();
    let quote = parse_quote_from_x509_cert(certificate_data).unwrap();

    let report_body = parse_report_from_quote(&quote).unwrap();
    let enclave_ident = fetch_qe_identity().unwrap();

    let result = verify_enclave_report(&report_body, enclave_ident);

    dbg!(&result);

    assert!(result.is_ok());
}
*/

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

/*
// cant test directly with pem files
#[test]
fn verify_pck_certificate_test_pem_crl_from_fs() {
    let certificate_data =
        std::fs::read("tests/fixtures/ratls_self_signed_x509_cert_with_quote.bin").unwrap();

    let quote = parse_quote_from_x509_cert(certificate_data).unwrap();

    let certs = split_certs_from_blob(&quote).unwrap();

    let cert_chain = certs.join("\n");

    let root_ca_cert = fetch_root_ca_cert().unwrap();

    let pck_cert_crl = std::fs::read_to_string("tests/fixtures/pck_crl.pem").unwrap();
    let ca_crl = std::fs::read_to_string("tests/fixtures/ca_crl.pem").unwrap();

    let exp_check_date = 0u128;

    let result = verify_pck_certificate(
        cert_chain,
        // vec![ca_crl, pck_cert_crl],
        // root_ca_cert,
        // exp_check_date,
    );

    assert!(result.is_ok());
}
*/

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
    let enc_identity = fetch_enclave_identity()?;

    let certificate_data = std::fs::read(CERTIFICATE_DATA_PATH).unwrap();
    let quote = parse_quote_from_x509_cert(certificate_data).unwrap();

    let certs = split_certs_from_blob(&quote).unwrap();

    let pem_pck_cert = certs[0].clone();

    let fmspc = get_fmspc(pem_pck_cert)?;
    let pem_tcb_cert_chain = fetch_tcb_cert_chain(fmspc)?;
    let root_ca_cert = fetch_root_ca_cert()?;
    let root_ca_crl = fetch_crl_der_from_cert(root_ca_cert.clone())?;

    let exp_check_date = 0u128; // optional for sw mode

    let result = verify_enclave_identity(
        enc_identity,
        pem_tcb_cert_chain,
        root_ca_crl,
        root_ca_cert,
        exp_check_date,
    );

    dbg!(&result);
    assert!(result.is_ok());

    Ok(())
}
