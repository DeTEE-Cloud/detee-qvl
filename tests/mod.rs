use detee_qvl::{
    get_enclave_version,
    get_qe_certification_data,
    get_qe_certification_data_size,
    get_version,
    utils::parse_quote_from_x509_cert,
    QuotingEnclaveCertDataType, // verify_enclave_report,
};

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
    let certificate_data =
        std::fs::read("tests/fixtures/ratls_self_signed_x509_cert_with_quote.bin").unwrap();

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
    let certificate_data =
        std::fs::read("tests/fixtures/ratls_self_signed_x509_cert_with_quote.bin").unwrap();
    let quote = parse_quote_from_x509_cert(certificate_data).unwrap();
    let result = get_qe_certification_data_size(&quote).unwrap();

    assert_ne!(result, 0);
}

#[test]
fn get_qe_certification_data_test() {
    let certificate_data =
        std::fs::read("tests/fixtures/ratls_self_signed_x509_cert_with_quote.bin").unwrap();
    let quote = parse_quote_from_x509_cert(certificate_data).unwrap();
    let qe_cert_data_size = get_qe_certification_data_size(&quote.clone()).unwrap();
    let result = get_qe_certification_data(&quote, qe_cert_data_size);

    assert!(result.is_ok());
    assert!(result.unwrap().data_type == QuotingEnclaveCertDataType::PCKCertificate);
}
