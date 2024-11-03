use detee_qvl::{
    get_enclave_version, get_fmspc, get_version,
    utils::{
        fetch_crl_pem, fetch_qe_identity, fetch_tcb_info_from_fmspc, parse_certs_string_from_quote,
        parse_crl, parse_quote_from_x509_cert,
    },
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
    let certs = parse_certs_string_from_quote(quote.clone()).unwrap();

    let pem_pck_cert = certs[0].clone();
    let crls_url = parse_crl(pem_pck_cert.clone()).unwrap();

    let crl_der = fetch_crl_pem(crls_url[0].clone()).unwrap();

    let fmspc = get_fmspc(pem_pck_cert.clone()).unwrap();
    let tcb_info = fetch_tcb_info_from_fmspc(fmspc).unwrap();

    let qe_identity = fetch_qe_identity().unwrap();

    let result = detee_qvl::verify_quote(
        quote.as_slice(),
        pem_pck_cert,
        crl_der,
        tcb_info,
        qe_identity,
    );

    assert!(result.is_ok());
}
