use detee_qvl::{get_enclave_version, get_version};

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
