use detee_qvl::get_fmspc;

#[test]
fn get_fmspc_works() {
    let pem_file = std::fs::read_to_string("tests/pckCert.pem").unwrap();
    let pem_file_trimmed = pem_file.trim().to_string();
    let fmspc = get_fmspc(pem_file_trimmed).unwrap_or_default();
    assert_eq!(fmspc, [0u8, 160u8, 103u8, 17u8, 0u8, 0u8]);
}
