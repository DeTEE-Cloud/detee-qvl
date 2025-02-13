use detee_qvl::{get_fmspc, utils::parse_quote_from_x509_cert};

const CERTIFICATE_DATA_PATH: &str = "tests/fixtures/ratls_self_signed_x509_cert_with_quote.bin";

#[test]
fn get_fmspc_works() {
    let pem_file = std::fs::read_to_string("tests/fixtures/pckCert.pem").unwrap();
    let pem_file_trimmed = pem_file.trim().to_string();
    let fmspc = get_fmspc(pem_file_trimmed).unwrap_or_default();
    assert_eq!(fmspc, [0u8, 160u8, 103u8, 17u8, 0u8, 0u8]);
}
#[test]
fn verify_quote_test() {
    let certificate_data = std::fs::read(CERTIFICATE_DATA_PATH).unwrap();

    let quote = parse_quote_from_x509_cert(certificate_data).unwrap();

    let result = detee_qvl::verify_quote(quote.as_slice());
    assert!(result.is_ok());
    // assert_eq!(result.unwrap(), detee_qvl::QvlStatus::TcbSwHardeningNeeded);
    assert_eq!(result.unwrap(), detee_qvl::QvlStatus::StatusOk);
}

#[test]
fn async_init_saves_all_cache_index() -> Result<(), Box<dyn std::error::Error>> {
    use detee_qvl::cache::FsCACHE;
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(FsCACHE::default().init())?;

    let home = home::home_dir().unwrap().to_string_lossy().into_owned();
    let cache_path = home + "/.detee/cache/cached.json";
    let cache_index_str = std::fs::read_to_string(cache_path).unwrap();
    let cache_data = serde_json::from_str::<Vec<serde_json::Value>>(&cache_index_str).unwrap();

    assert!(cache_data.len() >= 47);

    Ok(())
}

#[test]
fn async_init_saves_cache_index_on_custom_path() -> Result<(), Box<dyn std::error::Error>> {
    std::env::set_var("DETEE_DIR", "./tests/temp");
    let _ = std::fs::remove_dir_all("./tests/temp");

    use detee_qvl::cache::FsCACHE;
    tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(FsCACHE::default().init())?;

    let cache_path = "./tests/temp/cache/cached.json";
    let cache_index_str = std::fs::read_to_string(cache_path).unwrap();
    let cache_data = serde_json::from_str::<Vec<serde_json::Value>>(&cache_index_str).unwrap();

    assert!(cache_data.len() >= 47);

    let _ = std::fs::remove_dir_all("./tests/temp");

    Ok(())
}
