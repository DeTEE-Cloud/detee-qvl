use chrono::Utc;
use dcap_rs::types::quotes::version_3::QuoteV3;
use dcap_rs::types::{collaterals::IntelCollateral, TcbStatus};
use dcap_rs::utils::quotes::version_3::verify_quote_dcapv3;

use crate::error::{QvlError, QvlStatus};

pub fn verify_quote_internal(
    quote: &[u8],
    tcb_info_json: String,
    qe_identity_json: String,
    der_root_ca_cert: Vec<u8>,
    pem_tcb_cert_chain: String,
    der_intermediate_crl: Vec<u8>,
    der_root_ca_crl: Vec<u8>,
) -> Result<QvlStatus, QvlError> {
    let mut collaterals = IntelCollateral::new();
    collaterals.set_tcbinfo_bytes(tcb_info_json.as_bytes());
    collaterals.set_qeidentity_bytes(qe_identity_json.as_bytes());
    collaterals.set_intel_root_ca_der(der_root_ca_cert.as_slice());
    collaterals.set_sgx_tcb_signing_pem(pem_tcb_cert_chain.as_bytes());
    collaterals.set_sgx_processor_crl_der(der_intermediate_crl.as_slice());
    collaterals.set_sgx_intel_root_ca_crl_der(der_root_ca_crl.as_slice());

    let dcap_quote = QuoteV3::from_bytes(quote);
    let now = Utc::now().timestamp() as u64;
    let verified_output = verify_quote_dcapv3(&dcap_quote, &collaterals, now);
    let tcb_status = verified_output.tcb_status;

    // TODO: fix return type
    if !matches!(
        tcb_status,
        TcbStatus::OK
            | TcbStatus::TcbSwHardeningNeeded
            | TcbStatus::TcbConfigurationAndSwHardeningNeeded
    ) {
        return Err(QvlError::QvlStatus(QvlStatus::from(tcb_status as u32)));
    }

    Ok(QvlStatus::from(0))
}
