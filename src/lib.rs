pub mod error;
mod qvl;
pub mod utils;

pub mod cache;

use internal::verify_quote_internal;
use sgx_pck_extension::extension::SgxPckExtension;

pub mod internal {
    pub use crate::qvl::internal::*;
    pub use crate::qvl::{Fmspc, QECertificationData, QuotingEnclaveCertDataType};
}

pub use internal::{Fmspc, QECertificationData, QuotingEnclaveCertDataType};

pub use error::{QvlError, QvlStatus};

use utils::{
    fetch_crl_der_from_cert, fetch_qe_identity, fetch_root_ca_cert_der, fetch_root_ca_crl_der,
    fetch_tcb_cert_chain, fetch_tcb_info_from_fmspc, split_certs_from_blob,
};

pub fn get_fmspc(pem_pck_cert: String) -> Result<Fmspc, QvlError> {
    let fmspc = SgxPckExtension::from_pem_certificate(pem_pck_cert.as_bytes())
        .map_err(|e| QvlError::PckExtensionError(e.to_string()))?
        .fmspc;
    Ok(Fmspc::from(fmspc))
}

pub fn verify_quote(quote: &[u8]) -> Result<QvlStatus, QvlError> {
    let certs = split_certs_from_blob(quote)?;

    let pem_pck_cert = certs[0].clone();
    let der_intermediate_crl = fetch_crl_der_from_cert(pem_pck_cert.clone())?;

    let fmspc = get_fmspc(pem_pck_cert.clone())?;
    let tcb_info_json = fetch_tcb_info_from_fmspc(fmspc)?;

    let qe_identity_json = fetch_qe_identity()?;

    let pem_tcb_cert_chain = fetch_tcb_cert_chain(fmspc)?;
    let der_root_ca_cert = fetch_root_ca_cert_der()?;

    let der_root_ca_crl = fetch_root_ca_crl_der()?;

    let verify_result = verify_quote_internal(
        quote,
        tcb_info_json,
        qe_identity_json,
        der_root_ca_cert,
        pem_tcb_cert_chain,
        der_intermediate_crl,
        der_root_ca_crl,
    )?;

    if verify_result.is_negligible() {
        Ok(verify_result)
    } else {
        Err(QvlError::QvlStatus(verify_result))
    }
}
