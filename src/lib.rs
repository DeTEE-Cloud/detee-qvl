mod bindings;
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
/*
use internal::{
    enclave_version_internal,get_version_internal, qe_cert_data_internal,qe_data_size_internal, verify_enclave_identity_internal, verify_pck_cert_internal,
    verify_pck_revokation_list_internal, verify_quote_internal, verify_tcb_info_internal,
};
use utils::{fetch_crl_der_hex_from_cert, fetch_root_ca_cert };
 */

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
        // pem_pck_cert,
        der_intermediate_crl,
        tcb_info_json,
        qe_identity_json,
        pem_tcb_cert_chain,
        der_root_ca_cert,
        der_root_ca_crl,
    )?;

    if verify_result.is_negligible() {
        Ok(verify_result)
    } else {
        Err(QvlError::QvlStatus(verify_result))
    }
}
/*

pub fn get_version() -> String {
    get_version_internal()
}

pub fn get_enclave_version() -> String {
    enclave_version_internal()
}

pub fn get_qe_cert_data_size(quote: &[u8]) -> Result<u32, QvlError> {
    qe_data_size_internal(quote)
}

pub fn get_qe_cert_data(quote: &[u8]) -> Result<QECertificationData, QvlError> {
    let qe_cert_data_size = get_qe_cert_data_size(quote)?;
    let mut qe_cert_data_buff = vec![0u8; qe_cert_data_size as usize];
    let qe_cert_data_type = 0u16;

    qe_cert_data_internal(
        quote,
        quote.len() as u32,
        qe_cert_data_size,
        qe_cert_data_buff.as_mut_slice(),
        qe_cert_data_type,
    )
}

pub fn verify_pck_certificate(pem_cert_chain: String) -> Result<(), QvlError> {
    let pem_root_ca_cert = fetch_root_ca_cert()?;
    let certs = split_certs_from_blob(pem_cert_chain.as_bytes())?;

    if certs.len() < 3 {
        return Err(QvlError::CertificateChainError(
            "Certificate chain is too short".to_string(),
        ));
    }

    let pck_cert_crl = fetch_crl_der_hex_from_cert(certs[0].clone())?;
    let ca_crl = fetch_crl_der_hex_from_cert(certs[2].clone())?;

    let crls = [ca_crl, pck_cert_crl];

    let exp_check_date = 0u128; // optional for sw mode
    verify_pck_cert_internal(pem_cert_chain, crls, pem_root_ca_cert, exp_check_date)
}

pub fn verify_tcb_info(pem_pck_cert: String) -> Result<(), QvlError> {
    let fmspc = get_fmspc(pem_pck_cert)?;
    let tcb_info = fetch_tcb_info_from_fmspc(fmspc)?;

    let pem_tcb_cert_chain = fetch_tcb_cert_chain(fmspc)?;

    let tcb_certs = split_certs_from_blob(pem_tcb_cert_chain.as_bytes())?;
    let pem_root_ca_cert = tcb_certs[1].clone();

    let root_ca_crl = fetch_crl_der_hex_from_cert(pem_root_ca_cert.clone())?;
    verify_tcb_info_internal(tcb_info, pem_tcb_cert_chain, root_ca_crl, pem_root_ca_cert)
}

pub fn verify_enclave_identity(pem_tcb_cert_chain: String) -> Result<(), QvlError> {
    let enc_identity = fetch_qe_identity()?;
    let root_ca_cert = fetch_root_ca_cert()?;
    let root_ca_crl = fetch_crl_der_hex_from_cert(root_ca_cert.clone())?;

    verify_enclave_identity_internal(pem_tcb_cert_chain, enc_identity, root_ca_crl, root_ca_cert)
}

pub fn verify_pck_revokation_list(
    crl: String,
    pem_ca_cert_chain: String,
    pem_trusted_root_ca_cert: String,
) -> Result<(), QvlError> {
    verify_pck_revokation_list_internal(crl, pem_ca_cert_chain, pem_trusted_root_ca_cert)
}

 */
