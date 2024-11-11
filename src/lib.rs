use std::ffi::{c_char, CStr, CString};

mod bindings;
pub mod error;
mod qvl;
pub mod utils;

pub mod internal {
    pub use crate::qvl::internal::*;
}

use bindings::{
    sgxAttestationGetFmspc, sgxAttestationGetQECertificationData, sgxAttestationGetVersion,
    sgxAttestationVerifyEnclaveIdentity, sgxAttestationVerifyPCKCertificate,
    sgxAttestationVerifyTCBInfo, time_t,
};
use error::{QvlError, QvlStatus};
use internal::verify_quote_internal;
use utils::{
    fetch_ca_crl_der_hex, fetch_crl_der_from_cert, fetch_qe_identity, fetch_root_ca_cert,
    fetch_tcb_cert_chain, fetch_tcb_info_from_fmspc, split_certs_from_blob,
};

// TODO: Implement caching for all the data that is fetched from intel.
// TODO: remove blocking from reqwest calls by implementing tokio runtime.
// TODO: refactor utils to make it less messy.

type Fmspc = [u8; 6];

pub fn get_fmspc(pem_pck_cert: String) -> Result<Fmspc, QvlError> {
    let mut fmspc = Fmspc::default();
    let c_cert = CString::new(pem_pck_cert).map_err(|e| QvlError::CStringError(e.to_string()))?;
    let ret = unsafe { sgxAttestationGetFmspc(c_cert.as_ptr(), fmspc.as_mut_ptr()) };
    match ret {
        0 => Ok(fmspc),
        _ => Err(QvlError::QvlStatus(QvlStatus::from(ret))),
    }
}

pub fn verify_quote(quote: &[u8]) -> Result<(), QvlError> {
    let certs = split_certs_from_blob(quote)?;

    let pem_pck_cert = certs[0].clone();
    let intermediate_crl = fetch_crl_der_from_cert(pem_pck_cert.clone())?;

    let fmspc = get_fmspc(pem_pck_cert.clone())?;
    let tcb_info_json = fetch_tcb_info_from_fmspc(fmspc)?;

    let qe_identity_json = fetch_qe_identity()?;

    verify_quote_internal(
        quote,
        pem_pck_cert,
        intermediate_crl,
        tcb_info_json,
        qe_identity_json,
    )
}

/*
pub fn verify_enclave_report(
    enclave_report: &[u8],
    enclave_identity: String,
) -> Result<(), QvlError> {
    let c_ident =
        CString::new(enclave_identity).map_err(|e| QvlError::CStringError(e.to_string()))?;
    let ret =
        unsafe { sgxAttestationVerifyEnclaveReport(enclave_report.as_ptr(), c_ident.as_ptr()) };

    match ret {
        0 => Ok(()),
        _ => Err(QvlError::QvlStatus(QvlStatus::from(ret))),
    }
}
*/

pub fn get_version() -> String {
    let version = unsafe { CStr::from_ptr(sgxAttestationGetVersion()) };
    version.to_string_lossy().to_string()
}

pub fn get_enclave_version() -> String {
    let mut buff_version = vec![0u8; 5];
    unsafe {
        bindings::sgxEnclaveAttestationGetVersion(
            buff_version.as_mut_ptr() as *mut i8,
            buff_version.len() as u64,
        )
    };
    String::from_utf8(buff_version).unwrap_or(String::from("0.0.0"))
}

pub fn get_qe_cert_data_size(quote: &[u8]) -> Result<u32, QvlError> {
    let mut qe_cert_data_size = 0u32;
    let ret = unsafe {
        bindings::sgxAttestationGetQECertificationDataSize(
            quote.as_ptr(),
            quote.len() as u32,
            &mut qe_cert_data_size,
        )
    };
    match ret {
        0 => Ok(qe_cert_data_size),
        _ => Err(QvlError::QvlStatus(QvlStatus::from(ret))),
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum QuotingEnclaveCertDataType {
    #[default]
    PlainPCKID = 1,
    EncryptedPCKID = 2,
    PCKCertificate = 3,
}

#[derive(Debug, Default, Clone)]
pub struct QECertificationData {
    pub data: Vec<u8>,
    pub data_type: QuotingEnclaveCertDataType,
}

pub fn get_qe_cert_data(quote: &[u8]) -> Result<QECertificationData, QvlError> {
    let qe_cert_data_size = get_qe_cert_data_size(quote)?;
    let mut qe_cert_data_buff = vec![0u8; qe_cert_data_size as usize];
    let mut qe_cert_data_type = 0u16;

    let ret = unsafe {
        sgxAttestationGetQECertificationData(
            quote.as_ptr(),
            quote.len() as u32,
            qe_cert_data_size,
            qe_cert_data_buff.as_mut_ptr(),
            &mut qe_cert_data_type as *mut u16,
        )
    };

    match ret {
        0 => Ok(QECertificationData {
            data: qe_cert_data_buff.to_vec(),
            data_type: match qe_cert_data_type {
                1 => QuotingEnclaveCertDataType::PlainPCKID,
                2 => QuotingEnclaveCertDataType::EncryptedPCKID,
                // I have no idea why this is 5, but it is.
                3 | 5 => QuotingEnclaveCertDataType::PCKCertificate,
                _ => return Err(QvlError::UnknownError),
            },
        }),

        _ => Err(QvlError::QvlStatus(QvlStatus::from(ret))),
    }
}

pub fn verify_pck_certificate(pem_cert_chain: String) -> Result<(), QvlError> {
    let pem_root_ca_cert = fetch_root_ca_cert()?;
    let certs = split_certs_from_blob(pem_cert_chain.as_bytes())?;

    if certs.len() < 3 {
        return Err(QvlError::CertificateChainError(
            "Certificate chain is too short".to_string(),
        ));
    }

    let pck_cert_crl = fetch_crl_der_from_cert(certs[0].clone())?;
    let ca_crl = fetch_ca_crl_der_hex(certs[2].clone())?;

    let crls = [ca_crl, pck_cert_crl];

    let c_cert = CString::new(pem_cert_chain).map_err(|e| QvlError::CStringError(e.to_string()))?;

    let c_strings: Vec<CString> = crls
        .iter()
        .map(|s| CString::new(s.as_str()).map_err(|e| QvlError::CStringError(e.to_string())))
        .collect::<Result<Vec<CString>, QvlError>>()?;

    let c_crl: Vec<*const c_char> = c_strings.iter().map(|s| s.as_ptr()).collect();

    let c_root_cert =
        CString::new(pem_root_ca_cert).map_err(|e| QvlError::CStringError(e.to_string()))?;

    let exp_check_date = 0u128; // optional for sw mode

    let ret = unsafe {
        sgxAttestationVerifyPCKCertificate(
            c_cert.as_ptr(),
            c_crl.as_ptr(),
            c_root_cert.as_ptr(),
            exp_check_date as *const time_t,
        )
    };

    match ret {
        0 => Ok(()),
        _ => Err(QvlError::QvlStatus(QvlStatus::from(ret))),
    }
}

pub fn verify_tcb_info(pem_pck_cert: String) -> Result<(), QvlError> {
    let fmspc = get_fmspc(pem_pck_cert)?;
    let tcb_info = fetch_tcb_info_from_fmspc(fmspc)?;

    let pem_tcb_cert_chain = fetch_tcb_cert_chain(fmspc)?;

    let tcb_certs = split_certs_from_blob(pem_tcb_cert_chain.as_bytes())?;
    let pem_root_ca_cert = tcb_certs[1].clone();

    let root_ca_crl = fetch_ca_crl_der_hex(pem_root_ca_cert.clone())?;

    let c_tcb_info = CString::new(tcb_info).map_err(|e| QvlError::CStringError(e.to_string()))?;
    let c_pem_tcb_cert_chain =
        CString::new(pem_tcb_cert_chain).map_err(|e| QvlError::CStringError(e.to_string()))?;

    let c_root_ca_crl =
        CString::new(root_ca_crl).map_err(|e| QvlError::CStringError(e.to_string()))?;
    let c_root_cert =
        CString::new(pem_root_ca_cert).map_err(|e| QvlError::CStringError(e.to_string()))?;

    let exp_check_date = 0u128; // optional for sw mode

    let ret = unsafe {
        sgxAttestationVerifyTCBInfo(
            c_tcb_info.as_ptr(),
            c_pem_tcb_cert_chain.as_ptr(),
            c_root_ca_crl.as_ptr(),
            c_root_cert.as_ptr(),
            exp_check_date as *const time_t,
        )
    };

    match ret {
        0 => Ok(()),
        _ => Err(QvlError::QvlStatus(QvlStatus::from(ret))),
    }
}

pub fn verify_enclave_identity(pem_tcb_cert_chain: String) -> Result<(), QvlError> {
    let enc_identity = fetch_qe_identity()?;
    let root_ca_cert = fetch_root_ca_cert()?;
    let root_ca_crl = fetch_crl_der_from_cert(root_ca_cert.clone())?;

    let c_enc_ident =
        CString::new(enc_identity).map_err(|e| QvlError::CStringError(e.to_string()))?;
    let c_pem_tcb_cert_chain =
        CString::new(pem_tcb_cert_chain).map_err(|e| QvlError::CStringError(e.to_string()))?;

    let c_root_ca_crl =
        CString::new(root_ca_crl).map_err(|e| QvlError::CStringError(e.to_string()))?;
    let c_root_cert =
        CString::new(root_ca_cert).map_err(|e| QvlError::CStringError(e.to_string()))?;

    let exp_check_date = 0u128; // optional for sw mode

    let ret = unsafe {
        sgxAttestationVerifyEnclaveIdentity(
            c_enc_ident.as_ptr(),
            c_pem_tcb_cert_chain.as_ptr(),
            c_root_ca_crl.as_ptr(),
            c_root_cert.as_ptr(),
            exp_check_date as *const time_t,
        )
    };

    match ret {
        0 => Ok(()),
        _ => Err(QvlError::QvlStatus(QvlStatus::from(ret))),
    }
}

pub fn verify_pck_revokation_list(
    crl: String,
    pem_ca_cert_chain: String,
    pem_trusted_root_ca_cert: String,
) -> Result<(), QvlError> {
    let c_crl = CString::new(crl).map_err(|e| QvlError::CStringError(e.to_string()))?;
    let c_pem_ca_cert_chain =
        CString::new(pem_ca_cert_chain).map_err(|e| QvlError::CStringError(e.to_string()))?;
    let c_pem_trusted_root_ca_cert = CString::new(pem_trusted_root_ca_cert)
        .map_err(|e| QvlError::CStringError(e.to_string()))?;

    let ret = unsafe {
        bindings::sgxAttestationVerifyPCKRevocationList(
            c_crl.as_ptr(),
            c_pem_ca_cert_chain.as_ptr(),
            c_pem_trusted_root_ca_cert.as_ptr(),
        )
    };

    match ret {
        0 => Ok(()),
        _ => Err(QvlError::QvlStatus(QvlStatus::from(ret))),
    }
}

pub fn logging_setup(
    name: &str,
    console_log_level: &str,
    file_log_level: &str,
    file_name: &str,
    pattern: &str,
) {
    let c_name = CString::new(name).unwrap();
    let c_console_log_level = CString::new(console_log_level).unwrap();
    let c_file_log_level = CString::new(file_log_level).unwrap();
    let c_file_name = CString::new(file_name).unwrap();
    let c_pattern = CString::new(pattern).unwrap();

    unsafe {
        bindings::sgxAttestationLoggerSetup(
            c_name.as_ptr(),
            c_console_log_level.as_ptr(),
            c_file_log_level.as_ptr(),
            c_file_name.as_ptr(),
            c_pattern.as_ptr(),
        )
    }
}

pub fn logging_custom_field(key: &str, value: &str) {
    let c_key = CString::new(key).unwrap();
    let c_value = CString::new(value).unwrap();

    unsafe { bindings::sgxAttestationLoggerSetCustomField(c_key.as_ptr(), c_value.as_ptr()) }
}
