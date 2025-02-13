use chrono::Utc;
use dcap_rs::types::quotes::version_3::QuoteV3;
use dcap_rs::types::{collaterals::IntelCollateral, TcbStatus};
use dcap_rs::utils::quotes::version_3::verify_quote_dcapv3;

use crate::error::{QvlError, QvlStatus};

/*
use std::ffi::{c_char, CStr, CString};
use std::io::Read;
use std::os::unix::raw::time_t;
use crate::internal::{QECertificationData, QuotingEnclaveCertDataType};
use crate::bindings::{
    sgxAttestationGetFmspc, sgxAttestationGetQECertificationData,sgxAttestationGetQECertificationDataSize,
    sgxAttestationGetVersion, sgxAttestationLoggerSetCustomField, sgxAttestationLoggerSetup,
    sgxAttestationVerifyEnclaveIdentity, sgxAttestationVerifyPCKCertificate,
    sgxAttestationVerifyPCKRevocationList, sgxAttestationVerifyQuote, sgxAttestationVerifyTCBInfo,
    sgxEnclaveAttestationGetVersion,
};

pub fn get_fmspc_internal(pem_pck_cert: String, mut fmspc: Fmspc) -> Result<Fmspc, QvlError> {
    let c_cert = CString::new(pem_pck_cert)?;
    let ret = unsafe { sgxAttestationGetFmspc(c_cert.as_ptr(), fmspc.as_mut_ptr()) };
    match ret {
        0 => Ok(fmspc),
        _ => Err(QvlError::QvlStatus(QvlStatus::from(ret))),
    }
}
 */

pub fn verify_quote_internal(
    quote: &[u8],
    // pem_pck_cert: String,
    der_intermediate_crl: Vec<u8>,
    tcb_info_json: String,
    qe_identity_json: String,
    pem_tcb_cert_chain: String,
    der_root_ca_cert: Vec<u8>,
    der_root_ca_crl: Vec<u8>,
) -> Result<QvlStatus, QvlError> {
    /*
    let quote_size = quote.len() as u32;
    let c_cert = CString::new(pem_pck_cert)?;
    let c_inter_cert = CString::new(intermediate_crl)?;
    let c_tcb_info = CString::new(tcb_info_json)?;
    let c_qe_ident = CString::new(qe_identity_json)?;

    let return_status = unsafe {
        sgxAttestationVerifyQuote(
            quote.as_ptr(),
            quote_size,
            c_cert.as_ptr(),
            c_inter_cert.as_ptr(),
            c_tcb_info.as_ptr(),
            c_qe_ident.as_ptr(),
        )
    };
     */

    let mut collaterals = IntelCollateral::new();
    collaterals.set_tcbinfo_bytes(tcb_info_json.as_bytes());
    collaterals.set_qeidentity_bytes(qe_identity_json.as_bytes());
    collaterals.set_intel_root_ca_der(der_root_ca_cert.as_slice());
    collaterals.set_sgx_tcb_signing_pem(pem_tcb_cert_chain.as_bytes());
    collaterals.set_sgx_intel_root_ca_crl_der(der_root_ca_crl.as_slice());
    collaterals.set_sgx_processor_crl_der(der_intermediate_crl.as_slice());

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

/*
pub fn enclave_version_internal() -> String {
    let mut buff_version = vec![0u8; 5];
    unsafe {
        sgxEnclaveAttestationGetVersion(
            buff_version.as_mut_ptr() as *mut i8,
            buff_version.len() as u64,
        )
    };
    String::from_utf8(buff_version).unwrap_or(String::from("0.0.0"))
}

pub fn get_version_internal() -> String {
    let version = unsafe { CStr::from_ptr(sgxAttestationGetVersion()) };
    version.to_string_lossy().to_string()
}

pub fn qe_data_size_internal(quote: &[u8]) -> Result<u32, QvlError> {
    let mut qe_cert_data_size = 0u32;
    let ret = unsafe {
        sgxAttestationGetQECertificationDataSize(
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

pub fn qe_cert_data_internal(
    quote: &[u8],
    quote_size: u32,
    qe_cert_data_size: u32,
    qe_cert_data_buff: &mut [u8],
    mut qe_cert_data_type: u16,
) -> Result<QECertificationData, QvlError> {
    let ret = unsafe {
        sgxAttestationGetQECertificationData(
            quote.as_ptr(),
            quote_size,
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

pub fn verify_pck_cert_internal(
    pem_cert_chain: String,
    crls: [String; 2],
    ca_root_cert: String,
    exp_check_date: u128,
) -> Result<(), QvlError> {
    let c_cert_chain = CString::new(pem_cert_chain)?;

    let c_strings_crl: Vec<CString> = crls
        .iter()
        .map(|s| CString::new(s.as_str()).map_err(QvlError::CStringError))
        .collect::<Result<Vec<CString>, QvlError>>()?;

    let c_crl: Vec<*const c_char> = c_strings_crl.iter().map(|s| s.as_ptr()).collect();

    let c_root_ca_cert = CString::new(ca_root_cert)?;

    let ret = unsafe {
        sgxAttestationVerifyPCKCertificate(
            c_cert_chain.as_ptr(),
            c_crl.as_ptr(),
            c_root_ca_cert.as_ptr(),
            exp_check_date as *const time_t,
        )
    };

    match ret {
        0 => Ok(()),
        _ => Err(QvlError::QvlStatus(QvlStatus::from(ret))),
    }
}

pub fn verify_tcb_info_internal(
    tcb_info: String,
    pem_tcb_cert_chain: String,
    root_ca_crl: String,
    pem_root_ca_cert: String,
) -> Result<(), QvlError> {
    let c_tcb_info = CString::new(tcb_info)?;
    let c_pem_tcb_cert_chain = CString::new(pem_tcb_cert_chain)?;

    let c_root_ca_crl = CString::new(root_ca_crl)?;
    let c_root_cert = CString::new(pem_root_ca_cert)?;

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

pub fn verify_enclave_identity_internal(
    pem_tcb_cert_chain: String,
    enc_identity: String,
    root_ca_crl: String,
    root_ca_cert: String,
) -> Result<(), QvlError> {
    let c_pem_tcb_cert_chain = CString::new(pem_tcb_cert_chain)?;
    let c_enc_ident = CString::new(enc_identity)?;
    let c_root_ca_crl = CString::new(root_ca_crl)?;
    let c_root_cert = CString::new(root_ca_cert)?;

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

pub fn verify_pck_revokation_list_internal(
    crl: String,
    pem_ca_cert_chain: String,
    pem_trusted_root_ca_cert: String,
) -> Result<(), QvlError> {
    let c_crl = CString::new(crl)?;
    let c_pem_ca_cert_chain = CString::new(pem_ca_cert_chain)?;
    let c_pem_trusted_root_ca_cert = CString::new(pem_trusted_root_ca_cert)?;

    let ret = unsafe {
        sgxAttestationVerifyPCKRevocationList(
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
        sgxAttestationLoggerSetup(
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

    unsafe { sgxAttestationLoggerSetCustomField(c_key.as_ptr(), c_value.as_ptr()) }
}
 */
