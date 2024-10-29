use std::ffi::{CStr, CString};

mod bindings;
mod error_mod;
mod internal;

use bindings::{
    sgxAttestationGetFmspc, sgxAttestationGetQECertificationData, sgxAttestationGetVersion,
    sgxAttestationVerifyEnclaveReport,
};
use error_mod::QvlError;
use internal::verify_quote_internal;

type Fmspc = [u8; 6];

pub fn get_fmspc(pem_pck_cert: String) -> Result<Fmspc, QvlError> {
    let mut fmspc = Fmspc::default();
    let c_cert = CString::new(pem_pck_cert).map_err(|e| QvlError::CStringError(e.to_string()))?;
    let ret = unsafe { sgxAttestationGetFmspc(c_cert.as_ptr(), fmspc.as_mut_ptr()) };
    match ret {
        0 => Ok(fmspc),
        38 => Err(QvlError::FmspcUnsupportedPCKCertFormat),
        39 => Err(QvlError::FmspcInvalidPCKCert),
        77 => Err(QvlError::FmspcInvalidParameter),
        _ => Err(QvlError::UnknownError),
    }
}

pub fn verify_quote(
    quote: &[u8],
    pem_pck_cert: String,
    intermediate_crl: String,
    tcb_info_json: String,
    qe_identity_json: String,
) -> Result<(), QvlError> {
    verify_quote_internal(
        quote,
        pem_pck_cert,
        intermediate_crl,
        tcb_info_json,
        qe_identity_json,
    )
}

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
        61 => Err(QvlError::ReportUnsupportedFormat),
        62 => Err(QvlError::IdentityUnsupportedFormat),

        // TODO: handle all possible errors
        all_other => {
            println!("ret: {}", all_other);
            Err(QvlError::UnknownError)
        }
    }
}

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

pub fn get_qe_certification_data_size(quote: &[u8]) -> Result<u32, QvlError> {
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
        36 => Err(QvlError::MissingParameters),
        37 => Err(QvlError::QuoteFormatUnsupported),

        all_other => {
            println!("ret: {}", all_other);
            Err(QvlError::UnknownError)
        }
    }
}

pub enum QuotingEnclaveCertDataType {
    PlainPCKID = 1,
    EncryptedPCKID = 2,
    PCKCertificate = 3,
}

pub struct QECertificationData {
    pub data: Vec<u8>,
    pub data_type: QuotingEnclaveCertDataType,
}

pub fn get_qe_certification_data(
    quote: &[u8],
    qe_cert_data_size: u32,
) -> Result<QECertificationData, QvlError> {
    let mut qe_cert_data_buff = vec![0u8; qe_cert_data_size as usize];
    let qe_cert_data_type = 0u16;

    let ret = unsafe {
        sgxAttestationGetQECertificationData(
            quote.as_ptr(),
            quote.len() as u32,
            qe_cert_data_size,
            qe_cert_data_buff.as_mut_ptr(),
            qe_cert_data_type as *mut u16,
        )
    };

    match ret {
        0 => Ok(QECertificationData {
            data: qe_cert_data_buff,
            data_type: match qe_cert_data_type {
                1 => QuotingEnclaveCertDataType::PlainPCKID,
                2 => QuotingEnclaveCertDataType::EncryptedPCKID,
                3 => QuotingEnclaveCertDataType::PCKCertificate,
                _ => return Err(QvlError::UnknownError),
            },
        }),

        36 => Err(QvlError::MissingParameters),
        37 => Err(QvlError::QuoteFormatUnsupported),
        52 => Err(QvlError::QECertificationDataSizeInvalid),

        all_other => {
            println!("ret: {}", all_other);
            Err(QvlError::UnknownError)
        }
    }
}
