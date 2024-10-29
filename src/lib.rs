use std::ffi::{c_char, CStr, CString};

mod bindings;
mod error_mod;
mod internal;

use bindings::{
    sgxAttestationGetFmspc, sgxAttestationGetQECertificationData, sgxAttestationGetVersion,
    sgxAttestationVerifyEnclaveReport, sgxAttestationVerifyPCKCertificate,
    sgxAttestationVerifyTCBInfo, time_t,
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
        77 => Err(QvlError::InvalidParameter),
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

pub fn verify_pck_certificate(
    pem_pck_cert: String,
    crls: Vec<String>,
    pem_root_ca_cert: String,
    exp_check_date: u128,
) -> Result<(), QvlError> {
    let c_cert = CString::new(pem_pck_cert).map_err(|e| QvlError::CStringError(e.to_string()))?;
    let c_crl = crls
        .iter()
        .map(|data| CString::new(data.as_str()).map_err(|e| QvlError::CStringError(e.to_string())))
        .collect::<Result<Vec<CString>, QvlError>>()?
        .iter()
        .map(|c| c.as_ptr())
        .collect::<Vec<*const c_char>>();
    let c_root_cert =
        CString::new(pem_root_ca_cert).map_err(|e| QvlError::CStringError(e.to_string()))?;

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
        1 => Err(QvlError::UnsupportedCertFormat),
        3..=5 => Err(QvlError::RootCAInvalid), // root CA
        8..=10 => Err(QvlError::IntermediateCAInvalid), // Intermediate CA
        11 => Err(QvlError::IntermediateCARevoked),
        13..=15 => Err(QvlError::ProvisioningCertKeyInvalid), // Provisioning Cert Key
        16 => Err(QvlError::ProvisioningCertKeyRevoked),      // Provisioning Cert Key (compromised)
        17 => Err(QvlError::TrustedRootCAInvalid),            // STATUS_TRUSTED_ROOT_CA_INVALID
        18 => Err(QvlError::ProvisioningCertKeyChainUntrusted), // STATUS_SGX_PCK_CERT_CHAIN_UNTRUSTED
        28 => Err(QvlError::CertRevocationListUnsupportedFormat), // STATUS_SGX_CRL_UNSUPPORTED_FORMAT
        29..=32 => Err(QvlError::CertRevocationListInvalid),      // STATUS_SGX_CRL_INVALID
        77 => Err(QvlError::InvalidParameter),

        78 => Err(QvlError::ProvisioningCertKeyChainExpired), // STATUS_SGX_PCK_CERT_CHAIN_EXPIRED
        79 => Err(QvlError::CertRevocationListExpired),       // STATUS_SGX_CRL_EXPIRED

        all_other => {
            println!("ret: {}", all_other);
            Err(QvlError::UnknownError)
        }
    }
}

pub fn verify_tcb_info(
    tcb_info: String,
    pem_tcb_cert_chain: String,
    root_ca_crl: String,
    pem_root_ca_cert: String,
    exp_check_date: u128,
) -> Result<(), QvlError> {
    let c_tcb_info = CString::new(tcb_info).map_err(|e| QvlError::CStringError(e.to_string()))?;
    let c_pem_tcb_cert_chain =
        CString::new(pem_tcb_cert_chain).map_err(|e| QvlError::CStringError(e.to_string()))?;

    let c_root_ca_crl =
        CString::new(root_ca_crl).map_err(|e| QvlError::CStringError(e.to_string()))?;
    let c_root_cert =
        CString::new(pem_root_ca_cert).map_err(|e| QvlError::CStringError(e.to_string()))?;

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
        1 => Err(QvlError::UnsupportedCertFormat),
        3..=5 => Err(QvlError::RootCAInvalid), // STATUS_SGX_ROOT_CA_INVALID{_EXTENSIONS, _ISSUER}
        8..=10 => Err(QvlError::IntermediateCAInvalid), // Intermediate CA
        11 => Err(QvlError::IntermediateCARevoked),
        17 => Err(QvlError::TrustedRootCAInvalid), // STATUS_TRUSTED_ROOT_CA_INVALID
        18 => Err(QvlError::ProvisioningCertKeyChainUntrusted), // STATUS_SGX_PCK_CERT_CHAIN_UNTRUSTED

        20 => Err(QvlError::TrustedComputingBaseInfoInvalid), // STATUS_SGX_TCB_INFO_INVALID
        21 => Err(QvlError::TrustedComputingBaseInfoInvalidSig), // STATUS_TCB_INFO_INVALID_SIGNATURE
        28 => Err(QvlError::CertRevocationListUnsupportedFormat), // STATUS_SGX_CRL_UNSUPPORTED_FORMAT
        29..=32 => Err(QvlError::CertRevocationListInvalid),      // STATUS_SGX_CRL_INVALID

        75 => Err(QvlError::TrustedComputingBaseInfoExpired), // STATUS_SGX_TCB_INFO_EXPIRED

        77 => Err(QvlError::InvalidParameter),

        79 => Err(QvlError::CertRevocationListExpired), // STATUS_SGX_CRL_EXPIRED
        80 => Err(QvlError::SigningCertChainExpired),   // STATUS_SGX_SIGNING_CERT_CHAIN_EXPIRED
        all_other => {
            println!("ret: {}", all_other);
            Err(QvlError::UnknownError)
        }
    }
}
