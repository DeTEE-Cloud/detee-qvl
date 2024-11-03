use crate::error::{QvlError, QvlStatus};
use std::ffi::CString;

use crate::bindings::sgxAttestationVerifyQuote;

pub fn verify_quote_internal(
    quote: &[u8],
    pem_pck_cert: String,
    intermediate_crl: String,
    tcb_info_json: String,
    qe_identity_json: String,
) -> Result<(), QvlError> {
    let quote_size = quote.len() as u32;
    let c_cert = CString::new(pem_pck_cert).map_err(|e| QvlError::CStringError(e.to_string()))?;
    let c_inter_cert =
        CString::new(intermediate_crl).map_err(|e| QvlError::CStringError(e.to_string()))?;
    let c_tcb_info =
        CString::new(tcb_info_json).map_err(|e| QvlError::CStringError(e.to_string()))?;

    let c_qe_ident =
        CString::new(qe_identity_json).map_err(|e| QvlError::CStringError(e.to_string()))?;

    let ret = unsafe {
        sgxAttestationVerifyQuote(
            quote.as_ptr(),
            quote_size,
            c_cert.as_ptr(),
            c_inter_cert.as_ptr(),
            c_tcb_info.as_ptr(),
            c_qe_ident.as_ptr(),
        )
    };

    match ret {
        0 | 82 => Ok(()), // STATUS_OK | STATUS_TCB_SW_HARDENING_NEEDED
        _ => Err(QvlError::QvlStatus(QvlStatus::from(ret))),
    }
}
