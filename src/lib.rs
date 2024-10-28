use error::QvlError;

mod bindings;

use bindings::sgxAttestationGetFmspc;

pub mod error;

type Fmspc = [u8; 6];

pub fn get_fmspc(pem_pck_cert: String) -> Result<Fmspc, QvlError> {
    let mut fmspc = Fmspc::default();
    let c_cert = std::ffi::CString::new(pem_pck_cert).unwrap();
    let ret = unsafe { sgxAttestationGetFmspc(c_cert.as_ptr(), fmspc.as_mut_ptr()) };
    match ret {
        0 => Ok(fmspc),
        38 => Err(QvlError::FmspcUnsupportedPCKCertFormat),
        39 => Err(QvlError::FmspcInvalidPCKCert),
        77 => Err(QvlError::FmspcInvalidParameter),
        _ => Err(QvlError::UnknownError),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn get_fmspc_works() {
        let pem_file = std::fs::read_to_string("test/pckCert.pem").unwrap();
        let pem_file_trimmed = pem_file.trim().to_string();
        let fmspc = get_fmspc(pem_file_trimmed).unwrap_or_default();
        assert_eq!(fmspc, [0u8, 160u8, 103u8, 17u8, 0u8, 0u8]);
    }
}
