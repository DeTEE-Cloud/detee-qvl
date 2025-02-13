use std::error::Error;
use std::ffi::NulError;
use std::fmt::Display;
use std::str::Utf8Error;

mod qvl_status_code;

pub use qvl_status_code::QvlStatus;
use x509_parser::error::X509Error;

#[derive(Debug, Clone)]
pub enum QvlError {
    CStringError(NulError),
    QvlStatus(QvlStatus),
    OtherError(String),
    UnknownError,
    Utf8Error(Utf8Error),
    PemDecodeError(String),
    X509Error(X509Error),
    CrlExtension(String),
    ReqwestError(String),
    CertificateChainError(String),
    IoError(String),
    Ureq(String),
    PckExtensionError(String),
}

impl Display for QvlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self {
            Self::CStringError(err) => write!(f, "QvlError: CStringError({err})"),
            Self::QvlStatus(status) => write!(f, "QvlError: QvlStatus({status})"),
            Self::OtherError(err) => write!(f, "QvlError: OtherError({err})"),
            Self::UnknownError => write!(f, "QvlError: UnknownError"),
            Self::Utf8Error(err) => write!(f, "QvlError: Utf8Error({err})"),
            Self::PemDecodeError(err) => write!(f, "QvlError: PemDecodeError({err})"),
            Self::X509Error(err) => write!(f, "QvlError: X509Error({err})"),
            Self::CrlExtension(err) => write!(f, "QvlError: CrlExtension({err})"),
            Self::ReqwestError(err) => write!(f, "QvlError: ReqwestError({err})"),
            Self::CertificateChainError(err) => write!(f, "QvlError: CertificateChainError({err})"),
            Self::IoError(err) => write!(f, "QvlError: IoError({err})"),
            Self::Ureq(err) => write!(f, "QvlError: Ureq({err})"),
            Self::PckExtensionError(err) => write!(f, "QvlError: PckExtensionError({err})"),
        }
    }
}

impl Error for QvlError {}

impl From<reqwest::Error> for QvlError {
    fn from(value: reqwest::Error) -> Self {
        QvlError::ReqwestError(value.to_string())
    }
}

impl From<Utf8Error> for QvlError {
    fn from(value: Utf8Error) -> Self {
        QvlError::Utf8Error(value)
    }
}

impl From<NulError> for QvlError {
    fn from(value: NulError) -> Self {
        QvlError::CStringError(value)
    }
}
