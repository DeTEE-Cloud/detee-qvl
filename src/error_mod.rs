use std::error::Error;
use std::fmt::Display;

#[derive(Debug, Clone)]
pub enum QvlError {
    CStringError(String),

    // FMSPC
    FmspcUnsupportedPCKCertFormat,
    FmspcInvalidPCKCert,
    FmspcInvalidParameter,

    UnknownError,
}

impl Display for QvlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self {
            Self::FmspcUnsupportedPCKCertFormat => {
                write!(f, "QvlError: FmspcUnsupportedPCKCertFormat")
            }
            Self::FmspcInvalidPCKCert => write!(f, "QvlError: FmspcInvalidPCKCert"),
            Self::FmspcInvalidParameter => write!(f, "QvlError: FmspcInvalidParameter"),

            _ => write!(f, "QvlError: {}", "Unknown error"),
        }
    }
}

impl Error for QvlError {}
