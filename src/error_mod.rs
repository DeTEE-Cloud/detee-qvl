use std::error::Error;
use std::fmt::Display;

#[derive(Debug, Clone)]
pub enum QvlError {
    CStringError(String),

    // FMSPC
    FmspcUnsupportedPCKCertFormat,
    FmspcInvalidPCKCert,
    FmspcInvalidParameter,

    ReportUnsupportedFormat,
    IdentityUnsupportedFormat,

    QuoteFormatUnsupported,
    QuoteSignatureInvalid,

    QECertificationDataSizeInvalid,

    MissingParameters,
    UnknownError,
}

impl Display for QvlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self {
            Self::CStringError(err) => write!(f, "QvlError: ReportUnsupportedFormat({err})"),

            Self::FmspcUnsupportedPCKCertFormat => {
                write!(f, "QvlError: FmspcUnsupportedPCKCertFormat")
            }
            Self::FmspcInvalidPCKCert => write!(f, "QvlError: FmspcInvalidPCKCert"),
            Self::FmspcInvalidParameter => write!(f, "QvlError: FmspcInvalidParameter"),

            Self::ReportUnsupportedFormat => write!(f, "QvlError: ReportUnsupportedFormat"),
            Self::IdentityUnsupportedFormat => write!(f, "QvlError: IdentityUnsupportedFormat"),

            Self::QuoteFormatUnsupported => write!(f, "QvlError: QuoteFormatUnsupported"),
            Self::QuoteSignatureInvalid => write!(f, "QvlError: QuoteSignatureInvalid"),

            Self::QECertificationDataSizeInvalid => {
                write!(f, "QvlError: QECertificationDataSizeInvalid")
            }

            Self::MissingParameters => write!(f, "QvlError: MissingParameters"),
            _ => write!(f, "QvlError: Unknown error"),
        }
    }
}

impl Error for QvlError {}
