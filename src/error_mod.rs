use std::error::Error;
use std::fmt::Display;

#[derive(Debug, Clone)]
pub enum QvlError {
    CStringError(String),

    UnsupportedCertFormat, // 1 => STATUS_UNSUPPORTED_CERT_FORMAT

    RootCAInvalid, // 3 | 4 | 5 => STATUS_SGX_ROOT_CA_INVALID{_EXTENSIONS, _ISSUER}
    IntermediateCAInvalid, // 8 | 9 | 10  => STATUS_INTERMEDIATE_CA_INVALID{_EXTENSIONS, _ISSUER}
    IntermediateCARevoked, //  11 => STATUS_SGX_INTERMEDIATE_CA_REVOKED

    ProvisioningCertKeyInvalid, // 13 |14 | 15 =>  STATUS_SGX_PCK_INVALID{_EXTENSIONS, _ISSUER}
    ProvisioningCertKeyRevoked, // 16 => STATUS_SGX_PCK_REVOKED

    TrustedRootCAInvalid,              // 17 => STATUS_TRUSTED_ROOT_CA_INVALID
    ProvisioningCertKeyChainUntrusted, // 18 => STATUS_SGX_PCK_CERT_CHAIN_UNTRUSTED

    TrustedComputingBaseInfoInvalid, // 20 => STATUS_SGX_TCB_INFO_INVALID
    TrustedComputingBaseInfoInvalidSig, // 21 => STATUS_SGX_TCB_INFO_INVALID_SIGNATURE

    CertRevocationListUnsupportedFormat, // 28 => STATUS_SGX_CRL_UNSUPPORTED_FORMAT
    CertRevocationListInvalid, // 29 | 30 | 31 | 32 => STATUS_SGX_CRL{_UNKNOWN_ISSUER, _INVALID_EXTENSIONS, _INVALID_SIGNATURE}

    TrustedComputingBaseInfoExpired, //  75 => STATUS_SGX_TCB_INFO_EXPIRED

    ProvisioningCertKeyChainExpired, // 78 => STATUS_SGX_PCK_CERT_CHAIN_EXPIRED
    CertRevocationListExpired,       // 79 => STATUS_SGX_CRL_EXPIRED

    SigningCertChainExpired, // 80 => STATUS_SGX_SIGNING_CERT_CHAIN_EXPIRED

    // FMSPC
    FmspcUnsupportedPCKCertFormat,
    FmspcInvalidPCKCert,

    InvalidParameter, // 77 => STATUS_INVALID_PARAMETER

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
            /* TODO: fix all errors properly by ordering them with the error code
            Self::CStringError(err) => write!(f, "QvlError: ReportUnsupportedFormat({err})"),

            Self::FmspcUnsupportedPCKCertFormat => {
                write!(f, "QvlError: FmspcUnsupportedPCKCertFormat")
            }
            Self::FmspcInvalidPCKCert => write!(f, "QvlError: FmspcInvalidPCKCert"),
            Self::InvalidParameter => write!(f, "QvlError: InvalidParameter"),

            Self::ReportUnsupportedFormat => write!(f, "QvlError: ReportUnsupportedFormat"),
            Self::IdentityUnsupportedFormat => write!(f, "QvlError: IdentityUnsupportedFormat"),

            Self::QuoteFormatUnsupported => write!(f, "QvlError: QuoteFormatUnsupported"),
            Self::QuoteSignatureInvalid => write!(f, "QvlError: QuoteSignatureInvalid"),

            Self::QECertificationDataSizeInvalid => {
                write!(f, "QvlError: QECertificationDataSizeInvalid")
            }

            Self::MissingParameters => write!(f, "QvlError: MissingParameters"),
             */
            _ => write!(f, "QvlError: Unknown error"),
        }
    }
}

impl Error for QvlError {}
