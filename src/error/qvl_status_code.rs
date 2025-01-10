use std::{error::Error, fmt::Display};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum QvlStatus {
    StatusOk = 0,
    UnsupportedCertFormat = 1,
    SgxRootCaMissing = 2,
    SgxRootCaInvalid = 3,
    SgxRootCaInvalidExtensions = 4,
    SgxRootCaInvalidIssuer = 5,
    SgxRootCaUntrusted = 6,
    SgxIntermediateCaMissing = 7,
    SgxIntermediateCaInvalid = 8,
    SgxIntermediateCaInvalidExtensions = 9,
    SgxIntermediateCaInvalidIssuer = 10,
    SgxIntermediateCaRevoked = 11,
    SgxPckMissing = 12,
    SgxPckInvalid = 13,
    SgxPckInvalidExtensions = 14,
    SgxPckInvalidIssuer = 15,
    SgxPckRevoked = 16,
    TrustedRootCaInvalid = 17,
    SgxPckCertChainUntrusted = 18,
    SgxTcbInfoUnsupportedFormat = 19,
    SgxTcbInfoInvalid = 20,
    TcbInfoInvalidSignature = 21,
    SgxTcbSigningCertMissing = 22,
    SgxTcbSigningCertInvalid = 23,
    SgxTcbSigningCertInvalidExtensions = 24,
    SgxTcbSigningCertInvalidIssuer = 25,
    SgxTcbSigningCertChainUntrusted = 26,
    SgxTcbSigningCertRevoked = 27,
    SgxCrlUnsupportedFormat = 28,
    SgxCrlUnknownIssuer = 29,
    SgxCrlInvalid = 30,
    SgxCrlInvalidExtensions = 31,
    SgxCrlInvalidSignature = 32,
    SgxCaCertUnsupportedFormat = 33,
    SgxCaCertInvalid = 34,
    TrustedRootCaUnsupportedFormat = 35,
    MissingParameters = 36,
    UnsupportedQuoteFormat = 37,
    UnsupportedPckCertFormat = 38,
    InvalidPckCert = 39,
    UnsupportedPckRlFormat = 40,
    InvalidPckCrl = 41,
    UnsupportedTcbInfoFormat = 42,
    PckRevoked = 43,
    TcbInfoMismatch = 44,
    TcbOutOfDate = 45,
    TcbRevoked = 46,
    TcbConfigurationNeeded = 47,
    TcbOutOfDateConfigurationNeeded = 48,
    TcbNotSupported = 49,
    TcbUnrecognizedStatus = 50,
    UnsupportedQeCertification = 51,
    InvalidQeCertificationDataSize = 52,
    UnsupportedQeCertificationDataType = 53,
    PckCertMismatch = 54,
    InvalidQeReportSignature = 55,
    InvalidQeReportData = 56,
    InvalidQuoteSignature = 57,
    SgxQeIdentityUnsupportedFormat = 58,
    SgxQeIdentityInvalid = 59,
    SgxQeIdentityInvalidSignature = 60,
    SgxEnclaveReportUnsupportedFormat = 61,
    SgxEnclaveIdentityUnsupportedFormat = 62,
    SgxEnclaveIdentityInvalid = 63,
    SgxEnclaveIdentityUnsupportedVersion = 64,
    SgxEnclaveIdentityOutOfDate = 65,
    SgxEnclaveReportMiscselectMismatch = 66,
    SgxEnclaveReportAttributesMismatch = 67,
    SgxEnclaveReportMrenclaveMismatch = 68,
    SgxEnclaveReportMrsignerMismatch = 69,
    SgxEnclaveReportIsvprodidMismatch = 70,
    SgxEnclaveReportIsvsvnOutOfDate = 71,
    UnsupportedQeIdentityFormat = 72,
    QeIdentityOutOfDate = 73,
    QeIdentityMismatch = 74,
    SgxTcbInfoExpired = 75,
    SgxEnclaveIdentityInvalidSignature = 76,
    InvalidParameter = 77,
    SgxPckCertChainExpired = 78,
    SgxCrlExpired = 79,
    SgxSigningCertChainExpired = 80,
    SgxEnclaveIdentityExpired = 81,
    TcbSwHardeningNeeded = 82,
    TcbConfigurationAndSwHardeningNeeded = 83,
    SgxEnclaveReportIsvsvnRevoked = 84,
    TdxModuleMismatch = 85,
    SgxEnclaveReportIsvsvnNotSupported = 86,
    TcbTdRelaunchAdvised = 87,
    TcbTdRelaunchAdvisedConfigurationNeeded = 88,
    QvlUnknownError,
}

impl From<u32> for QvlStatus {
    fn from(value: u32) -> Self {
        match value {
            0 => QvlStatus::StatusOk,
            1 => QvlStatus::UnsupportedCertFormat,
            2 => QvlStatus::SgxRootCaMissing,
            3 => QvlStatus::SgxRootCaInvalid,
            4 => QvlStatus::SgxRootCaInvalidExtensions,
            5 => QvlStatus::SgxRootCaInvalidIssuer,
            6 => QvlStatus::SgxRootCaUntrusted,
            7 => QvlStatus::SgxIntermediateCaMissing,
            8 => QvlStatus::SgxIntermediateCaInvalid,
            9 => QvlStatus::SgxIntermediateCaInvalidExtensions,
            10 => QvlStatus::SgxIntermediateCaInvalidIssuer,
            11 => QvlStatus::SgxIntermediateCaRevoked,
            12 => QvlStatus::SgxPckMissing,
            13 => QvlStatus::SgxPckInvalid,
            14 => QvlStatus::SgxPckInvalidExtensions,
            15 => QvlStatus::SgxPckInvalidIssuer,
            16 => QvlStatus::SgxPckRevoked,
            17 => QvlStatus::TrustedRootCaInvalid,
            18 => QvlStatus::SgxPckCertChainUntrusted,
            19 => QvlStatus::SgxTcbInfoUnsupportedFormat,
            20 => QvlStatus::SgxTcbInfoInvalid,
            21 => QvlStatus::TcbInfoInvalidSignature,
            22 => QvlStatus::SgxTcbSigningCertMissing,
            23 => QvlStatus::SgxTcbSigningCertInvalid,
            24 => QvlStatus::SgxTcbSigningCertInvalidExtensions,
            25 => QvlStatus::SgxTcbSigningCertInvalidIssuer,
            26 => QvlStatus::SgxTcbSigningCertChainUntrusted,
            27 => QvlStatus::SgxTcbSigningCertRevoked,
            28 => QvlStatus::SgxCrlUnsupportedFormat,
            29 => QvlStatus::SgxCrlUnknownIssuer,
            30 => QvlStatus::SgxCrlInvalid,
            31 => QvlStatus::SgxCrlInvalidExtensions,
            32 => QvlStatus::SgxCrlInvalidSignature,
            33 => QvlStatus::SgxCaCertUnsupportedFormat,
            34 => QvlStatus::SgxCaCertInvalid,
            35 => QvlStatus::TrustedRootCaUnsupportedFormat,
            36 => QvlStatus::MissingParameters,
            37 => QvlStatus::UnsupportedQuoteFormat,
            38 => QvlStatus::UnsupportedPckCertFormat,
            39 => QvlStatus::InvalidPckCert,
            40 => QvlStatus::UnsupportedPckRlFormat,
            41 => QvlStatus::InvalidPckCrl,
            42 => QvlStatus::UnsupportedTcbInfoFormat,
            43 => QvlStatus::PckRevoked,
            44 => QvlStatus::TcbInfoMismatch,
            45 => QvlStatus::TcbOutOfDate,
            46 => QvlStatus::TcbRevoked,
            47 => QvlStatus::TcbConfigurationNeeded,
            48 => QvlStatus::TcbOutOfDateConfigurationNeeded,
            49 => QvlStatus::TcbNotSupported,
            50 => QvlStatus::TcbUnrecognizedStatus,
            51 => QvlStatus::UnsupportedQeCertification,
            52 => QvlStatus::InvalidQeCertificationDataSize,
            53 => QvlStatus::UnsupportedQeCertificationDataType,
            54 => QvlStatus::PckCertMismatch,
            55 => QvlStatus::InvalidQeReportSignature,
            56 => QvlStatus::InvalidQeReportData,
            57 => QvlStatus::InvalidQuoteSignature,
            58 => QvlStatus::SgxQeIdentityUnsupportedFormat,
            59 => QvlStatus::SgxQeIdentityInvalid,
            60 => QvlStatus::SgxQeIdentityInvalidSignature,
            61 => QvlStatus::SgxEnclaveReportUnsupportedFormat,
            62 => QvlStatus::SgxEnclaveIdentityUnsupportedFormat,
            63 => QvlStatus::SgxEnclaveIdentityInvalid,
            64 => QvlStatus::SgxEnclaveIdentityUnsupportedVersion,
            65 => QvlStatus::SgxEnclaveIdentityOutOfDate,
            66 => QvlStatus::SgxEnclaveReportMiscselectMismatch,
            67 => QvlStatus::SgxEnclaveReportAttributesMismatch,
            68 => QvlStatus::SgxEnclaveReportMrenclaveMismatch,
            69 => QvlStatus::SgxEnclaveReportMrsignerMismatch,
            70 => QvlStatus::SgxEnclaveReportIsvprodidMismatch,
            71 => QvlStatus::SgxEnclaveReportIsvsvnOutOfDate,
            72 => QvlStatus::UnsupportedQeIdentityFormat,
            73 => QvlStatus::QeIdentityOutOfDate,
            74 => QvlStatus::QeIdentityMismatch,
            75 => QvlStatus::SgxTcbInfoExpired,
            76 => QvlStatus::SgxEnclaveIdentityInvalidSignature,
            77 => QvlStatus::InvalidParameter,
            78 => QvlStatus::SgxPckCertChainExpired,
            79 => QvlStatus::SgxCrlExpired,
            80 => QvlStatus::SgxSigningCertChainExpired,
            81 => QvlStatus::SgxEnclaveIdentityExpired,
            82 => QvlStatus::TcbSwHardeningNeeded,
            83 => QvlStatus::TcbConfigurationAndSwHardeningNeeded,
            84 => QvlStatus::SgxEnclaveReportIsvsvnRevoked,
            85 => QvlStatus::TdxModuleMismatch,
            86 => QvlStatus::SgxEnclaveReportIsvsvnNotSupported,
            87 => QvlStatus::TcbTdRelaunchAdvised,
            88 => QvlStatus::TcbTdRelaunchAdvisedConfigurationNeeded,
            _ => QvlStatus::QvlUnknownError,
        }
    }
}

impl Display for QvlStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QvlStatus::StatusOk => {
                write!(f, "Status Ok (code: {})", *self as u32)
            }
            QvlStatus::UnsupportedCertFormat => {
                write!(f, "Unsupported certificate format (code: {})", *self as u32)
            }
            QvlStatus::SgxRootCaMissing => {
                write!(f, "SGX Root CA is missing (code: {})", *self as u32)
            }
            QvlStatus::SgxRootCaInvalid => {
                write!(f, "SGX Root CA is invalid (code: {})", *self as u32)
            }
            QvlStatus::SgxRootCaInvalidExtensions => write!(
                f,
                "SGX Root CA has invalid extensions (code: {})",
                *self as u32
            ),
            QvlStatus::SgxRootCaInvalidIssuer => write!(
                f,
                "SGX Root CA has an invalid issuer (code: {})",
                *self as u32
            ),
            QvlStatus::SgxRootCaUntrusted => {
                write!(f, "SGX Root CA is untrusted (code: {})", *self as u32)
            }
            QvlStatus::SgxIntermediateCaMissing => {
                write!(f, "SGX Intermediate CA is missing (code: {})", *self as u32)
            }
            QvlStatus::SgxIntermediateCaInvalid => {
                write!(f, "SGX Intermediate CA is invalid (code: {})", *self as u32)
            }
            QvlStatus::SgxIntermediateCaInvalidExtensions => write!(
                f,
                "SGX Intermediate CA has invalid extensions (code: {})",
                *self as u32
            ),
            QvlStatus::SgxIntermediateCaInvalidIssuer => write!(
                f,
                "SGX Intermediate CA has an invalid issuer (code: {})",
                *self as u32
            ),
            QvlStatus::SgxIntermediateCaRevoked => {
                write!(f, "SGX Intermediate CA is revoked (code: {})", *self as u32)
            }
            QvlStatus::SgxPckMissing => write!(f, "SGX PCK is missing (code: {})", *self as u32),
            QvlStatus::SgxPckInvalid => write!(f, "SGX PCK is invalid (code: {})", *self as u32),
            QvlStatus::SgxPckInvalidExtensions => {
                write!(f, "SGX PCK has invalid extensions (code: {})", *self as u32)
            }
            QvlStatus::SgxPckInvalidIssuer => {
                write!(f, "SGX PCK has an invalid issuer (code: {})", *self as u32)
            }
            QvlStatus::SgxPckRevoked => write!(f, "SGX PCK is revoked (code: {})", *self as u32),
            QvlStatus::TrustedRootCaInvalid => {
                write!(f, "Trusted Root CA is invalid (code: {})", *self as u32)
            }
            QvlStatus::SgxPckCertChainUntrusted => write!(
                f,
                "SGX PCK certificate chain is untrusted (code: {})",
                *self as u32
            ),
            QvlStatus::SgxTcbInfoUnsupportedFormat => write!(
                f,
                "SGX TCB info has an unsupported format (code: {})",
                *self as u32
            ),
            QvlStatus::SgxTcbInfoInvalid => {
                write!(f, "SGX TCB info is invalid (code: {})", *self as u32)
            }
            QvlStatus::TcbInfoInvalidSignature => write!(
                f,
                "TCB info has an invalid signature (code: {})",
                *self as u32
            ),
            QvlStatus::SgxTcbSigningCertMissing => write!(
                f,
                "SGX TCB signing certificate is missing (code: {})",
                *self as u32
            ),
            QvlStatus::SgxTcbSigningCertInvalid => write!(
                f,
                "SGX TCB signing certificate is invalid (code: {})",
                *self as u32
            ),
            QvlStatus::SgxTcbSigningCertInvalidExtensions => write!(
                f,
                "SGX TCB signing certificate has invalid extensions (code: {})",
                *self as u32
            ),
            QvlStatus::SgxTcbSigningCertInvalidIssuer => write!(
                f,
                "SGX TCB signing certificate has an invalid issuer (code: {})",
                *self as u32
            ),
            QvlStatus::SgxTcbSigningCertChainUntrusted => write!(
                f,
                "SGX TCB signing certificate chain is untrusted (code: {})",
                *self as u32
            ),
            QvlStatus::SgxTcbSigningCertRevoked => write!(
                f,
                "SGX TCB signing certificate is revoked (code: {})",
                *self as u32
            ),
            QvlStatus::SgxCrlUnsupportedFormat => write!(
                f,
                "SGX CRL has an unsupported format (code: {})",
                *self as u32
            ),
            QvlStatus::SgxCrlUnknownIssuer => {
                write!(f, "SGX CRL has an unknown issuer (code: {})", *self as u32)
            }
            QvlStatus::SgxCrlInvalid => write!(f, "SGX CRL is invalid (code: {})", *self as u32),
            QvlStatus::SgxCrlInvalidExtensions => {
                write!(f, "SGX CRL has invalid extensions (code: {})", *self as u32)
            }
            QvlStatus::SgxCrlInvalidSignature => write!(
                f,
                "SGX CRL has an invalid signature (code: {})",
                *self as u32
            ),
            QvlStatus::SgxCaCertUnsupportedFormat => write!(
                f,
                "SGX CA certificate has an unsupported format (code: {})",
                *self as u32
            ),
            QvlStatus::SgxCaCertInvalid => {
                write!(f, "SGX CA certificate is invalid (code: {})", *self as u32)
            }
            QvlStatus::TrustedRootCaUnsupportedFormat => write!(
                f,
                "Trusted Root CA has an unsupported format (code: {})",
                *self as u32
            ),
            QvlStatus::MissingParameters => {
                write!(f, "Missing parameters (code: {})", *self as u32)
            }
            QvlStatus::UnsupportedQuoteFormat => {
                write!(f, "Unsupported quote format (code: {})", *self as u32)
            }
            QvlStatus::UnsupportedPckCertFormat => write!(
                f,
                "Unsupported PCK certificate format (code: {})",
                *self as u32
            ),
            QvlStatus::InvalidPckCert => {
                write!(f, "Invalid PCK certificate (code: {})", *self as u32)
            }
            QvlStatus::UnsupportedPckRlFormat => {
                write!(f, "Unsupported PCK RL format (code: {})", *self as u32)
            }
            QvlStatus::InvalidPckCrl => write!(f, "Invalid PCK CRL (code: {})", *self as u32),
            QvlStatus::UnsupportedTcbInfoFormat => {
                write!(f, "Unsupported TCB info format (code: {})", *self as u32)
            }
            QvlStatus::PckRevoked => write!(f, "PCK is revoked (code: {})", *self as u32),
            QvlStatus::TcbInfoMismatch => write!(f, "TCB info mismatch (code: {})", *self as u32),
            QvlStatus::TcbOutOfDate => write!(f, "TCB is out of date (code: {})", *self as u32),
            QvlStatus::TcbRevoked => write!(f, "TCB is revoked (code: {})", *self as u32),
            QvlStatus::TcbConfigurationNeeded => {
                write!(f, "TCB configuration needed (code: {})", *self as u32)
            }
            QvlStatus::TcbOutOfDateConfigurationNeeded => write!(
                f,
                "TCB is out of date and configuration is needed (code: {})",
                *self as u32
            ),
            QvlStatus::TcbNotSupported => {
                write!(f, "TCB is not supported (code: {})", *self as u32)
            }
            QvlStatus::TcbUnrecognizedStatus => {
                write!(f, "TCB has an unrecognized status (code: {})", *self as u32)
            }
            QvlStatus::UnsupportedQeCertification => {
                write!(f, "Unsupported QE certification (code: {})", *self as u32)
            }
            QvlStatus::InvalidQeCertificationDataSize => write!(
                f,
                "Invalid QE certification data size (code: {})",
                *self as u32
            ),
            QvlStatus::UnsupportedQeCertificationDataType => write!(
                f,
                "Unsupported QE certification data type (code: {})",
                *self as u32
            ),
            QvlStatus::PckCertMismatch => {
                write!(f, "PCK certificate mismatch (code: {})", *self as u32)
            }
            QvlStatus::InvalidQeReportSignature => {
                write!(f, "Invalid QE report signature (code: {})", *self as u32)
            }
            QvlStatus::InvalidQeReportData => {
                write!(f, "Invalid QE report data (code: {})", *self as u32)
            }
            QvlStatus::InvalidQuoteSignature => {
                write!(f, "Invalid quote signature (code: {})", *self as u32)
            }
            QvlStatus::SgxQeIdentityUnsupportedFormat => write!(
                f,
                "SGX QE identity has an unsupported format (code: {})",
                *self as u32
            ),
            QvlStatus::SgxQeIdentityInvalid => {
                write!(f, "SGX QE identity is invalid (code: {})", *self as u32)
            }
            QvlStatus::SgxQeIdentityInvalidSignature => write!(
                f,
                "SGX QE identity has an invalid signature (code: {})",
                *self as u32
            ),
            QvlStatus::SgxEnclaveReportUnsupportedFormat => write!(
                f,
                "SGX enclave report has an unsupported format (code: {})",
                *self as u32
            ),
            QvlStatus::SgxEnclaveIdentityUnsupportedFormat => write!(
                f,
                "SGX enclave identity has an unsupported format (code: {})",
                *self as u32
            ),
            QvlStatus::SgxEnclaveIdentityInvalid => write!(
                f,
                "SGX enclave identity is invalid (code: {})",
                *self as u32
            ),
            QvlStatus::SgxEnclaveIdentityUnsupportedVersion => write!(
                f,
                "SGX enclave identity has an unsupported version (code: {})",
                *self as u32
            ),
            QvlStatus::SgxEnclaveIdentityOutOfDate => write!(
                f,
                "SGX enclave identity is out of date (code: {})",
                *self as u32
            ),
            QvlStatus::SgxEnclaveReportMiscselectMismatch => write!(
                f,
                "SGX enclave report miscselect mismatch (code: {})",
                *self as u32
            ),
            QvlStatus::SgxEnclaveReportAttributesMismatch => write!(
                f,
                "SGX enclave report attributes mismatch (code: {})",
                *self as u32
            ),
            QvlStatus::SgxEnclaveReportMrenclaveMismatch => write!(
                f,
                "SGX enclave report MRENCLAVE mismatch (code: {})",
                *self as u32
            ),
            QvlStatus::SgxEnclaveReportMrsignerMismatch => write!(
                f,
                "SGX enclave report MRSIGNER mismatch (code: {})",
                *self as u32
            ),
            QvlStatus::SgxEnclaveReportIsvprodidMismatch => write!(
                f,
                "SGX enclave report ISVPRODID mismatch (code: {})",
                *self as u32
            ),
            QvlStatus::SgxEnclaveReportIsvsvnOutOfDate => write!(
                f,
                "SGX enclave report ISVSVN is out of date (code: {})",
                *self as u32
            ),
            QvlStatus::UnsupportedQeIdentityFormat => {
                write!(f, "Unsupported QE identity format (code: {})", *self as u32)
            }
            QvlStatus::QeIdentityOutOfDate => {
                write!(f, "QE identity is out of date (code: {})", *self as u32)
            }
            QvlStatus::QeIdentityMismatch => {
                write!(f, "QE identity mismatch (code: {})", *self as u32)
            }
            QvlStatus::SgxTcbInfoExpired => {
                write!(f, "SGX TCB info is expired (code: {})", *self as u32)
            }
            QvlStatus::SgxEnclaveIdentityInvalidSignature => write!(
                f,
                "SGX enclave identity has an invalid signature (code: {})",
                *self as u32
            ),
            QvlStatus::InvalidParameter => write!(f, "Invalid parameter (code: {})", *self as u32),
            QvlStatus::SgxPckCertChainExpired => write!(
                f,
                "SGX PCK certificate chain is expired (code: {})",
                *self as u32
            ),
            QvlStatus::SgxCrlExpired => write!(f, "SGX CRL is expired (code: {})", *self as u32),
            QvlStatus::SgxSigningCertChainExpired => write!(
                f,
                "SGX signing certificate chain is expired (code: {})",
                *self as u32
            ),
            QvlStatus::SgxEnclaveIdentityExpired => write!(
                f,
                "SGX enclave identity is expired (code: {})",
                *self as u32
            ),
            QvlStatus::TcbSwHardeningNeeded => {
                write!(f, "TCB software hardening needed (code: {})", *self as u32)
            }
            QvlStatus::TcbConfigurationAndSwHardeningNeeded => write!(
                f,
                "TCB configuration and software hardening needed (code: {})",
                *self as u32
            ),
            QvlStatus::SgxEnclaveReportIsvsvnRevoked => write!(
                f,
                "SGX enclave report ISVSVN is revoked (code: {})",
                *self as u32
            ),
            QvlStatus::TdxModuleMismatch => {
                write!(f, "TDX module mismatch (code: {})", *self as u32)
            }
            QvlStatus::SgxEnclaveReportIsvsvnNotSupported => write!(
                f,
                "SGX enclave report ISVSVN is not supported (code: {})",
                *self as u32
            ),
            QvlStatus::TcbTdRelaunchAdvised => {
                write!(f, "TCB TD relaunch advised (code: {})", *self as u32)
            }
            QvlStatus::TcbTdRelaunchAdvisedConfigurationNeeded => write!(
                f,
                "TCB TD relaunch advised and configuration needed (code: {})",
                *self as u32
            ),
            QvlStatus::QvlUnknownError => write!(f, "Unknown QVL error (code: {})", *self as u32),
        }
    }
}

impl QvlStatus {
    pub fn is_ok(&self) -> bool {
        matches!(self, Self::StatusOk)
    }

    pub fn is_negligible(&self) -> bool {
        matches!(
            self,
            QvlStatus::StatusOk
                | QvlStatus::TcbConfigurationNeeded
                | QvlStatus::TcbOutOfDate
                | QvlStatus::TcbOutOfDateConfigurationNeeded
                | QvlStatus::TcbSwHardeningNeeded
                | QvlStatus::TcbConfigurationAndSwHardeningNeeded
        )
    }
}

impl Error for QvlStatus {}
