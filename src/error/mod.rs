use std::error::Error;
use std::fmt::Display;

mod qvl_status_code;

pub use qvl_status_code::QvlStatus;

#[derive(Debug, Clone)]
pub enum QvlError {
    CStringError(String),
    UnknownError,

    QvlStatus(QvlStatus),
}

impl Display for QvlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self {
            Self::CStringError(err) => write!(f, "QvlError: CStringError({err})"),
            Self::UnknownError => write!(f, "QvlError: UnknownError"),

            Self::QvlStatus(status) => write!(f, "QvlError: QvlStatus({status})"),
        }
    }
}

impl Error for QvlError {}
