use std::error::Error;
use std::fmt::Display;

mod qvl_status_code;

pub use qvl_status_code::QvlStatus;

#[derive(Debug, Clone)]
pub enum QvlError {
    CStringError(String),
    UnknownError,
    // TODO: manage all other errors
    OtherError(String),
    QvlStatus(QvlStatus),
}

impl Display for QvlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self {
            Self::CStringError(err) => write!(f, "QvlError: CStringError({err})"),
            Self::UnknownError => write!(f, "QvlError: UnknownError"),

            Self::QvlStatus(status) => write!(f, "QvlError: QvlStatus({status})"),

            _ => write!(f, "QvlError: OtherError"),
        }
    }
}

impl Error for QvlError {}

// temporary solution
impl From<Box<dyn std::error::Error>> for QvlError {
    fn from(err: Box<dyn std::error::Error>) -> Self {
        QvlError::OtherError(format!("Error occurred: {}", err))
    }
}
