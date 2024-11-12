pub(crate) mod internal;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum QuotingEnclaveCertDataType {
    #[default]
    PlainPCKID = 1,
    EncryptedPCKID = 2,
    PCKCertificate = 3,
}

#[derive(Debug, Default, Clone)]
pub struct QECertificationData {
    pub data: Vec<u8>,
    pub data_type: QuotingEnclaveCertDataType,
}

pub type Fmspc = [u8; 6];
