use url::form_urlencoded;
use x509_parser::{
    der_parser::{asn1_rs::oid, Oid},
    parse_x509_certificate,
    pem::parse_x509_pem,
    prelude::{DistributionPointName, GeneralName, ParsedExtension},
};

use crate::cache::{fetch_data, fetch_tcb_cert_chain_from_header, ROOT_CA_DER_URL};
use crate::{error::QvlError, Fmspc};

use crate::cache::{QE_IDENT_URL, ROOT_CA_URL, ROOT_CRL_URL, TCB_INFO_PREFIX_URL};

pub fn parse_quote_from_x509_cert(certificate_data: Vec<u8>) -> Result<Vec<u8>, QvlError> {
    let certificate = parse_x509_certificate(&certificate_data)
        .map_err(|e| QvlError::X509Error(e.into()))?
        .1;

    let cert_exts = certificate.extensions();

    const QUOTE_OID: Oid = oid!(1.2.840 .113741 .1);

    let quote = cert_exts
        .iter()
        .find(|ext| ext.oid == QUOTE_OID)
        .ok_or(QvlError::X509Error(
            x509_parser::error::X509Error::InvalidCertificate,
        ))?
        .value
        .to_vec();

    Ok(quote)
}

pub fn split_certs_from_blob(blob: &[u8]) -> Result<Vec<String>, QvlError> {
    let mut index = 0;
    let mut certs = Vec::with_capacity(3);

    const CERT_BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const CERT_END: &[u8] = b"-----END CERTIFICATE-----";

    while let (Some(begin_index), Some(end_index)) = (
        blob[index..].windows(27).position(|w| w == CERT_BEGIN),
        blob[index..].windows(25).position(|w| w == CERT_END),
    ) {
        let certificate = &blob[index + begin_index..index + end_index + 25];

        let string_cert = std::str::from_utf8(certificate)?.to_string();
        certs.push(string_cert.to_string());
        index += end_index + 25;
    }
    Ok(certs)
}

pub fn parse_crl(cert_pem_str: String) -> Result<Vec<String>, QvlError> {
    let cert_pem = parse_x509_pem(cert_pem_str.as_bytes())
        .map_err(|e| QvlError::PemDecodeError(e.to_string()))?
        .1;
    let cert = cert_pem
        .parse_x509()
        .map_err(|e| QvlError::X509Error(e.into()))?;

    let exts = cert.extensions();

    const CRL_OID: Oid = oid!(2.5.29 .31);

    let crl_ext = exts
        .iter()
        .find(|ext| ext.oid == CRL_OID)
        .ok_or(QvlError::CrlExtension(
            "could not find certificate revokation list".to_string(),
        ))?;

    match crl_ext.parsed_extension() {
        ParsedExtension::CRLDistributionPoints(crl) => Ok(crl
            .points
            .iter()
            .filter_map(|point| point.distribution_point.as_ref())
            .filter_map(|dp| match dp {
                DistributionPointName::FullName(data) => Some(data),
                _ => None,
            })
            .flat_map(|data| data.iter())
            .filter_map(|name| match name {
                GeneralName::URI(uri) => Some(uri.to_string()),
                _ => None,
            })
            .collect()),
        _ => Ok(Vec::new()),
    }
}

pub fn fetch_tcb_cert_chain(fmspc: Fmspc) -> Result<String, QvlError> {
    let url = build_fmspc_url(fmspc);
    let raw_chain_encoded = fetch_tcb_cert_chain_from_header(url)?;
    let pcb_cert_chain = form_urlencoded::parse(&raw_chain_encoded)
        .last()
        .ok_or(QvlError::OtherError(
            "could not parse pcb_cert_chain".to_string(),
        ))?
        .0
        .to_string();
    Ok(pcb_cert_chain)
}

pub fn fetch_tcb_info_from_fmspc(fmspc: [u8; 6]) -> Result<String, QvlError> {
    let url = build_fmspc_url(fmspc);
    let resp_body = String::from_utf8(fetch_data(&url)?).unwrap();
    Ok(resp_body)
}

fn build_fmspc_url(fmspc: [u8; 6]) -> String {
    let hex_string: String = fmspc
        .iter()
        .fold(String::new(), |acc, byte| acc + &format!("{:02X}", byte));

    format!("{}{}", TCB_INFO_PREFIX_URL, hex_string)
}

pub fn fetch_crl_der_hex_from_cert(cert_pem_str: String) -> Result<String, QvlError> {
    let url = parse_crl(cert_pem_str)?;
    let resp = fetch_data(&url[0])?;
    let hex_string: String = resp
        .iter()
        .fold(String::new(), |acc, byte| acc + &format!("{:02X}", byte));

    Ok(hex_string)
}

pub fn fetch_crl_der_from_cert(cert_pem_str: String) -> Result<Vec<u8>, QvlError> {
    let url = parse_crl(cert_pem_str)?;
    fetch_data(&url[0])
}

pub fn fetch_qe_identity() -> Result<String, QvlError> {
    let resp = String::from_utf8(fetch_data(QE_IDENT_URL)?).unwrap();

    Ok(resp)
}

pub fn fetch_root_ca_cert() -> Result<String, QvlError> {
    let ca_cert = String::from_utf8(fetch_data(ROOT_CA_URL)?).unwrap();
    Ok(ca_cert)
}

pub fn fetch_root_ca_cert_der() -> Result<Vec<u8>, QvlError> {
    let ca_cert = fetch_data(ROOT_CA_DER_URL)?;
    Ok(ca_cert)
}

pub fn fetch_root_ca_crl_der_hex() -> Result<String, QvlError> {
    let resp = fetch_data(ROOT_CRL_URL)?;
    let hex_string: String = resp
        .iter()
        .fold(String::new(), |acc, byte| acc + &format!("{:02X}", byte));

    Ok(hex_string)
}

pub fn fetch_root_ca_crl_der() -> Result<Vec<u8>, QvlError> {
    fetch_data(ROOT_CRL_URL)
}
