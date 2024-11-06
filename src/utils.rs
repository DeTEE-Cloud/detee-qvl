use url::form_urlencoded;
use x509_parser::{
    der_parser::{asn1_rs::oid, Oid},
    parse_x509_certificate,
    pem::parse_x509_pem,
    prelude::{DistributionPointName, GeneralName, ParsedExtension},
};

use crate::error::QvlError;

const QUOTE_OID: Oid = oid!(1.2.840 .113741 .1);
const CRL_OID: Oid = oid!(2.5.29 .31);

const QUOTE_HEADER_SIZE: usize = 48;
const QUOTE_BODY_SIZE: usize = 336;

const CERT_BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
const CERT_END: &[u8] = b"-----END CERTIFICATE-----";

pub fn parse_quote_from_x509_cert(certificate_data: Vec<u8>) -> Result<Vec<u8>, QvlError> {
    let certificate = parse_x509_certificate(&certificate_data)
        .map_err(|e| QvlError::X509Error(e.into()))?
        .1;

    let cert_exts = certificate.extensions();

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

pub fn split_certs_from_blob(quote: &[u8]) -> Result<Vec<String>, QvlError> {
    let mut index = 0;
    let mut certs = Vec::with_capacity(3);
    while let (Some(begin_index), Some(end_index)) = (
        quote[index..].windows(27).position(|w| w == CERT_BEGIN),
        quote[index..].windows(25).position(|w| w == CERT_END),
    ) {
        let certificate = &quote[index + begin_index..index + end_index + 25];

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

pub fn fetch_tcb_cert_chain(fmspc: [u8; 6]) -> Result<String, QvlError> {
    let url = build_fmspc_url(fmspc);
    let resp = reqwest::blocking::get(url)?;
    let header = resp
        .headers()
        .get("tcb-info-issuer-chain")
        .ok_or(QvlError::ReqwestError(
            "could not find tcb-info-issuer-chain header".to_string(),
        ))?;

    let pcb_cert_chain = form_urlencoded::parse(header.as_bytes())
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
    let resp_body = reqwest::blocking::get(&url)?.text()?;
    Ok(resp_body)
}

fn build_fmspc_url(fmspc: [u8; 6]) -> String {
    let url_wothout_fmspc = "https://api.trustedservices.intel.com/sgx/certification/v4/tcb?fmspc=";
    let hex_string: String = fmspc
        .iter()
        .fold(String::new(), |acc, byte| acc + &format!("{:02X}", byte));

    format!("{}{}", url_wothout_fmspc, hex_string)
}

pub fn fetch_crl_pem_from_cert(cert_pem_str: String) -> Result<String, QvlError> {
    let url = parse_crl(cert_pem_str)?;
    let crl_pem_url = url[0].replace("&encoding=der", "&encoding=pem");
    let resp = reqwest::blocking::get(&crl_pem_url)?.text()?;
    Ok(resp)
}

pub fn fetch_crl_der_from_cert(cert_pem_str: String) -> Result<String, QvlError> {
    let url = parse_crl(cert_pem_str)?;
    let resp = reqwest::blocking::get(&url[0])?.bytes()?;
    let hex_string: String = resp
        .iter()
        .fold(String::new(), |acc, byte| acc + &format!("{:02X}", byte));

    Ok(hex_string)
}

pub fn fetch_ca_crl_der_hex(cert_pem_str: String) -> Result<String, QvlError> {
    let url = parse_crl(cert_pem_str)?;
    let resp = reqwest::blocking::get(&url[0])?.bytes()?;
    let hex_string: String = resp
        .iter()
        .fold(String::new(), |acc, byte| acc + &format!("{:02X}", byte));

    Ok(hex_string)
}

pub fn fetch_crl_pem(url: String) -> Result<String, QvlError> {
    let crl_pem_url = url.replace("&encoding=der", "&encoding=pem");
    let resp = reqwest::blocking::get(&crl_pem_url)?.text()?;

    Ok(resp)
}

pub fn fetch_string(url: String) -> Result<String, QvlError> {
    Ok(reqwest::blocking::get(&url)?.text()?)
}

pub fn fetch_qe_identity() -> Result<String, QvlError> {
    let url = "https://api.trustedservices.intel.com/sgx/certification/v4/qe/identity";
    let resp = reqwest::blocking::get(url)?.text()?;

    Ok(resp)
}

pub fn parse_report_from_quote(quote: &[u8]) -> Result<Vec<u8>, QvlError> {
    if quote.len() < QUOTE_HEADER_SIZE + QUOTE_BODY_SIZE {
        return Err(QvlError::OtherError("quote is too short".to_string()));
    }
    let report_body = &quote[QUOTE_HEADER_SIZE..];

    Ok(report_body.to_vec())
}

pub fn fetch_root_ca_cert() -> Result<String, QvlError> {
    let ca_cert = reqwest::blocking::get("https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.pem")?.text()?;
    Ok(ca_cert)
}

pub fn fetch_root_ca_crl_der_hex() -> Result<String, QvlError> {
    let url = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";
    let resp = reqwest::blocking::get(url)?.bytes()?;
    let hex_string: String = resp
        .iter()
        .fold(String::new(), |acc, byte| acc + &format!("{:02X}", byte));

    Ok(hex_string)
}
