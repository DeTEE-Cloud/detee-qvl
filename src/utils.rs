use std::{collections::HashMap, sync::Mutex};

use chrono::DateTime;
use chrono::{Duration, Utc};
use lazy_static::lazy_static;
use reqwest::header::HeaderMap;
use url::form_urlencoded;
use x509_parser::{
    der_parser::{asn1_rs::oid, Oid},
    parse_x509_certificate,
    pem::parse_x509_pem,
    prelude::{DistributionPointName, GeneralName, ParsedExtension},
};

use crate::error::QvlError;

const QE_IDENT_URL: &str = "https://api.trustedservices.intel.com/sgx/certification/v4/qe/identity";
const ROOT_CA_URL: &str = "https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.pem";
const ROOT_CRL_URL: &str = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";
const FMSPC_PREFIX_URL: &str =
    "https://api.trustedservices.intel.com/sgx/certification/v4/tcb?fmspc=";

const PCK_CRL_URL: &str =
    "https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=processor&encoding=der";
const TCB_00A067110000: &str =
    "https://api.trustedservices.intel.com/sgx/certification/v4/tcb?fmspc=00A067110000";

type CacheType = Mutex<HashMap<String, (Vec<u8>, DateTime<Utc>)>>;
type HeaderCacheType = Mutex<HashMap<String, (Vec<u8>, HeaderMap, DateTime<Utc>)>>;

lazy_static! {
    static ref CACHE: CacheType = {
        let cache = Mutex::new(HashMap::new());
        let _ = loadprecache(QE_IDENT_URL, "assets/qe_identity.json", &cache);
        let _ = loadprecache(ROOT_CA_URL, "assets/RootCA.pem", &cache);
        let _ = loadprecache(ROOT_CRL_URL, "assets/RootCACRL.pem", &cache);
        let _ = loadprecache(PCK_CRL_URL,"assets/ProcessorCACRL.der", &cache);
        let _ = loadprecache(TCB_00A067110000,"assets/TCB_00A067110000.json", &cache);
        cache
    };
    static ref HEADER_CACHE: HeaderCacheType = {
        /*
         * TODO: fetch all fmtpc urls and cache them
         *  https://api.trustedservices.intel.com/sgx/certification/v4/fmspcs
         */

        Mutex::new(HashMap::new())
    };
}
pub fn fetch_data_with_cache(url: &str) -> Result<Vec<u8>, QvlError> {
    let cache = CACHE.lock().unwrap();
    if let Some((cached_data, timestamp)) = cache.get(url) {
        if Utc::now().signed_duration_since(*timestamp) < Duration::days(1) {
            return Ok(cached_data.clone());
        }
    }
    drop(cache);

    fetch_and_cache(url, &CACHE)?;
    let cache = CACHE.lock().unwrap();
    let (cached_data, _) = cache.get(url).unwrap();
    Ok(cached_data.clone())
}

fn fetch_and_cache(url: &str, cache: &CacheType) -> Result<(), QvlError> {
    let data = reqwest::blocking::get(url)?.bytes()?.to_vec();
    cache
        .lock()
        .unwrap()
        .insert(url.to_string(), (data, Utc::now()));
    Ok(())
}

pub fn fetch_data_with_headers(url: &str) -> Result<(Vec<u8>, HeaderMap), QvlError> {
    let cache = HEADER_CACHE.lock().unwrap();
    if let Some((cached_data, cached_headers, timestamp)) = cache.get(url) {
        if Utc::now().signed_duration_since(*timestamp) < Duration::days(1) {
            return Ok((cached_data.clone(), cached_headers.clone()));
        }
    }
    drop(cache);

    let response = reqwest::blocking::get(url)?;
    let headers = response.headers().clone();
    let data = response.bytes()?.to_vec();

    HEADER_CACHE
        .lock()
        .unwrap()
        .insert(url.to_string(), (data.clone(), headers.clone(), Utc::now()));

    Ok((data, headers))
}

pub fn loadprecache(
    url: &str,
    path: &str,
    cache: &CacheType,
) -> Result<(), Box<dyn std::error::Error>> {
    let data = std::fs::read(path).unwrap_or_else(|_| {
        reqwest::blocking::get(url)
            .unwrap()
            .bytes()
            .unwrap()
            .to_vec()
    });

    let updated_at = std::fs::read_to_string("assets/updated_at.txt")
        .unwrap_or_else(|_| Utc::now().to_string())
        .parse()?;

    cache
        .lock()
        .unwrap()
        .insert(url.to_string(), (data, updated_at));
    Ok(())
}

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

pub fn fetch_tcb_cert_chain(fmspc: [u8; 6]) -> Result<String, QvlError> {
    let url = build_fmspc_url(fmspc);
    let headers = fetch_data_with_headers(&url)?.1;
    let header = headers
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
    let resp_body = String::from_utf8(fetch_data_with_headers(&url)?.0).unwrap();
    Ok(resp_body)
}

fn build_fmspc_url(fmspc: [u8; 6]) -> String {
    let hex_string: String = fmspc
        .iter()
        .fold(String::new(), |acc, byte| acc + &format!("{:02X}", byte));

    format!("{}{}", FMSPC_PREFIX_URL, hex_string)
}

pub fn fetch_crl_der_from_cert(cert_pem_str: String) -> Result<String, QvlError> {
    let url = parse_crl(cert_pem_str)?;
    let resp = fetch_data_with_cache(&url[0])?;
    let hex_string: String = resp
        .iter()
        .fold(String::new(), |acc, byte| acc + &format!("{:02X}", byte));

    Ok(hex_string)
}

pub fn fetch_qe_identity() -> Result<String, QvlError> {
    let resp = String::from_utf8(fetch_data_with_cache(QE_IDENT_URL)?).unwrap();

    Ok(resp)
}

pub fn fetch_root_ca_cert() -> Result<String, QvlError> {
    let ca_cert = String::from_utf8(fetch_data_with_cache(ROOT_CA_URL)?).unwrap();
    Ok(ca_cert)
}

pub fn fetch_root_ca_crl_der_hex() -> Result<String, QvlError> {
    let resp = fetch_data_with_cache(ROOT_CRL_URL)?;
    let hex_string: String = resp
        .iter()
        .fold(String::new(), |acc, byte| acc + &format!("{:02X}", byte));

    Ok(hex_string)
}
