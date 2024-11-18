use chrono::{DateTime, Utc};
use lazy_static::lazy_static;
use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::Write,
    path::Path,
    sync::Mutex,
};

use crate::error::QvlError;

pub const ROOT_CA_URL: &str = "https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.pem";
pub const ROOT_CRL_URL: &str = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";
pub const QE_IDENT_URL: &str =
    "https://api.trustedservices.intel.com/sgx/certification/v4/qe/identity";
pub const FMSPC_PREFIX_URL: &str =
    "https://api.trustedservices.intel.com/sgx/certification/v4/tcb?fmspc=";

pub const PCK_CRL_URL: &str =
    "https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=processor&encoding=der";
pub const TCB_00A067110000: &str =
    "https://api.trustedservices.intel.com/sgx/certification/v4/tcb?fmspc=00A067110000";

pub type CacheType = Mutex<HashMap<String, (Vec<u8>, DateTime<Utc>, Option<HeaderMap>)>>;

lazy_static! {
    static ref UrlToFileName: HashMap<String, String> = {
        let mut database = HashMap::new();
        database.insert(ROOT_CA_URL.to_string(), "RootCA.pem".to_string());
        database.insert(ROOT_CRL_URL.to_string(), "RootCACRL.der".to_string());
        database.insert(QE_IDENT_URL.to_string(), "qe_identity.json".to_string());
        database.insert(PCK_CRL_URL.to_string(), "ProcessorCACRL.der".to_string());
        database
    };
}

/* TODO
        step 1: async intialize  (detee cli init)
            > if cache is initialized alredy (cached.json is exit)
            >  validate timestamp of cached.json and update files in cache (optional)
            >  fetch crls of RootCA
            >  validated all the cached certificates with crls
            >  cache new version of revokation certificates
            > else
            >  fetch all the certificates, crls and tcb jsons
            >  initialize cached.json


        step 2: fetch url from fs_cache(url)
            > if the url is not in the json fetch it and save it in cache and in json
            > else read the data from cache (file name in the json)
*/

const CACHE_INDEX_FILE: &str = "cached.json";
const CACHE_DIR: &str = "cache";

#[derive(Serialize, Deserialize, Default, Debug, Clone)]
struct CacheD {
    url: String,
    filename: String,
    timestamp: String,
    fmspc: Option<String>,
}

pub struct FsCACHE {
    detee_cache_dir: String,
    cached_json_path: String,
}

impl Default for FsCACHE {
    fn default() -> Self {
        let home = home::home_dir().unwrap().to_string_lossy().into_owned();
        let detee_dir = std::env::var("DETEE_DIR").unwrap_or(format!("{home}/.detee"));
        let detee_cache_dir = format!("{detee_dir}/{CACHE_DIR}");
        Self {
            detee_cache_dir: format!("{detee_dir}/{CACHE_DIR}"),
            cached_json_path: format!("{detee_cache_dir}/{CACHE_INDEX_FILE}"),
        }
    }
}

impl FsCACHE {
    pub async fn init(&self) -> Result<(), Box<dyn std::error::Error>> {
        if Path::new(&self.cached_json_path).exists() {
            println!("cache updating");
            // TODO:
            // update_and_validate_cache(cached_json_path).await?;
            // consider if json is 0 bytes
        } else if !Path::new(&self.detee_cache_dir).exists()
            || !Path::new(&self.cached_json_path).exists()
        {
            println!("creating cache");
            fs::create_dir_all(&self.detee_cache_dir)?;
            let _ = File::create(&self.cached_json_path)?.write(b"[]")?;
            fetch_all_files(&self.detee_cache_dir).await?;
        }
        Ok(())
    }

    pub fn get_by_url(&self, url: &str) -> Result<Vec<u8>, QvlError> {
        let cache_json_str = fs::read_to_string(&self.cached_json_path).unwrap_or_default();

        let mut cache_index: Vec<CacheD> =
            serde_json::from_str(&cache_json_str).unwrap_or_else(|_| {
                fs::create_dir_all(&self.detee_cache_dir).unwrap();
                vec![]
            });
        if let Some(cach_index_data) = cache_index.iter_mut().find(|cach_ele| cach_ele.url == url) {
            // TODO: check timestamp and update if needed
            fs::read(format!(
                "{}/{}",
                &self.detee_cache_dir, cach_index_data.filename
            ))
            .map_err(|e| QvlError::OtherError(e.to_string()))
        } else {
            let data = reqwest::blocking::get(url)?.bytes()?.to_vec();

            let mut cach_index_data = CacheD {
                url: url.to_string(),
                filename: "".to_string(),
                timestamp: Utc::now().to_string(),
                fmspc: None,
            };

            let file_name = UrlToFileName.get(url).cloned().unwrap_or_else(|| {
                let fmspc = url.split("?fmspc=").nth(1).unwrap_or_default().to_string();

                if fmspc.len() == 12 && u64::from_str_radix(&fmspc, 16).is_ok() {
                    cach_index_data.fmspc = Some(fmspc.clone());
                    format!("TCB_{}.json", fmspc)
                } else {
                    format!("unknown-{}", Utc::now().timestamp())
                }
            });

            let _ = File::create(format!("{}/{file_name}", &self.detee_cache_dir))
                // TODO: error handling
                // .map_err(|e| QvlError::OtherError(e.to_string()))?
                .unwrap()
                .write(&data)
                // .map_err(|e| QvlError::OtherError(e.to_string()))?;
                .unwrap();

            cach_index_data.filename = file_name;
            cache_index.push(cach_index_data);

            fs::write(
                &self.cached_json_path,
                serde_json::to_string_pretty(&cache_index).unwrap(),
            )
            .map_err(|e| QvlError::OtherError(e.to_string()))?;
            Ok(data)
        }
    }
    fn get_header_by_url(&self, url: String) -> Result<Vec<u8>, QvlError> {
        match fs::read(format!("{}/tcb_cert_chain", &self.detee_cache_dir)) {
            Ok(data) => {
                /* TODO:
                       save it as json
                       {
                           data:tcb_cert_chain_encoded,
                           timestamp: Utc::now().to_string()
                           url: url
                       }
                */
                Ok(data)
            }
            _ => {
                let mut cache_index: Vec<CacheD> = serde_json::from_str(
                    &fs::read_to_string(&self.cached_json_path).unwrap_or_default(),
                )
                .unwrap_or_else(|_| {
                    fs::create_dir_all(&self.detee_cache_dir).unwrap();
                    vec![]
                });
                let response = reqwest::blocking::get(&url)?;

                let headers = response.headers().clone();
                let data = response.bytes()?.to_vec();

                let cert_chain_header = headers
                    .get("tcb-info-issuer-chain")
                    .ok_or(QvlError::ReqwestError(
                        "could not find tcb-info-issuer-chain header".to_string(),
                    ))?
                    .as_bytes()
                    .to_vec();

                // TODO: save it as json
                let _ = File::create(format!("{}/tcb_cert_chain_encoded", &self.detee_cache_dir))
                    .unwrap()
                    .write(&cert_chain_header)
                    .unwrap();

                if let Some(cach_index_data) =
                    cache_index.iter_mut().find(|cach_ele| cach_ele.url == url)
                {
                    cach_index_data.timestamp = Utc::now().to_string();

                    let _ = File::create(format!(
                        "{}/{}",
                        &self.detee_cache_dir, cach_index_data.filename
                    ))
                    .unwrap()
                    .write(&data)
                    .unwrap();

                    fs::write(
                        &self.cached_json_path,
                        serde_json::to_string_pretty(&cache_index).unwrap(),
                    )
                    .map_err(|e| QvlError::OtherError(e.to_string()))?;
                } else {
                    let mut cach_index_data = CacheD {
                        url: url.to_string(),
                        filename: "".to_string(),
                        timestamp: Utc::now().to_string(),
                        fmspc: None,
                    };

                    let file_name = {
                        let fmspc = url.split("?fmspc=").nth(1).unwrap_or_default().to_string();

                        if fmspc.len() == 12 && u64::from_str_radix(&fmspc, 16).is_ok() {
                            cach_index_data.fmspc = Some(fmspc.clone());
                            format!("TCB_{}.json", fmspc)
                        } else {
                            format!("unknown-{}", Utc::now().timestamp())
                        }
                    };

                    let _ = File::create(format!("{}/{file_name}", &self.detee_cache_dir))
                        // TODO: error handling
                        // .map_err(|e| QvlError::OtherError(e.to_string()))?
                        .unwrap()
                        .write(&data)
                        // .map_err(|e| QvlError::OtherError(e.to_string()))?;
                        .unwrap();

                    cach_index_data.filename = file_name;
                    cache_index.push(cach_index_data);

                    fs::write(
                        &self.cached_json_path,
                        serde_json::to_string_pretty(&cache_index).unwrap(),
                    )
                    .map_err(|e| QvlError::OtherError(e.to_string()))?;
                }

                Ok(cert_chain_header)
            }
        }
    }
}

pub fn fetch_data(url: &str) -> Result<Vec<u8>, QvlError> {
    FsCACHE::default().get_by_url(url)
}
pub fn fetch_tcb_cert_chain_from_header(url: String) -> Result<Vec<u8>, QvlError> {
    FsCACHE::default().get_header_by_url(url)
}

async fn fetch_all_files(cache_index_path: &str) -> Result<(), Box<dyn std::error::Error>> {
    let _ = fetch_url_and_save(ROOT_CA_URL, "RootCA.pem", cache_index_path).await?;
    let _ = fetch_url_and_save(ROOT_CRL_URL, "RootCACRL.pem", cache_index_path).await?;
    let _ = fetch_url_and_save(QE_IDENT_URL, "qe_identity.json", cache_index_path).await?;
    let _ = fetch_url_and_save(PCK_CRL_URL, "ProcessorCACRL.der", cache_index_path).await?;
    // TODO: load all tcp jsons
    // iterate over fmspc from https://api.trustedservices.intel.com/sgx/certification/v4/fmspcs
    // let _ = loadinitcache(TCB_00A067110000, "assets/TCB_00A067110000.json");

    Ok(())
}

async fn fetch_url_and_save(
    url: &str,
    file_name: &str,
    cache_path: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let data = reqwest::get(url).await?.bytes().await?.to_vec();
    let _ = File::create(format!("{cache_path}/{file_name}"))?.write(&data)?;

    let index_path_str = format!("{cache_path}/{CACHE_INDEX_FILE}");
    let cache_json_str = fs::read_to_string(&index_path_str).unwrap();

    let mut cache_index: Vec<CacheD> = serde_json::from_str(&cache_json_str).unwrap_or(vec![]);
    if let Some(cach_data) = cache_index.iter_mut().find(|cach_ele| cach_ele.url == url) {
        cach_data.timestamp = Utc::now().to_string();
    } else {
        cache_index.push(CacheD {
            url: url.to_string(),
            filename: file_name.to_string(),
            timestamp: Utc::now().to_string(),
            fmspc: None,
        });
    }

    fs::write(
        index_path_str,
        serde_json::to_string_pretty(&cache_index).unwrap(),
    )?;

    Ok(data)
}
