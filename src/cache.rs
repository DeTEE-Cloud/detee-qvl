use chrono::{DateTime, Duration, Utc};
use lazy_static::lazy_static;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File},
    io::Write,
    path::Path,
};
use tokio::io::AsyncWriteExt;
use ureq;

use crate::error::QvlError;

pub const ROOT_CA_URL: &str = "https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.pem";
pub const ROOT_CRL_URL: &str = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";
pub const QE_IDENT_URL: &str =
    "https://api.trustedservices.intel.com/sgx/certification/v4/qe/identity";
pub const TCB_INFO_PREFIX_URL: &str =
    "https://api.trustedservices.intel.com/sgx/certification/v4/tcb?fmspc=";

pub const PCK_CRL_URL: &str =
    "https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=processor&encoding=der";

const FMSPC_LIST_URL: &str = "https://api.trustedservices.intel.com/sgx/certification/v4/fmspcs";

const ROOT_CA_FILE_NAME: &str = "RootCA.pem";
const ROOT_CA_CRL_FILE_NAME: &str = "RootCACRL.der";
const TCB_CERT_CHAIN_FILE_NAME: &str = "tcb_cert_chain.json";

const CACHE_INDEX_FILE: &str = "cached.json";
const CACHE_DIR: &str = "cache";

lazy_static! {
    static ref UrlToFileName: HashMap<String, String> = {
        let mut database = HashMap::new();
        database.insert(ROOT_CA_URL.to_string(), ROOT_CA_FILE_NAME.to_string());
        database.insert(ROOT_CRL_URL.to_string(), ROOT_CA_CRL_FILE_NAME.to_string());
        database.insert(QE_IDENT_URL.to_string(), "qe_identity.json".to_string());
        database.insert(PCK_CRL_URL.to_string(), "ProcessorCACRL.der".to_string());
        database
    };
}

#[derive(Serialize, Deserialize, Default, Debug, Clone)]
struct CacheD {
    url: String,
    filename: String,
    timestamp: String,
}

pub struct FsCACHE {
    detee_cache_dir: String,
}

impl Default for FsCACHE {
    fn default() -> Self {
        let home = home::home_dir().unwrap().to_string_lossy().into_owned();
        let detee_dir = std::env::var("DETEE_DIR").unwrap_or(format!("{home}/.detee"));
        Self {
            detee_cache_dir: format!("{detee_dir}/{CACHE_DIR}"),
        }
    }
}

pub fn fetch_data(url: &str) -> Result<Vec<u8>, QvlError> {
    FsCACHE::default().get_by_url(url)
}
pub fn fetch_tcb_cert_chain_from_header(url: String) -> Result<Vec<u8>, QvlError> {
    FsCACHE::default().get_header_by_url(url)
}

impl FsCACHE {
    pub async fn init(&self) -> Result<(), Box<dyn std::error::Error>> {
        let cache_index_path = format!("{}/{CACHE_INDEX_FILE}", &self.detee_cache_dir);

        // for all other caches
        if Path::new(&cache_index_path).exists() {
            let _ = self.validate_and_update_cache().await;
        } else if !Path::new(&self.detee_cache_dir).exists()
            || !Path::new(&cache_index_path).exists()
        {
            tokio::fs::create_dir_all(&self.detee_cache_dir).await?;
            let _ = tokio::fs::File::create(&cache_index_path)
                .await?
                .write(b"[]")
                .await?;
            self.fetch_all_files().await?;
        }

        // for tcb_cert_chain
        if Path::new(&format!(
            "{}/{TCB_CERT_CHAIN_FILE_NAME}",
            &self.detee_cache_dir
        ))
        .exists()
        {
            let _ = self.validate_tcb_cert_chain().await;
        } else {
            self.get_tcb_cert_chain().await?;
        }

        Ok(())
    }

    fn get_by_url(&self, url: &str) -> Result<Vec<u8>, QvlError> {
        let cache_index_path = format!("{}/{CACHE_INDEX_FILE}", &self.detee_cache_dir);
        let cache_json_str = fs::read_to_string(&cache_index_path).unwrap_or_default();

        let mut cache_index: Vec<CacheD> =
            serde_json::from_str(&cache_json_str).unwrap_or_else(|_| {
                fs::create_dir_all(&self.detee_cache_dir).unwrap();
                vec![]
            });
        if let Some(cach_index_data) = cache_index.iter_mut().find(|cach_ele| cach_ele.url == url) {
            fs::read(format!(
                "{}/{}",
                &self.detee_cache_dir, cach_index_data.filename
            ))
            .map_err(|e| {
                QvlError::IoError(format!("reading file : {} - {e}", cach_index_data.filename))
            })
        } else {
            let mut res = ureq::get(url)
                .call()
                .map_err(|e| QvlError::Ureq(format!("fetching data by url: {url} - {e}")))?;

            let data = res.body_mut().read_to_vec().unwrap();

            let mut cach_index_data = CacheD {
                url: url.to_string(),
                filename: "".to_string(),
                timestamp: Utc::now().to_string(),
            };

            let file_name = UrlToFileName.get(url).cloned().unwrap_or_else(|| {
                let if_fmspc = url.split("?fmspc=").nth(1).unwrap_or_default().to_string();

                if if_fmspc.len() == 12 && u64::from_str_radix(&if_fmspc, 16).is_ok() {
                    format!("TCB_{}.json", if_fmspc)
                } else {
                    format!("unknown-{}", Utc::now().timestamp())
                }
            });

            let _ = File::create(format!("{}/{file_name}", &self.detee_cache_dir))
                .map_err(|e| QvlError::IoError(format!("createing file : {file_name} - {e}")))?
                .write(&data)
                .map_err(|e| QvlError::IoError(format!("writing to file: {file_name} - {e}")))?;

            cach_index_data.filename = file_name;
            cache_index.push(cach_index_data);

            fs::write(
                &cache_index_path,
                serde_json::to_string_pretty(&cache_index).unwrap(),
            )
            .map_err(|e| QvlError::OtherError(e.to_string()))?;
            Ok(data)
        }
    }
}

#[derive(Serialize, Deserialize, Default, Debug, Clone)]
struct TcbCertChain {
    tcb_cert_chain_encoded: String,
    timestamp: String,
    url: String,
}

impl FsCACHE {
    fn get_header_by_url(&self, url: String) -> Result<Vec<u8>, QvlError> {
        match serde_json::from_str::<TcbCertChain>(
            &fs::read_to_string(format!(
                "{}/{TCB_CERT_CHAIN_FILE_NAME}",
                &self.detee_cache_dir
            ))
            .unwrap_or_default(),
        ) {
            Ok(data) => Ok(data.tcb_cert_chain_encoded.as_bytes().to_vec()),
            _ => self.fetch_header_by_url(url),
        }
    }

    fn fetch_header_by_url(&self, url: String) -> Result<Vec<u8>, QvlError> {
        let cache_index_path = format!("{}/{CACHE_INDEX_FILE}", &self.detee_cache_dir);

        let mut response = ureq::get(&url)
            .call()
            .map_err(|e| QvlError::Ureq(format!("fetching header by url: {url} - {e}")))?;

        let data = response
            .body_mut()
            .read_to_vec()
            .map_err(|e| QvlError::Ureq(format!("reading response body to vec: {e}")))?;

        let cert_chain_header = response
            .headers()
            .get("tcb-info-issuer-chain")
            .ok_or(QvlError::Ureq(
                "could not find tcb-info-issuer-chain header".to_string(),
            ))?
            .to_str()
            .map_err(|e| {
                QvlError::Ureq(format!(
                    "converting tcb-info-issuer-chain header to string: {e}"
                ))
            })?;

        let tcb_cert_chain_json = serde_json::to_string_pretty(&TcbCertChain {
            tcb_cert_chain_encoded: cert_chain_header.to_string(),
            timestamp: Utc::now().to_string(),
            url: url.clone(),
        })
        .unwrap();

        let _ = File::create(format!(
            "{}/{TCB_CERT_CHAIN_FILE_NAME}",
            &self.detee_cache_dir
        ))
        .unwrap()
        .write(tcb_cert_chain_json.as_bytes())
        .unwrap();

        let mut cache_index: Vec<CacheD> =
            serde_json::from_str(&fs::read_to_string(&cache_index_path).unwrap_or_default())
                .unwrap_or_else(|_| {
                    fs::create_dir_all(&self.detee_cache_dir).unwrap();
                    vec![]
                });

        if let Some(cach_index_data) = cache_index.iter_mut().find(|cach_ele| cach_ele.url == url) {
            cach_index_data.timestamp = Utc::now().to_string();

            let _ = File::create(format!(
                "{}/{}",
                &self.detee_cache_dir, cach_index_data.filename
            ))
            .unwrap()
            .write(&data)
            .unwrap();
        } else {
            let mut cach_index_data = CacheD {
                url: url.to_string(),
                filename: "".to_string(),
                timestamp: Utc::now().to_string(),
            };

            let file_name = {
                let if_fmspc = url.split("?fmspc=").nth(1).unwrap_or_default().to_string();

                if if_fmspc.len() == 12 && u64::from_str_radix(&if_fmspc, 16).is_ok() {
                    format!("TCB_{}.json", if_fmspc)
                } else {
                    format!("unknown-{}", Utc::now().timestamp())
                }
            };

            let _ = File::create(format!("{}/{file_name}", &self.detee_cache_dir))
                .map_err(|e| QvlError::IoError(format!("createing file : {file_name} - {e}")))?
                .write(&data)
                .map_err(|e| QvlError::IoError(format!("writing file : {file_name} - {e}")))?;

            cach_index_data.filename = file_name;
            cache_index.push(cach_index_data);
        }

        fs::write(
            &cache_index_path,
            serde_json::to_string_pretty(&cache_index).unwrap(),
        )
        .map_err(|e| QvlError::OtherError(e.to_string()))?;

        Ok(cert_chain_header.as_bytes().to_vec())
    }

    async fn validate_and_update_cache(&self) -> Result<(), Box<dyn std::error::Error>> {
        let cache_index_path = format!("{}/{CACHE_INDEX_FILE}", &self.detee_cache_dir);
        let mut cache_index: Vec<CacheD> = serde_json::from_str(
            &tokio::fs::read_to_string(&cache_index_path)
                .await
                .unwrap_or_default(),
        )
        .unwrap_or(vec![]);

        if cache_index.len() < 4 {
            return self.fetch_all_files().await;
        }

        for cach_data in &mut cache_index {
            let last_cached = cach_data.timestamp.parse::<DateTime<Utc>>()?;
            if Utc::now().signed_duration_since(last_cached) > Duration::days(1) {
                println!("updating cache for {}", cach_data.filename);
                let data = reqwest::get(&cach_data.url).await?.bytes().await?.to_vec();

                let _ = tokio::fs::File::create(format!(
                    "{}/{}",
                    &self.detee_cache_dir, cach_data.filename
                ))
                .await?
                .write(&data)
                .await?;

                cach_data.timestamp = Utc::now().to_string();

                if cach_data.filename == *ROOT_CA_CRL_FILE_NAME {
                    self.validate_crl(cach_data, ROOT_CA_FILE_NAME.to_string())
                        .await?;
                }
            }
        }

        tokio::fs::write(
            &cache_index_path,
            serde_json::to_string_pretty(&cache_index).unwrap(),
        )
        .await?;

        Ok(())
    }

    async fn validate_tcb_cert_chain(&self) -> Result<(), Box<dyn std::error::Error>> {
        match serde_json::from_str::<TcbCertChain>(
            &tokio::fs::read_to_string(format!(
                "{}/{TCB_CERT_CHAIN_FILE_NAME}",
                &self.detee_cache_dir
            ))
            .await
            .unwrap_or_default(),
        ) {
            Ok(tcb_cache) => {
                let last_tcb_cached = tcb_cache.timestamp.parse::<DateTime<Utc>>()?;
                if Utc::now().signed_duration_since(last_tcb_cached) > Duration::days(1) {
                    self.get_tcb_cert_chain().await?
                }
            }
            _ => self.get_tcb_cert_chain().await?,
        }
        Ok(())
    }

    async fn get_tcb_cert_chain(&self) -> Result<(), Box<dyn std::error::Error>> {
        let url = format!("{TCB_INFO_PREFIX_URL}00A067110000");

        // maybe we can update the  TCB_00A067110000.json file with its index
        let headers = reqwest::get(&url).await?.headers().clone();
        let cert_chain_header =
            headers
                .get("tcb-info-issuer-chain")
                .ok_or(QvlError::ReqwestError(
                    "could not find tcb-info-issuer-chain header".to_string(),
                ))?;

        let tcb_cert_chain_json = serde_json::to_string_pretty(&TcbCertChain {
            tcb_cert_chain_encoded: cert_chain_header.clone().to_str().unwrap().to_string(),
            timestamp: Utc::now().to_string(),
            url: url.clone(),
        })
        .unwrap();

        let _ = tokio::fs::File::create(format!(
            "{}/{TCB_CERT_CHAIN_FILE_NAME}",
            &self.detee_cache_dir
        ))
        .await
        .map_err(|e| {
            QvlError::IoError(format!("createing file : {TCB_CERT_CHAIN_FILE_NAME} - {e}"))
        })?
        .write(tcb_cert_chain_json.as_bytes())
        .await
        .map_err(|e| {
            QvlError::IoError(format!("writing file : {TCB_CERT_CHAIN_FILE_NAME} - {e}"))
        })?;

        Ok(())
    }

    async fn validate_crl(
        &self,
        crl_cache_data: &mut CacheD,
        root_ca_file_name: String,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let cache_index_path = format!("{}/{CACHE_INDEX_FILE}", &self.detee_cache_dir);
        let crl_data = tokio::fs::read(format!(
            "{}/{}",
            &self.detee_cache_dir, crl_cache_data.filename
        ))
        .await
        .unwrap_or_default();
        let crl = x509_parser::parse_x509_crl(&crl_data)?.1;

        let root_ca_data =
            tokio::fs::read(format!("{}/{root_ca_file_name}", &self.detee_cache_dir))
                .await
                .unwrap_or_default();

        let root_ca_pem = x509_parser::pem::parse_x509_pem(&root_ca_data)?.1;
        let root_ca_cert = root_ca_pem.parse_x509()?;

        let root_ca_cert_serial = root_ca_cert.serial.clone();

        for revoked in crl.iter_revoked_certificates() {
            if revoked.user_certificate == root_ca_cert_serial {
                tokio::fs::remove_file(format!("{}/{root_ca_file_name}", &self.detee_cache_dir))
                    .await?;

                let mut cache_index: Vec<CacheD> = serde_json::from_str(
                    &tokio::fs::read_to_string(&cache_index_path)
                        .await
                        .unwrap_or_default(),
                )
                .unwrap_or(vec![]);

                if let Some(cach_data) = cache_index
                    .iter_mut()
                    .find(|cach_ele| cach_ele.filename == root_ca_file_name)
                {
                    cach_data.filename = "".to_string();
                    // set to unix epoch
                    cach_data.timestamp = "1970-01-01 00:00:00.000000 UTC".to_string();

                    tokio::fs::write(
                        &cache_index_path,
                        serde_json::to_string_pretty(&cache_index).unwrap(),
                    )
                    .await?;
                }
            }
        }

        Ok(())
    }

    async fn fetch_all_files(&self) -> Result<(), Box<dyn std::error::Error>> {
        let _ = tokio::join!(
            self.fetch_all_tcb_json(),
            self.fetch_url_and_save(ROOT_CA_URL.to_owned()),
            self.fetch_url_and_save(ROOT_CA_URL.to_owned()),
            self.fetch_url_and_save(ROOT_CRL_URL.to_owned()),
            self.fetch_url_and_save(QE_IDENT_URL.to_owned()),
            self.fetch_url_and_save(PCK_CRL_URL.to_owned())
        );

        Ok(())
    }

    async fn fetch_url_and_save(&self, url: String) -> Result<(), Box<dyn std::error::Error>> {
        let cache_index_path = format!("{}/{CACHE_INDEX_FILE}", &self.detee_cache_dir);
        let data = reqwest::get(&url).await?.bytes().await?.to_vec();
        let mut cache_index: Vec<CacheD> = serde_json::from_str(
            &tokio::fs::read_to_string(&cache_index_path)
                .await
                .unwrap_or_default(),
        )
        .unwrap_or_else(|_| {
            fs::create_dir_all(&self.detee_cache_dir).unwrap();
            vec![]
        });

        let mut cach_index_data = CacheD {
            url: url.to_string(),
            filename: "".to_string(),
            timestamp: Utc::now().to_string(),
        };

        let file_name = UrlToFileName.get(&url).cloned().unwrap_or_else(|| {
            let if_fmspc = url.split("?fmspc=").nth(1).unwrap_or_default().to_string();
            if if_fmspc.len() == 12 && u64::from_str_radix(&if_fmspc, 16).is_ok() {
                format!("TCB_{}.json", if_fmspc)
            } else {
                format!("unknown-{}", Utc::now().timestamp())
            }
        });

        let _ = tokio::fs::File::create(format!("{}/{file_name}", &self.detee_cache_dir,))
            .await?
            .write(&data)
            .await?;

        if let Some(cach_data) = cache_index.iter_mut().find(|cach_ele| cach_ele.url == url) {
            cach_data.timestamp = Utc::now().to_string();
            cach_data.filename = file_name;
        } else {
            cach_index_data.filename = file_name;
            cache_index.push(cach_index_data);
        }

        tokio::fs::write(
            &cache_index_path,
            serde_json::to_string_pretty(&cache_index).unwrap(),
        )
        .await?;

        Ok(())
    }

    async fn fetch_all_tcb_json(&self) -> Result<(), Box<dyn std::error::Error>> {
        #[derive(Deserialize, Debug)]
        struct FmspcWithPlatform {
            fmspc: String,
        }

        let fmspc_list = reqwest::get(FMSPC_LIST_URL)
            .await?
            .json::<Vec<FmspcWithPlatform>>()
            .await?;

        let _ = futures::future::join_all(fmspc_list.iter().map(|fmspc_platform| {
            self.fetch_url_and_save(format!(
                "{TCB_INFO_PREFIX_URL}{}",
                fmspc_platform.fmspc.clone()
            ))
        }))
        .await;

        Ok(())
    }
}
