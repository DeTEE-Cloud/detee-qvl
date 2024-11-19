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

use crate::error::QvlError;

pub const ROOT_CA_URL: &str = "https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.pem";
pub const ROOT_CRL_URL: &str = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";
pub const QE_IDENT_URL: &str =
    "https://api.trustedservices.intel.com/sgx/certification/v4/qe/identity";
pub const TCB_INFO_PREFIX_URL: &str =
    "https://api.trustedservices.intel.com/sgx/certification/v4/tcb?fmspc=";

pub const PCK_CRL_URL: &str =
    "https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=processor&encoding=der";
pub const TCB_00A067110000: &str =
    "https://api.trustedservices.intel.com/sgx/certification/v4/tcb?fmspc=00A067110000";

const ROOT_CA_FILE_NAME: &str = "RootCA.pem";
const ROOT_CA_CRL_FILE_NAME: &str = "RootCACRL.der";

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

pub fn fetch_data(url: &str) -> Result<Vec<u8>, QvlError> {
    FsCACHE::default().get_by_url(url)
}
pub fn fetch_tcb_cert_chain_from_header(url: String) -> Result<Vec<u8>, QvlError> {
    FsCACHE::default().get_header_by_url(url)
}

impl FsCACHE {
    pub async fn init(&self) -> Result<(), Box<dyn std::error::Error>> {
        if Path::new(&self.cached_json_path).exists() {
            let _ = self.validate_and_update_cache().await;
        } else if !Path::new(&self.detee_cache_dir).exists()
            || !Path::new(&self.cached_json_path).exists()
        {
            tokio::fs::create_dir_all(&self.detee_cache_dir).await?;
            let _ = tokio::fs::File::create(&self.cached_json_path)
                .await?
                .write(b"[]")
                .await?;
            self.fetch_all_files().await?;
        }
        Ok(())
    }

    fn get_by_url(&self, url: &str) -> Result<Vec<u8>, QvlError> {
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
}

impl FsCACHE {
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

    async fn validate_and_update_cache(&self) -> Result<(), Box<dyn std::error::Error>> {
        let mut cache_index: Vec<CacheD> = serde_json::from_str(
            &tokio::fs::read_to_string(&self.cached_json_path)
                .await
                .unwrap_or_default(),
        )
        .unwrap_or(vec![]);

        if cache_index.len() < 4 {
            return self.fetch_all_files().await;
        }

        for cach_data in &mut cache_index {
            let last_cached = cach_data.timestamp.parse::<DateTime<Utc>>()?;
            if cach_data.filename == *ROOT_CA_FILE_NAME {
                self.validate_crl(cach_data, ROOT_CA_CRL_FILE_NAME.to_string())
                    .await?;
            }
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
            }
        }

        tokio::fs::write(
            &self.cached_json_path,
            serde_json::to_string_pretty(&cache_index).unwrap(),
        )
        .await?;

        Ok(())
    }

    async fn validate_crl(
        &self,
        cach_data: &mut CacheD,
        crl_file_name: String,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let crl_data = tokio::fs::read(format!("{}/{}", &self.detee_cache_dir, crl_file_name))
            .await
            .unwrap_or_default();
        let crl = x509_parser::parse_x509_crl(&crl_data)?.1;

        let root_ca_data =
            tokio::fs::read(format!("{}/{}", &self.detee_cache_dir, cach_data.filename))
                .await
                .unwrap_or_default();

        let root_ca_pem = x509_parser::pem::parse_x509_pem(&root_ca_data)?.1;
        let root_ca_cert = root_ca_pem.parse_x509()?;

        let root_ca_cert_serial = root_ca_cert.serial.clone();

        for revoked in crl.iter_revoked_certificates() {
            if revoked.user_certificate == root_ca_cert_serial {
                tokio::fs::remove_file(format!("{}/{}", &self.detee_cache_dir, cach_data.filename))
                    .await?;
                cach_data.filename = "".to_string();
                // set to unix epoch
                cach_data.timestamp = "1970-01-01 00:00:00.000000 UTC".to_string();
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
        let data = reqwest::get(&url).await?.bytes().await?.to_vec();
        let mut cache_index: Vec<CacheD> = serde_json::from_str(
            &tokio::fs::read_to_string(&self.cached_json_path)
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
            fmspc: None,
        };

        let file_name = UrlToFileName.get(&url).cloned().unwrap_or_else(|| {
            let fmspc = url.split("?fmspc=").nth(1).unwrap_or_default().to_string();
            if fmspc.len() == 12 && u64::from_str_radix(&fmspc, 16).is_ok() {
                cach_index_data.fmspc = Some(fmspc.clone());
                format!("TCB_{}.json", fmspc)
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
            &self.cached_json_path,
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

        let fmspc_list =
            reqwest::get("https://api.trustedservices.intel.com/sgx/certification/v4/fmspcs")
                .await?
                .json::<Vec<FmspcWithPlatform>>()
                .await?;

        dbg!(fmspc_list.len());

        /* TODO: fix this concurrency issue
                future not working as expected
        */

        let mut futs = vec![];

        fmspc_list.iter().for_each(|fmspc_platform| {
            futs.push(self.fetch_url_and_save(format!(
                "{TCB_INFO_PREFIX_URL}{}",
                fmspc_platform.fmspc.clone()
            )));
        });

        for fut in futs {
            fut.await?;
        }

        Ok(())
    }
}
