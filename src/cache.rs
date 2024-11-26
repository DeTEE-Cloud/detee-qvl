use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::Write,
    path::Path,
};
use tokio::io::AsyncWriteExt;
use twox_hash::XxHash64;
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

const CACHE_INDEX_FILE: &str = "cached.json";
const CACHE_DIR: &str = "cache";

#[derive(Serialize, Deserialize, Default, Debug, Clone)]
struct CacheD {
    url: String,
    filename: String,
    timestamp: String,
    tcb_cert_chain_encoded: Option<String>,
}

// TODO: integrate proper logging on every action

pub struct FsCACHE {
    // TODO: keep index in memory
    detee_cache_dir: String,
    // cache_index: Vec<CacheD>,
}

impl Default for FsCACHE {
    fn default() -> Self {
        // TODO: load index into memory
        let home = home::home_dir().unwrap().to_string_lossy().into_owned();
        let detee_dir = std::env::var("DETEE_DIR").unwrap_or(format!("{home}/.detee"));
        Self {
            detee_cache_dir: format!("{detee_dir}/{CACHE_DIR}"),
        }
    }
}
/* TODO: write index to disk while dropping FsCACHE
impl Drop for FsCACHE {
    fn drop(&mut self) {
        // write index to disk
    }
}
*/

pub fn fetch_data(url: &str) -> Result<Vec<u8>, QvlError> {
    FsCACHE::default().get_by_url(url)
}
pub fn fetch_tcb_cert_chain_from_header(url: String) -> Result<Vec<u8>, QvlError> {
    FsCACHE::default().get_header_by_url(url)
}

impl FsCACHE {
    pub async fn init(&self) -> Result<(), Box<dyn std::error::Error>> {
        let cache_index_path = format!("{}/{CACHE_INDEX_FILE}", &self.detee_cache_dir);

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

        Ok(())
    }

    fn get_by_url(&self, url: &str) -> Result<Vec<u8>, QvlError> {
        match fs::read(format!(
            "{}/{}",
            &self.detee_cache_dir,
            url_into_cache_filename_hash(url)
        )) {
            Ok(data) => Ok(data),
            _ => self.cache_miss(url),
        }
    }

    fn cache_miss(&self, url: &str) -> Result<Vec<u8>, QvlError> {
        let cache_index_path = format!("{}/{CACHE_INDEX_FILE}", &self.detee_cache_dir);
        let cache_json_str = fs::read_to_string(&cache_index_path).unwrap_or_default();
        let mut cache_index: Vec<CacheD> =
            serde_json::from_str(&cache_json_str).unwrap_or_else(|_| {
                fs::create_dir_all(&self.detee_cache_dir).unwrap();
                vec![]
            });

        let file_name = url_into_cache_filename_hash(url);

        let cach_data_index = cache_index
            .iter()
            .position(|cach_ele| cach_ele.url == url)
            .unwrap_or_else(|| {
                let new_cache_entry = CacheD {
                    url: url.to_string(),
                    filename: file_name.clone(),
                    timestamp: Utc::now().to_string(),
                    tcb_cert_chain_encoded: None,
                };

                cache_index.push(new_cache_entry);
                cache_index.len() - 1
            });

        self.fetch_and_write_data_sync(&mut cache_index[cach_data_index])?;

        fs::write(
            &cache_index_path,
            serde_json::to_string_pretty(&cache_index).unwrap(),
        )
        .map_err(|e| {
            QvlError::IoError(format!("writing index to disk: {CACHE_INDEX_FILE} - {e}"))
        })?;

        fs::read(format!("{}/{file_name}", &self.detee_cache_dir))
            .map_err(|e| QvlError::IoError(format!("reading file : {file_name} - {e}")))
    }

    fn fetch_and_write_data_sync(&self, cache_data: &mut CacheD) -> Result<(), QvlError> {
        let url = cache_data.url.as_str();
        let mut res = ureq::get(url)
            .call()
            .map_err(|e| QvlError::Ureq(format!("fetching data by url: {url} - {e}")))?;

        let data = res
            .body_mut()
            .read_to_vec()
            .map_err(|e| QvlError::Ureq(format!("reading response body to vec: {e}")))?;

        let cert_chain_header = res
            .headers()
            .get("tcb-info-issuer-chain")
            .map(|chain| chain.to_str().unwrap_or_default().to_string());

        cache_data.tcb_cert_chain_encoded = cert_chain_header;

        let file_name = url_into_cache_filename_hash(url);

        let _ = File::create(format!("{}/{file_name}", &self.detee_cache_dir))
            .map_err(|e| QvlError::IoError(format!("createing file : {file_name} - {e}")))?
            .write(&data)
            .map_err(|e| QvlError::IoError(format!("writing to file: {file_name} - {e}")))?;

        Ok(())
    }
}

impl FsCACHE {
    fn get_header_by_url(&self, url: String) -> Result<Vec<u8>, QvlError> {
        let cache_index_path = format!("{}/{CACHE_INDEX_FILE}", &self.detee_cache_dir);
        let cache_json_str = fs::read_to_string(&cache_index_path).unwrap_or_default();
        let mut cache_index: Vec<CacheD> =
            serde_json::from_str(&cache_json_str).unwrap_or_else(|_| {
                fs::create_dir_all(&self.detee_cache_dir).unwrap();
                vec![]
            });

        let file_name = url_into_cache_filename_hash(&url);

        let tcb_cert_chain = cache_index
            .iter()
            .find(|ele| ele.url == url)
            .map(|e| e.clone().tcb_cert_chain_encoded)
            .unwrap_or_else(|| {
                // cache miss, so create new cache entry
                let mut new_cache_entry = CacheD {
                    url: url.to_string(),
                    filename: file_name.clone(),
                    timestamp: Utc::now().to_string(),
                    tcb_cert_chain_encoded: None,
                };

                let _ = self.fetch_and_write_data_sync(&mut new_cache_entry);
                cache_index.push(new_cache_entry.clone());
                new_cache_entry.tcb_cert_chain_encoded
            })
            // TODO: handle error
            .unwrap()
            .as_bytes()
            .to_vec();

        // write index to disk
        fs::write(
            &cache_index_path,
            serde_json::to_string_pretty(&cache_index).unwrap(),
        )
        // TODO: handle error
        .unwrap();

        Ok(tcb_cert_chain)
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
                self.fetch_and_write_data(cach_data).await?;
                // TODO: fix file name to hash
                // if cach_data.filename == *ROOT_CA_CRL_FILE_NAME {
                //     self.validate_crl(cach_data, ROOT_CA_FILE_NAME.to_string())
                //         .await?;
                // }
            }
        }

        tokio::fs::write(
            &cache_index_path,
            serde_json::to_string_pretty(&cache_index).unwrap(),
        )
        .await?;

        Ok(())
    }

    async fn fetch_and_write_data(
        &self,
        cache_data: &mut CacheD,
    ) -> Result<(), Box<dyn std::error::Error>> {
        println!("updating cache for {}", cache_data.url);
        let web_res = reqwest::get(&cache_data.url).await?;
        let headers = web_res.headers().clone();
        let data = web_res.bytes().await?.to_vec();

        cache_data.tcb_cert_chain_encoded = headers
            .get("tcb-info-issuer-chain")
            .map(|chain| chain.to_str().unwrap_or_default().to_string());

        let _ = tokio::fs::File::create(format!(
            "{}/{}",
            &self.detee_cache_dir,
            url_into_cache_filename_hash(&cache_data.url)
        ))
        .await?
        .write(&data)
        .await?;

        cache_data.timestamp = Utc::now().to_string();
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
        // TODO: fix async write to index json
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
        let mut cache_index: Vec<CacheD> = serde_json::from_str(
            &tokio::fs::read_to_string(&cache_index_path)
                .await
                .unwrap_or_default(),
        )
        .unwrap_or_else(|_| {
            fs::create_dir_all(&self.detee_cache_dir).unwrap();
            vec![]
        });

        let cach_data_index = cache_index
            .iter()
            .position(|cach_ele| cach_ele.url == url)
            .unwrap_or_else(|| {
                let new_cache_entry = CacheD {
                    url: url.to_string(),
                    filename: url_into_cache_filename_hash(&url),
                    timestamp: Utc::now().to_string(),
                    tcb_cert_chain_encoded: None,
                };
                cache_index.push(new_cache_entry);
                cache_index.len() - 1
            });

        self.fetch_and_write_data(&mut cache_index[cach_data_index])
            .await?;

        // TODO: write it when dropping FsCACHE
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

fn url_into_cache_filename_hash(url: &str) -> String {
    XxHash64::oneshot(0, url.as_bytes()).to_string()
}
