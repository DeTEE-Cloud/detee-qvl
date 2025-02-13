use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    fs::{self, File},
    io::Write,
    path::Path,
};
use tokio::io::AsyncWriteExt;
use tokio::sync::Mutex;
use twox_hash::XxHash64;
use ureq;

use crate::error::QvlError;

const DETEE_DIR_ENV_NAME: &str = "DETEE_DIR";

pub const ROOT_CA_URL: &str = "https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.pem";
pub const ROOT_CA_DER_URL: &str =
    "https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.cer";
pub const ROOT_CRL_URL: &str = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";
pub const QE_IDENT_URL: &str =
    "https://api.trustedservices.intel.com/sgx/certification/v4/qe/identity";
pub const TCB_INFO_PREFIX_URL: &str =
    // "https://api.trustedservices.intel.com/sgx/certification/v4/tcb?fmspc=";
    "https://api.trustedservices.intel.com/sgx/certification/v3/tcb?fmspc=";

pub const PCK_CRL_URL: &str =
    "https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=processor&encoding=der";

const FMSPC_LIST_URL: &str = "https://api.trustedservices.intel.com/sgx/certification/v4/fmspcs";

const CACHE_INDEX_FILE: &str = "cached.json";
const CACHE_DIR: &str = "cache";

#[derive(Serialize, Deserialize, Default, Debug, Clone)]
struct CacheD {
    url: String,
    filename: String,
    timestamp: String,
    tcb_cert_chain_encoded: Option<String>,
}

pub struct FsCACHE {
    detee_cache_dir: String,
    cache_index: RefCell<Vec<CacheD>>,
    // TODO: try to remove Mutex
    cache_index_async: Mutex<Vec<CacheD>>,
}

impl Default for FsCACHE {
    fn default() -> Self {
        let home = home::home_dir().unwrap().to_string_lossy().into_owned();
        let detee_dir = std::env::var(DETEE_DIR_ENV_NAME).unwrap_or(format!("{home}/.detee"));
        let detee_cache_dir = format!("{detee_dir}/{CACHE_DIR}");

        let cache_index_path = format!("{detee_cache_dir}/{CACHE_INDEX_FILE}");

        if !Path::new(&cache_index_path).exists() {
            log::info!("cache dir not found, creating cache dir");
            let _ = fs::create_dir_all(&detee_cache_dir);
        }
        let cache_index_data = serde_json::from_str::<Vec<CacheD>>(
            &fs::read_to_string(cache_index_path).unwrap_or_default(),
        )
        .unwrap_or_else(|_| vec![]);

        let cache_index = RefCell::new(cache_index_data.clone());
        let cache_index_async = Mutex::new(cache_index_data);

        Self {
            detee_cache_dir,
            cache_index,
            cache_index_async,
        }
    }
}

impl FsCACHE {
    async fn write_to_disk(&self) -> Result<(), Box<dyn std::error::Error>> {
        let cache_index_path = format!("{}/{CACHE_INDEX_FILE}", &self.detee_cache_dir);
        let cache_index = self.cache_index_async.lock().await.clone();
        log::info!("writing to disk");
        tokio::fs::write(
            &cache_index_path,
            serde_json::to_string_pretty(&cache_index).unwrap_or_default(),
        )
        .await?;
        Ok(())
    }

    fn write_to_disk_sync(&self) -> Result<(), Box<dyn std::error::Error>> {
        let cache_index_path = format!("{}/{CACHE_INDEX_FILE}", &self.detee_cache_dir);
        let cache_index = self.cache_index.borrow().clone();
        log::info!("writing to disk");
        std::fs::write(
            &cache_index_path,
            serde_json::to_string_pretty(&cache_index).unwrap_or_default(),
        )?;
        Ok(())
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
        if self.cache_index_async.lock().await.len() > 4 {
            let _ = self.validate_and_update_cache().await;
        } else {
            self.fetch_all_files().await?;
        }

        self.write_to_disk().await
    }

    fn get_by_url(&self, url: &str) -> Result<Vec<u8>, QvlError> {
        match fs::read(format!(
            "{}/{}",
            &self.detee_cache_dir,
            url_into_filename(url)
        )) {
            Ok(data) => Ok(data),
            _ => self.cache_miss(url),
        }
    }

    fn cache_miss(&self, url: &str) -> Result<Vec<u8>, QvlError> {
        log::info!("cache miss for url: {}", url);
        let file_name = url_into_filename(url);
        let mut cache_index = self.cache_index.borrow_mut();

        let cach_data_index = cache_index
            .iter()
            .position(|cach_ele| cach_ele.url == url)
            .unwrap_or_else(|| {
                log::info!("creating new cache entry for url: {}", url);
                let new_cache_entry = CacheD {
                    url: url.to_string(),
                    filename: file_name.clone(),
                    timestamp: Utc::now().to_string(),
                    tcb_cert_chain_encoded: None,
                };

                cache_index.push(new_cache_entry);
                cache_index.len() - 1
            });

        log::debug!(" cache index: {:?}", cache_index[cach_data_index]);

        let data = self.fetch_and_write_data_sync(&mut cache_index[cach_data_index])?;

        drop(cache_index);
        let _foo = self.write_to_disk_sync();

        Ok(data)
    }

    fn fetch_and_write_data_sync(&self, cache_data: &mut CacheD) -> Result<Vec<u8>, QvlError> {
        let url = cache_data.url.as_str();
        let mut res = ureq::get(url).call().map_err(|e| {
            log::error!("error while fetching data by url: {url} - {e}");
            QvlError::Ureq(format!("fetching data by url: {url} - {e}"))
        })?;

        let data = res.body_mut().read_to_vec().map_err(|e| {
            log::error!("error while reading response body to vec: {url} - {e}");
            QvlError::Ureq(format!("reading response body to vec: {e}"))
        })?;

        let cert_chain_header = res
            .headers()
            .get("tcb-info-issuer-chain")
            .or_else(|| res.headers().get("SGX-TCB-Info-Issuer-Chain"))
            .map(|chain| chain.to_str().unwrap_or_default().to_string());

        cache_data.tcb_cert_chain_encoded = cert_chain_header;

        let file_name = url_into_filename(url);

        let _ = File::create(format!("{}/{file_name}", &self.detee_cache_dir))
            .map_err(|e| {
                log::error!("error while creating file : {file_name} - {e}");
                QvlError::IoError(format!("createing file : {file_name} - {e}"))
            })?
            .write(&data)
            .map_err(|e| {
                log::error!("error while writing to file: {file_name} - {e}");
                QvlError::IoError(format!("writing to file: {file_name} - {e}"))
            })?;

        Ok(data)
    }

    fn get_header_by_url(&self, url: String) -> Result<Vec<u8>, QvlError> {
        let mut cache_index = self.cache_index.borrow_mut();

        let file_name = url_into_filename(&url);

        let tcb_cert_chain = cache_index
            .iter()
            .find(|ele| ele.url == url)
            .map(|e| e.tcb_cert_chain_encoded.clone())
            .unwrap_or_else(|| {
                log::info!("cache miss creating new cache entry for url: {}", url);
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
            .ok_or_else(|| {
                log::error!("couldn't find tcb cert chain in http header for url: {url}");
                QvlError::Ureq("couldn't find tcb cert chain".to_string())
            })?
            .as_bytes()
            .to_vec();

        drop(cache_index);

        let _foo = self.write_to_disk_sync();

        Ok(tcb_cert_chain)
    }
}

impl FsCACHE {
    async fn validate_and_update_cache(&self) -> Result<(), Box<dyn std::error::Error>> {
        let mut cache_index = self.cache_index_async.lock().await;

        log::info!("validate and update caches");

        let (mut expired_caches, root_ca_cache_data) = cache_index.iter_mut().fold(
            (Vec::new(), None),
            |(mut expired, mut root_ca), cache_data| {
                let last_cached = cache_data
                    .timestamp
                    .parse::<DateTime<Utc>>()
                    .unwrap_or_default();
                if Utc::now().signed_duration_since(last_cached) > Duration::days(1) {
                    expired.push(cache_data);
                } else if cache_data.url == *ROOT_CA_URL {
                    root_ca = Some(cache_data);
                }
                (expired, root_ca)
            },
        );

        log::info!("found {} expired caches", expired_caches.len());

        futures::future::try_join_all(
            expired_caches
                .iter_mut()
                .map(|cache_data| self.fetch_and_write_data(cache_data)),
        )
        .await?;

        // maybe we can delete cached.json so init will fetch all files
        let root_ca_cache_data = root_ca_cache_data.ok_or("cant find root ca in cache data")?;

        let mut crl = expired_caches
            .into_iter()
            .filter(|cache_data| cache_data.url == *ROOT_CRL_URL)
            .collect::<Vec<&mut CacheD>>();
        if !crl.is_empty() {
            self.validate_crl(crl[0], root_ca_cache_data).await?;
        }

        Ok(())
    }

    async fn fetch_and_write_data(
        &self,
        cache_data: &mut CacheD,
    ) -> Result<(), Box<dyn std::error::Error>> {
        log::info!("fetching data for url: {}", cache_data.url);
        let web_res = reqwest::get(&cache_data.url).await?;
        let headers = web_res.headers().clone();
        let data = web_res.bytes().await?.to_vec();

        cache_data.tcb_cert_chain_encoded = headers
            .get("tcb-info-issuer-chain")
            .map(|chain| chain.to_str().unwrap_or_default().to_string());

        let file_name = url_into_filename(&cache_data.url);

        let _ = tokio::fs::File::create(format!("{}/{}", &self.detee_cache_dir, file_name))
            .await?
            .write(&data)
            .await?;

        cache_data.timestamp = Utc::now().to_string();
        cache_data.filename = file_name;
        Ok(())
    }

    async fn validate_crl(
        &self,
        crl_cache_data: &mut CacheD,
        root_ca_cache_data: &mut CacheD,
    ) -> Result<(), Box<dyn std::error::Error>> {
        log::info!("validating crl");
        let crl_data = tokio::fs::read(format!(
            "{}/{}",
            &self.detee_cache_dir,
            url_into_filename(&crl_cache_data.url)
        ))
        .await?;

        let crl = x509_parser::parse_x509_crl(&crl_data)?.1;

        let root_ca_path = format!(
            "{}/{}",
            &self.detee_cache_dir,
            url_into_filename(&root_ca_cache_data.url)
        );
        let root_ca_data = tokio::fs::read(&root_ca_path).await?;

        let root_ca_pem = x509_parser::pem::parse_x509_pem(&root_ca_data)?.1;
        let root_ca_cert = root_ca_pem.parse_x509()?;

        let root_ca_cert_serial = root_ca_cert.serial.clone();

        for revoked in crl.iter_revoked_certificates() {
            if revoked.user_certificate == root_ca_cert_serial {
                tokio::fs::remove_file(&root_ca_path).await?;
                root_ca_cache_data.filename = "".to_string();
                // set to unix epoch
                root_ca_cache_data.timestamp = "1970-01-01 00:00:00.000000 UTC".to_string();
            }
        }

        Ok(())
    }

    async fn fetch_all_files(&self) -> Result<(), Box<dyn std::error::Error>> {
        log::info!("fetching all files from the internet");
        let tcb_json_fetch_urls = self.fetch_all_tcb_json_url().await?;
        let mut fetch_urls = vec![
            ROOT_CA_URL.to_owned(),
            ROOT_CRL_URL.to_owned(),
            QE_IDENT_URL.to_owned(),
            PCK_CRL_URL.to_owned(),
        ];
        fetch_urls.extend(tcb_json_fetch_urls);

        let mut cache_index_new = fetch_urls
            .iter()
            .map(|url| CacheD {
                url: url.to_string(),
                filename: "".to_string(),
                timestamp: "".to_string(),
                tcb_cert_chain_encoded: None,
            })
            .collect::<Vec<CacheD>>();

        let mut fetch_futs = vec![];

        cache_index_new.iter_mut().for_each(|cache_data| {
            fetch_futs.push(self.fetch_and_write_data(cache_data));
        });

        futures::future::try_join_all(fetch_futs).await?;
        *self.cache_index_async.lock().await = cache_index_new;

        Ok(())
    }

    async fn fetch_all_tcb_json_url(&self) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        log::info!("fetching FMSPC list");
        #[derive(Deserialize, Debug)]
        struct FmspcWithPlatform {
            fmspc: String,
        }

        Ok(reqwest::get(FMSPC_LIST_URL)
            .await?
            .json::<Vec<FmspcWithPlatform>>()
            .await?
            .iter()
            .map(|fmspc_platform| format!("{TCB_INFO_PREFIX_URL}{}", fmspc_platform.fmspc.clone()))
            .collect::<Vec<String>>())
    }
}

fn url_into_filename(url: &str) -> String {
    XxHash64::oneshot(0, url.as_bytes()).to_string()
}
