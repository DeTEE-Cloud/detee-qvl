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
        database.insert(ROOT_CRL_URL.to_string(), "RootCACRL.pem".to_string());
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
    /* TODO:
            async initillize
            get_by_url(url) - data
    */

    pub async fn init(&self) -> Result<(), Box<dyn std::error::Error>> {
        // let home = home::home_dir().unwrap().to_string_lossy().into_owned();
        // let detee_dir = std::env::var("DETEE_DIR").unwrap_or(format!("{home}/.detee"));
        // let detee_cache_dir = format!("{detee_dir}/{CACHE_DIR}");
        // let cached_json_path = format!("{detee_cache_dir}/{CACHE_INDEX_FILE}");
        if Path::new(&self.cached_json_path).exists() {
            println!("cache updating");
            // update_and_validate_cache(cached_json_path).await?;

            // TODO: fix if json is 0 bytes
        } else if !Path::new(&self.detee_cache_dir).exists()
            || !Path::new(&self.cached_json_path).exists()
        {
            println!("creating cache");
            // mkdir -p detee_cache_dir
            // touch cached.json
            // fetch all the files
            fs::create_dir_all(&self.detee_cache_dir)?;
            if File::create(&self.cached_json_path)?.metadata()?.len() == 0 {
                // File::create(&cached_json_path)?.write(b"[]")?;
            }
            // TODO:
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
                // TODO: room for manage more exceptions
                let if_fmspc = url
                    .split("/")
                    .last()
                    .and_then(|part| part.split("?fmspc=").last())
                    .unwrap_or(&format!("unknown-{}", Utc::now().timestamp()))
                    .to_string();

                if if_fmspc.len() == 12 {
                    cach_index_data.fmspc = Some(if_fmspc.clone());
                    format!("TCB_{}.json", if_fmspc)
                } else {
                    if_fmspc
                }
            });

            let _ = File::create(format!("{}/{file_name}", &self.detee_cache_dir))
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

    // fn skip_cache(&self, url: &str) {
    //     todo!()
    // }
}

pub fn fetch_data(url: &str) -> Result<Vec<u8>, QvlError> {
    FsCACHE::default().get_by_url(url)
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

async fn _update_and_validate_cache(
    _cached_json_path: String,
) -> Result<(), Box<dyn std::error::Error>> {
    todo!()
}

fn _loadinitcache(_url: &str, _path: &str) -> Result<(), Box<dyn std::error::Error>> {
    todo!()
}

/*
lazy_static! {
    static ref CACHE: CacheType = {
        // let _ = loadprecache(QE_IDENT_URL, "assets/qe_identity.json", &cache);
        // let _ = loadprecache(ROOT_CA_URL, "assets/RootCA.pem", &cache);
        // let _ = loadprecache(ROOT_CRL_URL, "assets/RootCACRL.pem", &cache);
        // let _ = loadprecache(PCK_CRL_URL,"assets/ProcessorCACRL.der", &cache);
        // let _ = loadprecache(TCB_00A067110000,"assets/TCB_00A067110000.json", &cache);
        // TODO: if data in the disk is old, fetch new and update json
        initialize_cache()
    };
    // static ref HEADER_CACHE: HeaderCacheType = {
        /*
         * TODO: fetch all fmtpc urls and cache them
         *  https://api.trustedservices.intel.com/sgx/certification/v4/fmspcs
         */

    //     let cache = Mutex::new(HashMap::new());
    //     let _ = loadprecache_with_header(TCB_00A067110000, "", &cache);
    //     cache
    // };
}
 */

// [
//   {
//       "url": string,
//       "filename": "assets/qe_identity.json",
//       "timestamp": "2021-09-01T00:00:00Z",
//   }
//   ....
// ]

// type URL = String;
// type CachedMap = HashMap<URL, CacheD>;

/*
pub fn initialize_cache() -> CacheType {
    let cache = Mutex::new(HashMap::new());

    // let detee_dir = std::env::var("DETEE_DIR").unwrap_or("~/.detee".to_string());
    // let detee_cache = format!("{}/cache", detee_dir);

    // let _ = fs::create_dir_all(detee_cache);
    // let cached_file = File::create("assets/cached.json").unwrap();
    // let _cached_json: CachedMap = serde_json::from_reader(cached_file).unwrap_or_default();

    // let _ = loadprecache(QE_IDENT_URL, "assets/qe_identity.json", &cache);
    // let _ = loadprecache(ROOT_CA_URL, "assets/RootCA.pem", &cache);
    // let _ = loadprecache(ROOT_CRL_URL, "assets/RootCACRL.pem", &cache);
    // // TODO: load all fmspc tcb json
    // let _ = loadprecache(PCK_CRL_URL, "assets/ProcessorCACRL.der", &cache);

    cache
}
 */

// fn loadprecache(
//     url: &str,
//     path: &str,
//     cache: &CacheType,
// ) -> Result<(), Box<dyn std::error::Error>> {
//     let data = std::fs::read(path).unwrap_or_else(|_| {
//         reqwest::blocking::get(url)
//             .unwrap()
//             .bytes()
//             .unwrap()
//             .to_vec()
//     });

//     let updated_at = std::fs::read_to_string("assets/updated_at.txt")
//         .unwrap_or_else(|_| Utc::now().to_string())
//         .parse()?;

//     cache
//         .lock()
//         .unwrap()
//         .insert(url.to_string(), (data, updated_at, None));
//     Ok(())
// }

/*
pub fn fetch_data_with_cache(url: &str) -> Result<Vec<u8>, QvlError> {
    let cache = CACHE.lock().unwrap();
    if let Some((cached_data, timestamp, _)) = cache.get(url) {
        if Utc::now().signed_duration_since(*timestamp) < Duration::days(1) {
            return Ok(cached_data.clone());
        }
    }
    drop(cache);

    fetch_and_cache(url, &CACHE)?;
    let cache = CACHE.lock().unwrap();
    let (cached_data, _, _) = cache.get(url).unwrap();
    Ok(cached_data.clone())
}


fn fetch_and_cache(url: &str, cache: &CacheType) -> Result<(), QvlError> {
    println!("fetching :{}", &url);
    let data = reqwest::blocking::get(url)?.bytes()?.to_vec();
    cache
        .lock()
        .unwrap()
        .insert(url.to_string(), (data, Utc::now(), None));
    Ok(())
}

pub fn fetch_data_with_headers(url: &str) -> Result<(Vec<u8>, HeaderMap), QvlError> {
    let cache = CACHE.lock().unwrap();
    if let Some((cached_data, timestamp, Some(cached_headers))) = cache.get(url) {
        if Utc::now().signed_duration_since(*timestamp) < Duration::days(1) {
            return Ok((cached_data.clone(), cached_headers.clone()));
        }
    }
    drop(cache);

    println!("fetching with header :{}", &url);

    let response = reqwest::blocking::get(url)?;
    let headers = response.headers().clone();
    let data = response.bytes()?.to_vec();

    CACHE.lock().unwrap().insert(
        url.to_string(),
        (data.clone(), Utc::now(), Some(headers.clone())),
    );

    Ok((data, headers))
}

 */

// fn loadprecache_with_header(
//     url: &str,
//     path: &str,
//     cache: &CacheType,
// ) -> Result<(), Box<dyn std::error::Error>> {
//     let data = std::fs::read(path).unwrap_or_else(|_| {
//          TODO: warn user about missing file
//         reqwest::blocking::get(url)
//             .unwrap()
//             .bytes()
//             .unwrap()
//             .to_vec()
//     });

//     let updated_at = std::fs::read_to_string("assets/updated_at.txt")
//         .unwrap_or_else(|_| Utc::now().to_string())
//         .parse()?;

//     cache
//         .lock()
//         .unwrap()
//         // TODO: load header
//         .insert(url.to_string(), (data, updated_at, None));
//     Ok(())
// }

/*
fn get_fmspc_list_from_api() -> Vec<String> {
    let fmspc_list =
        reqwest::blocking::get("https://api.trustedservices.intel.com/sgx/certification/v4/tcb")
            .unwrap()
            .json::<Vec<String>>()
            .unwrap();
    fmspc_list
}
*/

const _FMSPC_LIST: [&str; 43] = [
    "00A06D080000",
    "10A06D070000",
    "70A06D070000",
    "00906EA50000",
    "20606C040000",
    "50806F000000",
    "00A067110000",
    "00606C040000",
    "00706E470000",
    "00806EA60000",
    "00706A800000",
    "00706A100000",
    "F0806F000000",
    "00806EB70000",
    "00906EC50000",
    "90806F000000",
    "10A06F010000",
    "00906EC10000",
    "B0C06F000000",
    "20A06F000000",
    "00906ED50000",
    "40A06F000000",
    "60A06F000000",
    "D0806F000000",
    "00A065510000",
    "10A06D080000",
    "30606A000000",
    "20806EB70000",
    "00906EA10000",
    "30806F040000",
    "C0806F000000",
    "30A06D050000",
    "60C06F000000",
    "20A06D080000",
    "10A06D000000",
    "00806F050000",
    "60A06D070000",
    "20906EC10000",
    "90C06F000000",
    "80C06F000000",
    "00806F000000",
    "00906EB10000",
    "00606A000000",
];
