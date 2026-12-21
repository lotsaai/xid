//! Trusted remote key selection and ML-DSA-65 compact JWS verification.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, Verifier, VerifyingKey};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::Mutex;

pub(crate) const ALGORITHM: &str = "ML-DSA-65";
const TTL: Duration = Duration::from_secs(3600);
const MISS_INTERVAL: Duration = Duration::from_secs(5);
const MAX_JWKS_SIZE: usize = 1 << 20;

type PublicKey = VerifyingKey<MlDsa65>;
type Result<T> = std::result::Result<T, String>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtectedHeader {
    alg: String,
    typ: String,
    kid: String,
}

#[derive(Deserialize)]
struct RawJwk {
    kid: Option<String>,
    alg: Option<String>,
    kty: Option<String>,
    #[serde(rename = "pub")]
    public: Option<String>,
    #[serde(flatten)]
    parameters: HashMap<String, Value>,
}

#[derive(Deserialize)]
struct JwksResponse {
    keys: Vec<RawJwk>,
}

#[derive(Default)]
struct Cache {
    keys: HashMap<String, Arc<PublicKey>>,
    fetched: Option<Instant>,
    miss_refresh: Option<Instant>,
}

pub struct JwksCache {
    uri: String,
    http: reqwest::Client,
    cache: Mutex<Cache>,
}

impl JwksCache {
    pub fn new(issuer: &str, http: reqwest::Client) -> Self {
        Self::from_uri(&format!("{}/jwks", issuer.trim_end_matches('/')), http)
    }

    pub(crate) fn from_uri(uri: &str, http: reqwest::Client) -> Self {
        Self {
            uri: uri.to_owned(),
            http,
            cache: Mutex::new(Cache::default()),
        }
    }

    async fn get_key(&self, kid: &str) -> Result<Arc<PublicKey>> {
        let mut cache = self.cache.lock().await;
        let stale = cache.fetched.is_none_or(|fetched| fetched.elapsed() >= TTL);
        if !stale {
            if let Some(key) = cache.keys.get(kid) {
                return Ok(Arc::clone(key));
            }
            if cache
                .miss_refresh
                .is_some_and(|miss| miss.elapsed() < MISS_INTERVAL)
            {
                return Err("Unknown signing key".into());
            }
            cache.miss_refresh = Some(Instant::now());
        }
        cache.keys = self.fetch().await?;
        cache.fetched = Some(Instant::now());
        cache.keys.get(kid).cloned().ok_or_else(|| {
            cache.miss_refresh = Some(Instant::now());
            "Unknown signing key".into()
        })
    }

    async fn fetch(&self) -> Result<HashMap<String, Arc<PublicKey>>> {
        let url = reqwest::Url::parse(&self.uri).map_err(|err| err.to_string())?;
        let test_loopback = cfg!(test)
            && url.scheme() == "http"
            && matches!(url.host_str(), Some("127.0.0.1" | "[::1]"));
        if (!test_loopback && url.scheme() != "https")
            || url.host().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err("JWKS requires a trusted HTTPS endpoint".into());
        }
        let mut response = self
            .http
            .get(url.clone())
            .send()
            .await
            .map_err(|err| err.to_string())?;
        if response.url() != &url || !response.status().is_success() {
            return Err("Trusted JWKS endpoint did not return success".into());
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|err| err.to_string())? {
            if body.len() + chunk.len() > MAX_JWKS_SIZE {
                return Err("JWKS exceeds size limit".into());
            }
            body.extend_from_slice(&chunk);
        }
        parse_keys(&body)
    }

    pub(crate) async fn verify(&self, token: &str, allowed_types: &[&str]) -> Result<Vec<u8>> {
        let (input, encoded_signature) = token.rsplit_once('.').ok_or("Invalid compact JWT")?;
        let (encoded_header, encoded_payload) =
            input.split_once('.').ok_or("Invalid compact JWT")?;
        let header: ProtectedHeader = serde_json::from_slice(&decode_segment(encoded_header)?)
            .map_err(|_| "Invalid JWT header")?;
        if header.alg != ALGORITHM
            || !allowed_types.contains(&header.typ.as_str())
            || header.kid.trim().is_empty()
        {
            return Err("Invalid ML-DSA-65 JWT header".into());
        }
        let payload = decode_segment(encoded_payload)?;
        let raw_signature = decode_segment(encoded_signature)?;
        let signature = Signature::<MlDsa65>::try_from(raw_signature.as_slice())
            .map_err(|_| "Invalid ML-DSA-65 signature encoding")?;
        self.get_key(&header.kid)
            .await?
            .verify(input.as_bytes(), &signature)
            .map_err(|_| "ML-DSA-65 signature verification failed")?;
        Ok(payload)
    }
}

fn decode_segment(value: &str) -> Result<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| "Invalid base64url segment")?;
    if value.is_empty() || URL_SAFE_NO_PAD.encode(&bytes) != value {
        return Err("Noncanonical base64url segment".into());
    }
    Ok(bytes)
}

fn parse_keys(body: &[u8]) -> Result<HashMap<String, Arc<PublicKey>>> {
    let doc: JwksResponse = serde_json::from_slice(body).map_err(|_| "Malformed JWKS")?;
    let mut seen = HashSet::new();
    let mut keys = HashMap::new();
    for raw in doc.keys {
        let Some(kid) = raw.kid.filter(|kid| !kid.trim().is_empty()) else {
            continue;
        };
        if !seen.insert(kid.clone()) {
            return Err("Duplicate JWKS key identifier".into());
        }
        if raw.kty.as_deref() != Some("AKP")
            || raw.alg.as_deref() != Some(ALGORITHM)
            || raw.parameters.contains_key("priv")
            || raw.parameters.contains_key("d")
            || raw
                .parameters
                .get("use")
                .is_some_and(|use_| use_.as_str() != Some("sig"))
            || raw.parameters.get("key_ops").is_some_and(|ops| {
                ops.as_array()
                    .is_none_or(|ops| ops.len() != 1 || ops[0].as_str() != Some("verify"))
            })
        {
            continue;
        }
        let Some(public) = raw.public.as_deref() else {
            continue;
        };
        let Ok(bytes) = decode_segment(public) else {
            continue;
        };
        let Ok(encoded) = EncodedVerifyingKey::<MlDsa65>::try_from(bytes.as_slice()) else {
            continue;
        };
        keys.insert(kid, Arc::new(PublicKey::decode(&encoded)));
    }
    Ok(keys)
}
