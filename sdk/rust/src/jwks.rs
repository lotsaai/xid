//! Trusted remote key selection and ML-DSA-65 compact JWS verification.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, PoisonError, RwLock};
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
    /// Completed refresh attempts, successful or not.
    refreshes: u64,
    /// Error of the last completed refresh, cleared by a successful one.
    failure: Option<String>,
}

enum Cached {
    Key(Arc<PublicKey>),
    /// The warm-miss interval is running; carries the error lookups in it share.
    Miss(String),
    Refresh,
}

impl Cache {
    fn lookup(&self, kid: &str) -> Cached {
        if self.fetched.is_some_and(|fetched| fetched.elapsed() < TTL) {
            if let Some(key) = self.keys.get(kid) {
                return Cached::Key(Arc::clone(key));
            }
            if self
                .miss_refresh
                .is_some_and(|miss| miss.elapsed() < MISS_INTERVAL)
            {
                return Cached::Miss(self.miss_error());
            }
        }
        Cached::Refresh
    }

    /// A failed refresh is not evidence that the `kid` is unknown.
    fn miss_error(&self) -> String {
        self.failure
            .clone()
            .unwrap_or_else(|| "Unknown signing key".into())
    }
}

pub struct JwksCache {
    uri: String,
    http: reqwest::Client,
    /// Held only for in-memory reads and publication, never across I/O.
    cache: RwLock<Cache>,
    /// Serializes refreshes; cache hits never wait on it.
    refresh: Mutex<()>,
}

impl JwksCache {
    pub fn new(issuer: &str, http: reqwest::Client) -> Self {
        Self::from_uri(&format!("{}/jwks", issuer.trim_end_matches('/')), http)
    }

    pub(crate) fn from_uri(uri: &str, http: reqwest::Client) -> Self {
        Self {
            uri: uri.to_owned(),
            http,
            cache: RwLock::new(Cache::default()),
            refresh: Mutex::new(()),
        }
    }

    fn lookup(&self, kid: &str) -> (Cached, u64) {
        let cache = self.cache.read().unwrap_or_else(PoisonError::into_inner);
        (cache.lookup(kid), cache.refreshes)
    }

    async fn get_key(&self, kid: &str) -> Result<Arc<PublicKey>> {
        // Only a fresh hit bypasses the refresh gate: a miss may be answered by a running refresh.
        let seen = match self.lookup(kid) {
            (Cached::Key(key), _) => return Ok(key),
            (_, seen) => seen,
        };
        let _refresh = self.refresh.lock().await;
        let (cached, current) = self.lookup(kid);
        match cached {
            Cached::Key(key) => return Ok(key),
            Cached::Miss(err) => return Err(err),
            // A refresh finished while this lookup waited and did not produce the key: share its
            // outcome instead of fetching again.
            Cached::Refresh if current != seen => {
                let cache = self.cache.read().unwrap_or_else(PoisonError::into_inner);
                return Err(cache.miss_error());
            }
            Cached::Refresh => {}
        }
        let warm = self
            .cache
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .fetched
            .is_some_and(|fetched| fetched.elapsed() < TTL);
        let fetched = self.fetch().await;
        let mut cache = self.cache.write().unwrap_or_else(PoisonError::into_inner);
        cache.refreshes += 1;
        // The warm-miss interval starts when the attempt ends, so it never rejects a lookup
        // that could still be answered by the refresh in flight.
        if warm {
            cache.miss_refresh = Some(Instant::now());
        }
        let keys = match fetched {
            Ok(keys) => keys,
            Err(err) => {
                cache.failure = Some(err.clone());
                return Err(err);
            }
        };
        cache.failure = None;
        cache.keys = keys;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::sync::mpsc;

    const KID: &str = "vector-ML-DSA-65";

    /// A loopback JWKS endpoint the test drives: it counts fetches, `fail` serves a malformed
    /// body, `rotate` adds the vector key again as `rotated`, and `hold` parks the body until
    /// `release` is sent.
    struct Endpoint {
        server: mockito::ServerGuard,
        _mock: mockito::Mock,
        fetches: Arc<AtomicUsize>,
        fail: Arc<AtomicBool>,
        rotate: Arc<AtomicBool>,
        hold: Arc<AtomicBool>,
        started: mpsc::UnboundedReceiver<()>,
        release: std::sync::mpsc::Sender<()>,
    }

    async fn endpoint() -> Endpoint {
        let vectors: Value =
            serde_json::from_str(include_str!("../../testdata/pq/vectors.json")).unwrap();
        let body = vectors["jwks"].to_string();
        let mut rotated_jwks = vectors["jwks"].clone();
        let mut rotated_key = rotated_jwks["keys"][0].clone();
        rotated_key["kid"] = "rotated".into();
        rotated_jwks["keys"]
            .as_array_mut()
            .unwrap()
            .push(rotated_key);
        let rotated_body = rotated_jwks.to_string();
        let mut server = mockito::Server::new_async().await;
        let fetches = Arc::new(AtomicUsize::new(0));
        let fail = Arc::new(AtomicBool::new(false));
        let rotate = Arc::new(AtomicBool::new(false));
        let hold = Arc::new(AtomicBool::new(false));
        let (started_tx, started) = mpsc::unbounded_channel();
        let (release, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = std::sync::Mutex::new(release_rx);
        let (count, failing, rotating, holding) =
            (fetches.clone(), fail.clone(), rotate.clone(), hold.clone());
        let mock = server
            .mock("GET", "/jwks")
            .with_chunked_body(move |writer| {
                count.fetch_add(1, Ordering::SeqCst);
                if holding.load(Ordering::SeqCst) {
                    let _ = started_tx.send(());
                    // Dropping the endpoint drops the sender, which also unblocks this.
                    let _ = release_rx.lock().unwrap().recv();
                }
                if failing.load(Ordering::SeqCst) {
                    writer.write_all(b"not json")
                } else if rotating.load(Ordering::SeqCst) {
                    writer.write_all(rotated_body.as_bytes())
                } else {
                    writer.write_all(body.as_bytes())
                }
            })
            .create_async()
            .await;
        Endpoint {
            server,
            _mock: mock,
            fetches,
            fail,
            rotate,
            hold,
            started,
            release,
        }
    }

    fn expire(cache: &JwksCache) {
        cache.cache.write().unwrap().fetched =
            Instant::now().checked_sub(TTL + Duration::from_secs(1));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn cached_key_is_served_while_a_refresh_is_blocked() {
        let mut endpoint = endpoint().await;
        let cache = Arc::new(cache_for(&endpoint.server));
        assert!(cache.get_key(KID).await.is_ok());

        endpoint.hold.store(true, Ordering::SeqCst);
        let miss = tokio::spawn({
            let cache = Arc::clone(&cache);
            async move { cache.get_key("rotated").await.err() }
        });
        endpoint.started.recv().await.unwrap();
        let hit = tokio::time::timeout(Duration::from_secs(5), cache.get_key(KID)).await;
        assert!(hit.expect("cache hit waited for the refresh").is_ok());

        endpoint.hold.store(false, Ordering::SeqCst);
        endpoint.release.send(()).unwrap();
        assert_eq!(miss.await.unwrap().as_deref(), Some("Unknown signing key"));
        // The warm miss interval suppresses another refresh for the same unknown kid.
        assert_eq!(
            cache.get_key("rotated").await.err().as_deref(),
            Some("Unknown signing key")
        );
        assert_eq!(endpoint.fetches.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_warm_miss_waits_for_the_refresh_in_flight() {
        let mut endpoint = endpoint().await;
        let cache = Arc::new(cache_for(&endpoint.server));
        assert!(cache.get_key(KID).await.is_ok());

        endpoint.rotate.store(true, Ordering::SeqCst);
        endpoint.hold.store(true, Ordering::SeqCst);
        let first = tokio::spawn({
            let cache = Arc::clone(&cache);
            async move { cache.get_key("rotated").await.is_ok() }
        });
        endpoint.started.recv().await.unwrap();
        // Before the fix this lookup was rejected on its first poll by the miss interval.
        let mut second = std::pin::pin!(cache.get_key("rotated"));
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut second)
                .await
                .is_err(),
            "concurrent miss was answered before the refresh finished"
        );
        let hit = tokio::time::timeout(Duration::from_secs(5), cache.get_key(KID)).await;
        assert!(hit.expect("cache hit waited for the refresh").is_ok());

        endpoint.hold.store(false, Ordering::SeqCst);
        endpoint.release.send(()).unwrap();
        assert!(first.await.unwrap());
        assert!(second.await.is_ok());
        assert_eq!(endpoint.fetches.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn warm_refresh_that_finds_its_key_still_throttles_misses() {
        let endpoint = endpoint().await;
        let cache = cache_for(&endpoint.server);
        assert!(cache.get_key(KID).await.is_ok());

        endpoint.rotate.store(true, Ordering::SeqCst);
        assert!(cache.get_key("rotated").await.is_ok());
        assert_eq!(
            cache.get_key("unknown").await.err().as_deref(),
            Some("Unknown signing key")
        );
        assert_eq!(endpoint.fetches.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn warm_refresh_failure_is_not_an_unknown_key() {
        let endpoint = endpoint().await;
        let cache = cache_for(&endpoint.server);
        assert!(cache.get_key(KID).await.is_ok());

        endpoint.fail.store(true, Ordering::SeqCst);
        assert_eq!(
            cache.get_key("rotated").await.err().as_deref(),
            Some("Malformed JWKS")
        );
        // The warm-miss interval limits fetches and repeats the failure, not "Unknown signing key".
        assert_eq!(
            cache.get_key("rotated").await.err().as_deref(),
            Some("Malformed JWKS")
        );
        assert!(cache.get_key(KID).await.is_ok());
        assert_eq!(endpoint.fetches.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_lookups_after_expiry_share_one_refresh() {
        let mut endpoint = endpoint().await;
        let cache = Arc::new(cache_for(&endpoint.server));
        assert!(cache.get_key(KID).await.is_ok());
        expire(&cache);

        endpoint.hold.store(true, Ordering::SeqCst);
        let lookups: Vec<_> = (0..4)
            .map(|_| {
                let cache = Arc::clone(&cache);
                tokio::spawn(async move { cache.get_key(KID).await.is_ok() })
            })
            .collect();
        endpoint.started.recv().await.unwrap();
        endpoint.hold.store(false, Ordering::SeqCst);
        endpoint.release.send(()).unwrap();
        for lookup in lookups {
            assert!(lookup.await.unwrap());
        }
        assert_eq!(endpoint.fetches.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn expired_keys_are_not_served_when_refresh_fails_and_recover_after() {
        let endpoint = endpoint().await;
        let cache = cache_for(&endpoint.server);
        assert!(cache.get_key(KID).await.is_ok());
        expire(&cache);

        endpoint.fail.store(true, Ordering::SeqCst);
        assert_eq!(
            cache.get_key(KID).await.err().as_deref(),
            Some("Malformed JWKS")
        );
        assert_eq!(
            cache.get_key(KID).await.err().as_deref(),
            Some("Malformed JWKS")
        );
        endpoint.fail.store(false, Ordering::SeqCst);
        assert!(cache.get_key(KID).await.is_ok());
        assert!(cache.get_key(KID).await.is_ok());
        assert_eq!(endpoint.fetches.load(Ordering::SeqCst), 4);
    }

    fn cache_for(server: &mockito::ServerGuard) -> JwksCache {
        JwksCache::from_uri(&format!("{}/jwks", server.url()), reqwest::Client::new())
    }
}
