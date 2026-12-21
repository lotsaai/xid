//! # xid-linux
//!
//! XID Linux SDK -- Hosted Auth + OIDC Authorization Code + PKCE S256
//!
//! Status: implemented; compiled and unit-tested locally, real IdP round-trip pending
//!
//! 本 crate 提供 Linux 桌面应用的 XID 身份认证集成:
//! - 生成 PKCE S256 code_verifier / code_challenge
//! - 使用系统默认浏览器打开 /authorize 端点
//! - 监听 loopback redirect_uri 接收 authorization code
//! - 用 code 换取 access_token / id_token
//! - 通过 Secret Service (freedesktop.org D-Bus) 安全持久化 token
//! - access token 过期后要求重新授权;DPoP 支持完成前不请求 offline_access

pub mod auth;
pub mod config;
pub mod error;
pub mod jwks;
pub mod pkce;
pub mod redirect_server;
pub mod session;
pub mod storage;
pub mod token;

pub use auth::{GetAccessTokenOptions, SignInAnonymouslyOptions, SignInOptions, XidClient};
pub use config::{is_loopback_redirect_uri, XidConfig, XidConfigBuilder};
pub use error::{Result, XidError};
pub use session::{GuestSession, Organization, Session, User};
pub use storage::{InMemoryStorage, PendingAuthState, StorageAdapter, TokenStorage};
pub use token::{verify_id_token, IdTokenClaims, IdTokenVerifyOptions};

#[cfg(feature = "secret-service-storage")]
pub use storage::SecretServiceStorage;

#[cfg(test)]
pub(crate) mod test_key {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    use ml_dsa::{Generate, Keypair, MlDsa65, Signature, Signer, SigningKey};
    use serde_json::{json, Value};

    pub(crate) struct PqTestKey {
        pub(crate) key: SigningKey<MlDsa65>,
        pub(crate) jwk: Value,
    }

    impl PqTestKey {
        pub(crate) fn generate() -> Self {
            let key = SigningKey::<MlDsa65>::generate();
            let public = URL_SAFE_NO_PAD.encode(key.verifying_key().encode());
            let jwk = json!({"kty": "AKP", "kid": "test-kid", "pub": public,
                              "alg": "ML-DSA-65", "use": "sig"});
            Self { key, jwk }
        }

        pub(crate) fn sign(&self, claims: &Value) -> String {
            let header =
                URL_SAFE_NO_PAD.encode(br#"{"alg":"ML-DSA-65","typ":"JWT","kid":"test-kid"}"#);
            let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
            let input = format!("{header}.{payload}");
            let sig: Signature<MlDsa65> = self.key.sign(input.as_bytes());
            format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.encode()))
        }
    }
}
