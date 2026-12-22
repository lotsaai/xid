use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::error::{Result, XidError};
use crate::jwks::JwksCache;

/// /token 端点返回的原始响应体
#[derive(Debug, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: Option<u64>,
    pub id_token: Option<String>,
    pub scope: Option<String>,
}

/// 内部持久化的 token 集合
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredTokens {
    pub access_token: String,
    /// Unix timestamp (秒) token 过期时间;None 表示未知
    pub access_token_expires_at: Option<i64>,
    /// 旧版本兼容字段。新 public client 会话始终保存 None。
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    /// 最后一次成功换取 token 的 Unix timestamp
    pub obtained_at: i64,
    /// Nonce bound to the successful authorization attempt.
    #[serde(default)]
    pub nonce: Option<String>,
}

impl StoredTokens {
    pub fn from_response(resp: &TokenResponse) -> Self {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let access_token_expires_at = resp.expires_in.map(|secs| now + secs as i64);

        Self {
            access_token: resp.access_token.clone(),
            access_token_expires_at,
            refresh_token: None,
            id_token: resp.id_token.clone(),
            obtained_at: now,
            nonce: None,
        }
    }

    /// 检查 access_token 是否已经过期
    pub fn access_token_expired(&self) -> bool {
        match self.access_token_expires_at {
            None => false, // 未知过期时间,乐观认为有效
            Some(exp) => {
                let now = OffsetDateTime::now_utc().unix_timestamp();
                now >= exp
            }
        }
    }
}

/// OIDC discovery 文档(仅 SDK 需要的字段)
#[derive(Debug, Deserialize)]
pub struct OidcDiscovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: Option<String>,
    pub end_session_endpoint: Option<String>,
    pub revocation_endpoint: Option<String>,
    pub jwks_uri: String,
}

// ---------------------------------------------------------------------------
// 单元测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn token_response_with_expiry(expires_in: u64) -> TokenResponse {
        TokenResponse {
            access_token: "at".to_owned(),
            token_type: "Bearer".to_owned(),
            expires_in: Some(expires_in),
            id_token: None,
            scope: Some("openid".to_owned()),
        }
    }

    #[test]
    fn stored_tokens_not_expired_when_fresh() {
        let tokens = StoredTokens::from_response(&token_response_with_expiry(3600));
        assert!(!tokens.access_token_expired());
    }

    #[test]
    fn stored_tokens_expired_when_past() {
        // force expires_at to past timestamp
        let tokens = StoredTokens {
            access_token: "at".to_owned(),
            access_token_expires_at: Some(1), // Unix epoch + 1s, definitely past
            refresh_token: None,
            id_token: None,
            obtained_at: 1,
            nonce: None,
        };
        assert!(tokens.access_token_expired());
    }

    #[test]
    fn stored_tokens_unknown_expiry_is_not_expired() {
        let tokens = StoredTokens {
            access_token: "at".to_owned(),
            access_token_expires_at: None,
            refresh_token: None,
            id_token: None,
            obtained_at: 1,
            nonce: None,
        };
        assert!(!tokens.access_token_expired());
    }

    #[test]
    fn from_response_preserves_fields() {
        let resp = token_response_with_expiry(300);
        let stored = StoredTokens::from_response(&resp);
        assert_eq!(stored.access_token, "at");
        assert_eq!(stored.refresh_token, None);
        assert!(stored.access_token_expires_at.is_some());
        // expires_at should be in the future
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        assert!(stored.access_token_expires_at.unwrap() > now);
    }
}

/// JWT claims 最小结构(id_token 验签后解析)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdTokenClaims {
    pub sub: String,
    pub iss: String,
    pub aud: serde_json::Value,
    pub tenant_id: String,
    pub nonce: Option<String>,
    pub azp: Option<String>,
    pub exp: i64,
    pub iat: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    pub name: Option<String>,
    pub email: Option<String>,
    pub picture: Option<String>,
    #[serde(rename = "org_id")]
    pub org_id: Option<String>,
    #[serde(rename = "org_name")]
    pub org_name: Option<String>,
}

impl IdTokenClaims {
    /// 将 aud 字段统一为字符串列表
    pub fn audiences(&self) -> Vec<String> {
        match &self.aud {
            serde_json::Value::String(s) => vec![s.clone()],
            serde_json::Value::Array(arr) => arr
                .iter()
                .map(|v| {
                    v.as_str()
                        .filter(|s| !s.trim().is_empty())
                        .map(str::to_owned)
                })
                .collect::<Option<Vec<_>>>()
                .unwrap_or_default(),
            _ => vec![],
        }
    }
}

/// id_token 验证配置
#[derive(Debug, Clone)]
pub struct IdTokenVerifyOptions {
    pub issuer: String,
    pub client_id: String,
    pub leeway_seconds: u64,
    pub tenant_id: Option<String>,
    pub nonce: Option<String>,
}

impl IdTokenVerifyOptions {
    pub fn new(issuer: impl Into<String>, client_id: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            client_id: client_id.into(),
            leeway_seconds: 60,
            tenant_id: None,
            nonce: None,
        }
    }
}

/// 验证 id_token 签名并校验 iss / aud / exp / nbf
pub async fn verify_id_token(
    token: &str,
    opts: &IdTokenVerifyOptions,
    cache: &JwksCache,
) -> Result<IdTokenClaims> {
    let payload = cache
        .verify(token, &["JWT"])
        .await
        .map_err(XidError::JwtError)?;
    let claims: IdTokenClaims = serde_json::from_slice(&payload)?;

    if claims.iss != opts.issuer {
        return Err(XidError::IssuerMismatch {
            expected: opts.issuer.clone(),
            got: claims.iss.clone(),
        });
    }

    let audiences = claims.audiences();
    if opts.issuer.is_empty()
        || opts.client_id.trim().is_empty()
        || !audiences.contains(&opts.client_id)
        || (audiences.len() > 1 && claims.azp.is_none())
        || claims
            .azp
            .as_ref()
            .is_some_and(|azp| azp != &opts.client_id)
    {
        return Err(XidError::AudienceMismatch);
    }
    if claims.sub.trim().is_empty()
        || claims.tenant_id.trim().is_empty()
        || opts
            .tenant_id
            .as_ref()
            .is_some_and(|tenant| tenant != &claims.tenant_id)
        || opts
            .nonce
            .as_ref()
            .is_some_and(|nonce| nonce.is_empty() || claims.nonce.as_ref() != Some(nonce))
    {
        return Err(XidError::JwtError(
            "Invalid subject, tenant or nonce".into(),
        ));
    }
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let leeway = i64::try_from(opts.leeway_seconds)
        .map_err(|_| XidError::JwtError("Invalid clock tolerance".into()))?;
    let starts = claims.iat.max(claims.nbf.unwrap_or(claims.iat));
    if claims.exp <= starts
        || claims.exp <= now.saturating_sub(leeway)
        || starts > now.saturating_add(leeway)
    {
        return Err(XidError::JwtError("Invalid ID token lifetime".into()));
    }
    Ok(claims)
}

#[cfg(test)]
mod id_token_tests {
    use super::*;

    #[tokio::test]
    async fn verifies_shared_id_vector_and_rejects_wrong_profiles_and_claims() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../testdata/pq/vectors.json")).unwrap();
        let mut server = mockito::Server::new_async().await;
        let keys = server
            .mock("GET", "/jwks")
            .with_body(vectors["jwks"].to_string())
            .expect(1)
            .create_async()
            .await;
        let cache = JwksCache::new(&format!("{}/jwks", server.url()), reqwest::Client::new());
        let mut opts = IdTokenVerifyOptions::new(
            vectors["issuer"].as_str().unwrap(),
            vectors["client"].as_str().unwrap(),
        );
        opts.tenant_id = Some(vectors["tenant"].as_str().unwrap().into());
        opts.nonce = Some(vectors["nonce"].as_str().unwrap().into());
        let token = |name: &str| vectors["tokens"][name].as_str().unwrap();
        for name in ["ES256-id", "ES384-id", "ML-DSA-65-access"] {
            assert!(
                verify_id_token(token(name), &opts, &cache).await.is_err(),
                "{name}"
            );
        }
        let valid = token("ML-DSA-65-id");
        assert_eq!(
            verify_id_token(valid, &opts, &cache).await.unwrap().sub,
            "user-vector"
        );
        let mut wrong = opts.clone();
        wrong.client_id = "wrong-client".into();
        assert!(matches!(
            verify_id_token(valid, &wrong, &cache).await,
            Err(XidError::AudienceMismatch)
        ));
        let mut wrong = opts.clone();
        wrong.tenant_id = "wrong-tenant".to_owned().into();
        assert!(verify_id_token(valid, &wrong, &cache).await.is_err());
        opts.nonce = Some("wrong-nonce".into());
        assert!(verify_id_token(valid, &opts, &cache).await.is_err());
        keys.assert_async().await;
    }
}
