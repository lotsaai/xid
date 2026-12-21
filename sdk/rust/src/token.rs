//! JWT 验证:networkless 签名验证 + claims 校验
//!
//! XID access tokens require ML-DSA-65, issuer, audience, tenant and lifetime.
//! 公钥来源:JwksCache(本地缓存,不需要每次网络请求)

use chrono::Utc;
use serde::{Deserialize, Serialize};

use crate::error::{XidError, XidResult};
use crate::jwks::{JwksCache, ALGORITHM};

/// 标准 + XID 扩展 claims
///
/// 额外字段由 serde flatten 兜底进 extra,避免未知字段导致解析失败。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    /// 签发方(issuer)
    pub iss: String,
    /// Signed XID tenant identifier.
    pub tenant_id: String,
    /// 主体(user id)
    pub sub: String,
    /// 受众(client_id 或 resource audience)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<serde_json::Value>,
    /// 过期时间(Unix timestamp)
    pub exp: i64,
    /// 签发时间(Unix timestamp)
    pub iat: i64,
    /// 生效时间(Unix timestamp,可选)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nbf: Option<i64>,
    /// JWT ID(防重放)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// 授权 scope 列表(空格分隔)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// 客户端 ID
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// 认证方式(passkey=phr, OTP=otp 等)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amr: Option<Vec<String>>,
    /// 认证上下文类
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// 所属组织 ID
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    /// 用户邮箱
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// 邮箱是否已验证
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    /// 自定义扩展字段(透传,不做解析)
    #[serde(flatten)]
    pub extra: std::collections::HashMap<String, serde_json::Value>,
}

impl Claims {
    /// 将 aud 字段统一为字符串列表
    pub fn audiences(&self) -> Vec<String> {
        match &self.aud {
            None => vec![],
            Some(serde_json::Value::String(s)) => vec![s.clone()],
            Some(serde_json::Value::Array(arr)) => arr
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

    /// 检查 scope 是否包含指定值
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scope
            .as_deref()
            .map(|s| s.split_whitespace().any(|part| part == scope))
            .unwrap_or(false)
    }

    /// 是否为匿名访客(guest):amr 数组包含 "guest"
    ///
    /// RP 用于拦截匿名访客的敏感写操作;访客转正后平台签发的 token
    /// amr 不再含 "guest",此方法返回 false。amr 缺失或为空时为 false。
    pub fn is_guest(&self) -> bool {
        self.amr
            .as_deref()
            .map(|methods| methods.iter().any(|m| m == "guest"))
            .unwrap_or(false)
    }
}

/// 验证通过后的 token 载体
#[derive(Debug, Clone)]
pub struct VerifiedToken {
    /// 原始 JWT 字符串
    pub raw: String,
    /// 解析后的 claims
    pub claims: Claims,
    /// 实际使用的签名算法
    pub algorithm: &'static str,
}

/// JWT 验证配置
#[derive(Debug, Clone)]
pub struct TokenVerifyOptions {
    /// 期望的 issuer(必须完全匹配)
    pub issuer: String,
    /// Expected resource audience. Verification fails if it is absent.
    pub audience: Option<String>,
    /// 是否允许 nbf 宽松(提前 N 秒)
    pub leeway_seconds: u64,
    /// Optional exact tenant binding.
    pub tenant_id: Option<String>,
}

/// Verify an XID access token against the trusted issuer's ML-DSA-65 JWKS.
pub async fn verify_token(
    token: &str,
    opts: &TokenVerifyOptions,
    cache: &JwksCache,
) -> XidResult<VerifiedToken> {
    let expected_aud = opts
        .audience
        .as_ref()
        .filter(|s| !s.trim().is_empty())
        .ok_or(XidError::AudienceMismatch)?;
    let body = cache
        .verify(token, &["at+jwt", "application/at+jwt"])
        .await
        .map_err(XidError::JwtValidation)?;
    let claims: Claims = serde_json::from_slice(&body)?;
    if claims.iss != opts.issuer {
        return Err(XidError::IssuerMismatch {
            expected: opts.issuer.clone(),
            got: claims.iss.clone(),
        });
    }

    if opts.issuer.is_empty() || !claims.audiences().contains(expected_aud) {
        return Err(XidError::AudienceMismatch);
    }
    if claims.sub.trim().is_empty()
        || claims.tenant_id.trim().is_empty()
        || opts
            .tenant_id
            .as_deref()
            .is_some_and(|expected| claims.tenant_id != expected)
        || claims.extra.contains_key("cnf")
    {
        return Err(XidError::JwtValidation(
            "Invalid subject, tenant or sender binding".into(),
        ));
    }
    let nbf = claims
        .nbf
        .ok_or_else(|| XidError::JwtValidation("Missing nbf claim".into()))?;
    if claims.exp <= claims.iat.max(nbf) {
        return Err(XidError::JwtValidation("Invalid token lifetime".into()));
    }
    let now = Utc::now().timestamp();
    let leeway = i64::try_from(opts.leeway_seconds)
        .map_err(|_| XidError::JwtValidation("Invalid clock tolerance".into()))?;
    if claims.exp <= now.saturating_sub(leeway) {
        return Err(XidError::TokenExpired);
    }
    if claims.iat.max(nbf) > now.saturating_add(leeway) {
        return Err(XidError::NotYetValid);
    }
    Ok(VerifiedToken {
        raw: token.to_owned(),
        claims,
        algorithm: ALGORITHM,
    })
}

// ---------------------------------------------------------------------------
// 单元测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn make_claims(iss: &str, aud: Option<serde_json::Value>) -> Claims {
        Claims {
            iss: iss.to_owned(),
            tenant_id: "tenant_test".to_owned(),
            sub: "user_001".to_owned(),
            aud,
            exp: 9999999999,
            iat: 1_700_000_000,
            nbf: None,
            jti: None,
            scope: Some("openid profile".to_owned()),
            client_id: None,
            amr: None,
            acr: None,
            org_id: None,
            email: None,
            email_verified: None,
            extra: Default::default(),
        }
    }

    // ------------------------------------------------------------------
    // Claims::audiences()
    // ------------------------------------------------------------------

    #[test]
    fn audiences_from_string() {
        let claims = make_claims("https://xid.dev", Some(json!("client_abc")));
        assert_eq!(claims.audiences(), vec!["client_abc"]);
    }

    #[test]
    fn audiences_from_array() {
        let claims = make_claims("https://xid.dev", Some(json!(["aud1", "aud2"])));
        assert_eq!(claims.audiences(), vec!["aud1", "aud2"]);
    }

    #[test]
    fn audiences_none_returns_empty() {
        let claims = make_claims("https://xid.dev", None);
        assert!(claims.audiences().is_empty());
    }

    // ------------------------------------------------------------------
    // Claims::has_scope()
    // ------------------------------------------------------------------

    #[test]
    fn has_scope_present() {
        let claims = make_claims("https://xid.dev", None);
        assert!(claims.has_scope("openid"));
        assert!(claims.has_scope("profile"));
    }

    #[test]
    fn has_scope_absent() {
        let claims = make_claims("https://xid.dev", None);
        assert!(!claims.has_scope("admin"));
    }

    #[test]
    fn has_scope_no_scope_field() {
        let mut claims = make_claims("https://xid.dev", None);
        claims.scope = None;
        assert!(!claims.has_scope("openid"));
    }

    // ------------------------------------------------------------------
    // Claims::is_guest()
    // ------------------------------------------------------------------

    #[test]
    fn is_guest_with_guest_amr() {
        let mut claims = make_claims("https://xid.dev", None);
        claims.amr = Some(vec!["guest".to_owned()]);
        assert!(claims.is_guest());
    }

    #[test]
    fn is_guest_with_mixed_amr() {
        let mut claims = make_claims("https://xid.dev", None);
        claims.amr = Some(vec!["pwd".to_owned(), "guest".to_owned()]);
        assert!(claims.is_guest());
    }

    #[test]
    fn is_guest_false_for_other_amr() {
        let mut claims = make_claims("https://xid.dev", None);
        claims.amr = Some(vec!["pwd".to_owned()]);
        assert!(!claims.is_guest());
    }

    #[test]
    fn is_guest_false_when_amr_missing() {
        let claims = make_claims("https://xid.dev", None);
        assert!(!claims.is_guest());
    }

    #[test]
    fn is_guest_false_when_amr_empty() {
        let mut claims = make_claims("https://xid.dev", None);
        claims.amr = Some(vec![]);
        assert!(!claims.is_guest());
    }

    // ------------------------------------------------------------------
    #[tokio::test]
    async fn verifies_shared_pq_vector_and_rejects_other_profiles() {
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../testdata/pq/vectors.json")).unwrap();
        let mut server = mockito::Server::new_async().await;
        let keys = server
            .mock("GET", "/jwks")
            .with_body(vectors["jwks"].to_string())
            .expect(1)
            .create_async()
            .await;
        let cache = JwksCache::new(&server.url(), reqwest::Client::new());
        let mut opts = TokenVerifyOptions {
            issuer: vectors["issuer"].as_str().unwrap().into(),
            audience: Some(vectors["audience"].as_str().unwrap().into()),
            tenant_id: Some(vectors["tenant"].as_str().unwrap().into()),
            leeway_seconds: 0,
        };
        let token = |name: &str| vectors["tokens"][name].as_str().unwrap();
        for name in ["ES256-access", "ES384-access", "ML-DSA-65-id"] {
            assert!(
                verify_token(token(name), &opts, &cache).await.is_err(),
                "{name}"
            );
        }
        let verified = verify_token(token("ML-DSA-65-access"), &opts, &cache)
            .await
            .unwrap();
        assert_eq!(verified.claims.sub, "user-vector");
        opts.tenant_id = Some("wrong-tenant".into());
        assert!(verify_token(token("ML-DSA-65-access"), &opts, &cache)
            .await
            .is_err());
        keys.assert_async().await;
    }

    // TokenVerifyOptions defaults
    // ------------------------------------------------------------------

    #[test]
    fn verify_options_fields() {
        let opts = TokenVerifyOptions {
            issuer: "https://xid.dev".to_owned(),
            audience: Some("client_x".to_owned()),
            leeway_seconds: 60,
            tenant_id: None,
        };
        assert_eq!(opts.issuer, "https://xid.dev");
        assert_eq!(opts.audience, Some("client_x".to_owned()));
        assert_eq!(opts.leeway_seconds, 60);
    }
}
