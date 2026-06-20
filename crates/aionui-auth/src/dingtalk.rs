use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

use dashmap::DashMap;

const DINGTALK_STATE_BYTES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DingTalkAuthConfig {
    pub enabled: bool,
    pub client_id: String,
    pub client_secret: String,
    pub corp_id: Option<String>,
    pub redirect_uri: String,
    pub auth_base_url: String,
    pub api_base_url: String,
    pub auto_create_users: bool,
}

impl DingTalkAuthConfig {
    pub fn from_env() -> Self {
        Self {
            enabled: env_bool("AION_AUTH_DINGTALK_ENABLED", false),
            client_id: std::env::var("AION_AUTH_DINGTALK_CLIENT_ID").unwrap_or_default(),
            client_secret: std::env::var("AION_AUTH_DINGTALK_CLIENT_SECRET").unwrap_or_default(),
            corp_id: std::env::var("AION_AUTH_DINGTALK_CORP_ID")
                .ok()
                .filter(|value| !value.trim().is_empty()),
            redirect_uri: std::env::var("AION_AUTH_DINGTALK_REDIRECT_URI").unwrap_or_default(),
            auth_base_url: std::env::var("AION_AUTH_DINGTALK_AUTH_BASE_URL")
                .unwrap_or_else(|_| "https://login.dingtalk.com/oauth2/auth".to_string()),
            api_base_url: std::env::var("AION_AUTH_DINGTALK_API_BASE_URL")
                .unwrap_or_else(|_| "https://api.dingtalk.com".to_string()),
            auto_create_users: env_bool("AION_AUTH_DINGTALK_AUTO_CREATE_USERS", true),
        }
    }

    pub fn is_usable(&self) -> bool {
        self.enabled
            && !self.client_id.trim().is_empty()
            && !self.client_secret.trim().is_empty()
            && !self.redirect_uri.trim().is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DingTalkUserIdentity {
    pub provider_user_id: String,
    pub provider_union_id: Option<String>,
    pub provider_org_id: Option<String>,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub mobile: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum DingTalkAuthError {
    #[error("DingTalk login is not enabled")]
    Disabled,

    #[error("DingTalk login is not configured")]
    NotConfigured,

    #[error("DingTalk returned an invalid response: {0}")]
    InvalidResponse(String),

    #[error("DingTalk corp id is not allowed")]
    CorpMismatch,

    #[error("DingTalk request failed: {0}")]
    Request(String),
}

#[derive(Debug, Default)]
pub struct DingTalkStateStore {
    states: DashMap<String, ()>,
}

impl DingTalkStateStore {
    pub fn new() -> Self {
        Self { states: DashMap::new() }
    }

    pub fn generate(&self) -> String {
        let mut buf = [0u8; DINGTALK_STATE_BYTES];
        getrandom::getrandom(&mut buf).expect("OS entropy source unavailable");

        let mut state = String::with_capacity(DINGTALK_STATE_BYTES * 2);
        for byte in buf {
            let _ = write!(state, "{byte:02x}");
        }

        self.states.insert(state.clone(), ());
        state
    }

    pub fn consume(&self, state: &str) -> bool {
        self.states.remove(state).is_some()
    }
}

#[derive(Debug, Clone)]
pub struct DingTalkAuthService {
    config: DingTalkAuthConfig,
    http_client: reqwest::Client,
}

impl DingTalkAuthService {
    pub fn new(config: DingTalkAuthConfig) -> Self {
        Self {
            config,
            http_client: reqwest::Client::new(),
        }
    }

    pub fn with_client(config: DingTalkAuthConfig, http_client: reqwest::Client) -> Self {
        Self { config, http_client }
    }

    pub fn config(&self) -> &DingTalkAuthConfig {
        &self.config
    }

    pub fn authorize_url(&self, state: &str) -> Result<String, DingTalkAuthError> {
        if !self.config.enabled {
            return Err(DingTalkAuthError::Disabled);
        }
        if !self.config.is_usable() {
            return Err(DingTalkAuthError::NotConfigured);
        }

        let mut url = reqwest::Url::parse(&self.config.auth_base_url)
            .map_err(|e| DingTalkAuthError::InvalidResponse(format!("invalid auth URL: {e}")))?;
        url.query_pairs_mut()
            .append_pair("redirect_uri", &self.config.redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.config.client_id)
            .append_pair("scope", "openid corpid")
            .append_pair("state", state)
            .append_pair("prompt", "consent");

        Ok(url.to_string())
    }

    pub async fn exchange_code(&self, code: &str) -> Result<DingTalkUserIdentity, DingTalkAuthError> {
        if !self.config.enabled {
            return Err(DingTalkAuthError::Disabled);
        }
        if !self.config.is_usable() {
            return Err(DingTalkAuthError::NotConfigured);
        }

        let token = self.fetch_user_token(code).await?;
        let identity = self.fetch_user_identity(&token.access_token).await?;

        if let Some(expected_corp_id) = &self.config.corp_id {
            if identity.provider_org_id.as_deref() != Some(expected_corp_id.as_str()) {
                return Err(DingTalkAuthError::CorpMismatch);
            }
        }

        Ok(identity)
    }

    async fn fetch_user_token(&self, code: &str) -> Result<DingTalkTokenResponse, DingTalkAuthError> {
        let url = format!("{}/v1.0/oauth2/userAccessToken", self.config.api_base_url);
        let resp = self
            .http_client
            .post(url)
            .json(&DingTalkTokenRequest {
                client_id: &self.config.client_id,
                client_secret: &self.config.client_secret,
                code,
                grant_type: "authorization_code",
            })
            .send()
            .await
            .map_err(|e| DingTalkAuthError::Request(e.to_string()))?;

        if !resp.status().is_success() {
            return Err(DingTalkAuthError::Request(format!(
                "token endpoint returned {}",
                resp.status()
            )));
        }

        resp.json::<DingTalkTokenResponse>()
            .await
            .map_err(|e| DingTalkAuthError::InvalidResponse(e.to_string()))
    }

    async fn fetch_user_identity(&self, access_token: &str) -> Result<DingTalkUserIdentity, DingTalkAuthError> {
        let url = format!("{}/v1.0/contact/users/me", self.config.api_base_url);
        let resp = self
            .http_client
            .get(url)
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|e| DingTalkAuthError::Request(e.to_string()))?;

        if !resp.status().is_success() {
            return Err(DingTalkAuthError::Request(format!(
                "userinfo endpoint returned {}",
                resp.status()
            )));
        }

        let user = resp
            .json::<DingTalkUserResponse>()
            .await
            .map_err(|e| DingTalkAuthError::InvalidResponse(e.to_string()))?;

        let provider_user_id = user
            .userid
            .or(user.user_id)
            .or(user.open_id)
            .ok_or_else(|| DingTalkAuthError::InvalidResponse("missing DingTalk user id".to_string()))?;

        Ok(DingTalkUserIdentity {
            provider_user_id,
            provider_union_id: user.union_id,
            provider_org_id: user.corp_id,
            display_name: user.name.or(user.nick),
            email: user.email,
            mobile: user.mobile,
        })
    }
}

fn env_bool(key: &str, default: bool) -> bool {
    match std::env::var(key) {
        Ok(value) => matches!(
            value.as_str(),
            "1" | "true" | "TRUE" | "True" | "yes" | "YES" | "on" | "ON"
        ),
        Err(_) => default,
    }
}

#[derive(Debug, Serialize)]
struct DingTalkTokenRequest<'a> {
    #[serde(rename = "clientId")]
    client_id: &'a str,
    #[serde(rename = "clientSecret")]
    client_secret: &'a str,
    code: &'a str,
    #[serde(rename = "grantType")]
    grant_type: &'a str,
}

#[derive(Debug, Deserialize)]
struct DingTalkTokenResponse {
    #[serde(rename = "accessToken")]
    access_token: String,
}

#[derive(Debug, Deserialize)]
struct DingTalkUserResponse {
    #[serde(rename = "userid")]
    userid: Option<String>,
    #[serde(rename = "userId")]
    user_id: Option<String>,
    #[serde(rename = "openId")]
    open_id: Option<String>,
    #[serde(rename = "unionId")]
    union_id: Option<String>,
    #[serde(rename = "corpId")]
    corp_id: Option<String>,
    name: Option<String>,
    nick: Option<String>,
    email: Option<String>,
    mobile: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{bearer_token, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn usable_config(api_base_url: String) -> DingTalkAuthConfig {
        DingTalkAuthConfig {
            enabled: true,
            client_id: "client_id".to_string(),
            client_secret: "client_secret".to_string(),
            corp_id: Some("corp_1".to_string()),
            redirect_uri: "https://aion.example.com/auth/dingtalk/callback".to_string(),
            auth_base_url: "https://login.dingtalk.com/oauth2/auth".to_string(),
            api_base_url,
            auto_create_users: true,
        }
    }

    #[test]
    fn authorize_url_contains_oauth_parameters() {
        let service = DingTalkAuthService::new(usable_config("https://api.dingtalk.test".to_string()));

        let url = service.authorize_url("state_123").unwrap();

        assert!(url.starts_with("https://login.dingtalk.com/oauth2/auth?"));
        assert!(url.contains("client_id=client_id"));
        assert!(url.contains("response_type=code"));
        assert!(url.contains("scope=openid+corpid"));
        assert!(url.contains("state=state_123"));
    }

    #[tokio::test]
    async fn exchange_code_returns_identity_when_corp_matches() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1.0/oauth2/userAccessToken"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "accessToken": "user_access_token"
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/contact/users/me"))
            .and(bearer_token("user_access_token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "userid": "ding_user_1",
                "unionId": "union_1",
                "corpId": "corp_1",
                "name": "Alice"
            })))
            .mount(&server)
            .await;
        let service =
            DingTalkAuthService::with_client(usable_config(server.uri()), reqwest::Client::builder().build().unwrap());

        let identity = service.exchange_code("auth_code").await.unwrap();

        assert_eq!(identity.provider_user_id, "ding_user_1");
        assert_eq!(identity.provider_union_id.as_deref(), Some("union_1"));
        assert_eq!(identity.provider_org_id.as_deref(), Some("corp_1"));
        assert_eq!(identity.display_name.as_deref(), Some("Alice"));
    }

    #[tokio::test]
    async fn exchange_code_rejects_unexpected_corp() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1.0/oauth2/userAccessToken"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "accessToken": "user_access_token"
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1.0/contact/users/me"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "userid": "ding_user_1",
                "corpId": "other_corp"
            })))
            .mount(&server)
            .await;
        let service =
            DingTalkAuthService::with_client(usable_config(server.uri()), reqwest::Client::builder().build().unwrap());

        let err = service.exchange_code("auth_code").await.unwrap_err();

        assert!(matches!(err, DingTalkAuthError::CorpMismatch));
    }
}
