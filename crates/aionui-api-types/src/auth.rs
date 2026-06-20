use serde::{Deserialize, Serialize};

/// Admin-safe user info returned by user management APIs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AdminUserListItem {
    pub id: String,
    pub username: String,
    pub email: Option<String>,
    pub role: String,
    pub disabled_at: Option<aionui_common::TimestampMs>,
    pub created_at: aionui_common::TimestampMs,
    pub updated_at: aionui_common::TimestampMs,
    pub last_login: Option<aionui_common::TimestampMs>,
}

/// Request body for `POST /api/admin/users`.
#[derive(Debug, Deserialize)]
pub struct CreateAdminUserRequest {
    pub username: String,
    pub password: String,
    pub role: Option<String>,
}

/// Request body for `PATCH /api/admin/users/:id`.
#[derive(Debug, Deserialize)]
pub struct UpdateAdminUserRequest {
    pub username: Option<String>,
    pub role: Option<String>,
}

/// Request body for `POST /api/admin/users/:id/reset-password`.
#[derive(Debug, Deserialize)]
pub struct ResetAdminUserPasswordRequest {
    pub password: String,
}

/// Public DingTalk auth configuration returned to the client.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DingTalkAuthConfigResponse {
    pub enabled: bool,
    pub auto_create_users: bool,
}

/// Response for `GET /api/auth/dingtalk/authorize`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DingTalkAuthorizeResponse {
    pub authorize_url: String,
}

/// Request body for `POST /api/auth/dingtalk/callback`.
#[derive(Debug, Deserialize)]
pub struct DingTalkCallbackRequest {
    pub code: String,
    pub state: String,
}

/// Public user info returned in API responses.
///
/// Contains only the fields safe to expose to clients.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PublicUser {
    pub id: String,
    pub username: String,
    pub role: String,
}

/// Login request body for `POST /login`.
#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

/// Login success response for `POST /login` and `POST /api/auth/qr-login`.
#[derive(Debug, Serialize, Deserialize)]
pub struct LoginResponse {
    pub success: bool,
    pub message: String,
    pub user: PublicUser,
    pub token: String,
}

impl LoginResponse {
    pub fn new(user: PublicUser, token: String) -> Self {
        Self {
            success: true,
            message: "Login successful".to_owned(),
            user,
            token,
        }
    }
}

/// Change password request body for `POST /api/auth/change-password`.
#[derive(Debug, Deserialize)]
pub struct ChangePasswordRequest {
    pub current_password: String,
    pub new_password: String,
}

/// QR code login request body for `POST /api/auth/qr-login`.
#[derive(Debug, Deserialize)]
pub struct QrLoginRequest {
    pub qr_token: String,
}

/// Auth status response for `GET /api/auth/status`.
#[derive(Debug, Serialize, Deserialize)]
pub struct AuthStatusResponse {
    pub success: bool,
    pub needs_setup: bool,
    pub user_count: u64,
    pub is_authenticated: bool,
}

/// Refresh token request body for `POST /api/auth/refresh`.
#[derive(Debug, Deserialize)]
pub struct RefreshTokenRequest {
    pub token: String,
}

/// User info response for `GET /api/auth/user`.
#[derive(Debug, Serialize)]
pub struct UserInfoResponse {
    pub success: bool,
    pub user: PublicUser,
}

/// Refresh token response for `POST /api/auth/refresh`.
#[derive(Debug, Serialize)]
pub struct RefreshResponse {
    pub success: bool,
    pub token: String,
}

/// WebSocket token response for `GET /api/ws-token`.
#[derive(Debug, Serialize)]
pub struct WsTokenResponse {
    pub success: bool,
    pub ws_token: String,
    pub expires_in: u64,
}

// ---------------------------------------------------------------------------
// WebUI admin credential endpoints (local-only)
// ---------------------------------------------------------------------------

/// Change password request body for `POST /api/webui/change-password`.
///
/// No current_password field — this endpoint is local-mode only and assumes
/// the caller is the trusted Electron main process.
#[derive(Debug, Deserialize)]
pub struct WebuiChangePasswordRequest {
    pub new_password: String,
}

/// Change username request body for `POST /api/webui/change-username`.
#[derive(Debug, Deserialize)]
pub struct WebuiChangeUsernameRequest {
    pub new_username: String,
}

/// Response for `POST /api/webui/change-username`.
#[derive(Debug, Serialize, Deserialize)]
pub struct WebuiChangeUsernameResponse {
    pub username: String,
}

/// Response for `POST /api/webui/reset-password`.
///
/// Returns the freshly generated plaintext password. This is the only time
/// the caller sees it — subsequent reads hit the bcrypt hash only.
#[derive(Debug, Serialize, Deserialize)]
pub struct WebuiResetPasswordResponse {
    pub new_password: String,
}

/// Response for `POST /api/webui/generate-qr-token`.
///
/// Only the token and expiry are returned. URL assembly (host + port) is the
/// caller's responsibility, since only the Electron main process knows which
/// lanIP/port the WebUI is exposed on.
#[derive(Debug, Serialize, Deserialize)]
pub struct WebuiGenerateQrTokenResponse {
    pub token: String,
    pub expires_at_ms: i64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_public_user_serialization() {
        let user = PublicUser {
            id: "auth_1712345678_abc".into(),
            username: "admin".into(),
            role: "admin".into(),
        };
        let json = serde_json::to_value(&user).unwrap();
        assert_eq!(json["id"], "auth_1712345678_abc");
        assert_eq!(json["username"], "admin");
        assert_eq!(json["role"], "admin");
    }

    #[test]
    fn test_admin_user_list_item_serialization_excludes_secrets() {
        let user = AdminUserListItem {
            id: "user_1".into(),
            username: "alice".into(),
            email: Some("alice@example.com".into()),
            role: "member".into(),
            disabled_at: None,
            created_at: 1000,
            updated_at: 2000,
            last_login: Some(3000),
        };

        let json = serde_json::to_value(&user).unwrap();

        assert_eq!(json["id"], "user_1");
        assert_eq!(json["username"], "alice");
        assert_eq!(json["role"], "member");
        assert!(json.get("password_hash").is_none());
        assert!(json.get("jwt_secret").is_none());
    }

    #[test]
    fn test_create_admin_user_request_deserialization() {
        let raw = r#"{"username":"alice","password":"StrongP@ss1","role":"member"}"#;
        let req: CreateAdminUserRequest = serde_json::from_str(raw).unwrap();

        assert_eq!(req.username, "alice");
        assert_eq!(req.password, "StrongP@ss1");
        assert_eq!(req.role.as_deref(), Some("member"));
    }

    #[test]
    fn test_login_request_deserialization() {
        let raw = r#"{"username":"admin","password":"secret123"}"#;
        let req: LoginRequest = serde_json::from_str(raw).unwrap();
        assert_eq!(req.username, "admin");
        assert_eq!(req.password, "secret123");
    }

    #[test]
    fn test_login_request_missing_field() {
        let raw = r#"{"username":"admin"}"#;
        let result = serde_json::from_str::<LoginRequest>(raw);
        assert!(result.is_err());
    }

    #[test]
    fn test_login_response_new() {
        let user = PublicUser {
            id: "user_1".into(),
            username: "admin".into(),
            role: "admin".into(),
        };
        let resp = LoginResponse::new(user.clone(), "jwt_token".into());
        assert!(resp.success);
        assert_eq!(resp.message, "Login successful");
        assert_eq!(resp.user, user);
        assert_eq!(resp.token, "jwt_token");
    }

    #[test]
    fn test_login_response_serialization() {
        let resp = LoginResponse::new(
            PublicUser {
                id: "auth_123".into(),
                username: "admin".into(),
                role: "admin".into(),
            },
            "eyJhbGciOi".into(),
        );
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["success"], true);
        assert_eq!(json["message"], "Login successful");
        assert_eq!(json["user"]["id"], "auth_123");
        assert_eq!(json["user"]["username"], "admin");
        assert_eq!(json["user"]["role"], "admin");
        assert_eq!(json["token"], "eyJhbGciOi");
    }

    #[test]
    fn test_change_password_request_snake_case() {
        let raw = r#"{"current_password":"old123","new_password":"new456"}"#;
        let req: ChangePasswordRequest = serde_json::from_str(raw).unwrap();
        assert_eq!(req.current_password, "old123");
        assert_eq!(req.new_password, "new456");
    }

    #[test]
    fn test_change_password_request_camel_case_rejected() {
        let raw = r#"{"currentPassword":"old","newPassword":"new"}"#;
        let result = serde_json::from_str::<ChangePasswordRequest>(raw);
        assert!(result.is_err());
    }

    #[test]
    fn test_qr_login_request_snake_case() {
        let raw = r#"{"qr_token":"abc123"}"#;
        let req: QrLoginRequest = serde_json::from_str(raw).unwrap();
        assert_eq!(req.qr_token, "abc123");
    }

    #[test]
    fn test_qr_login_request_camel_case_rejected() {
        let raw = r#"{"qrToken":"abc"}"#;
        let result = serde_json::from_str::<QrLoginRequest>(raw);
        assert!(result.is_err());
    }

    #[test]
    fn test_auth_status_response_snake_case() {
        let resp = AuthStatusResponse {
            success: true,
            needs_setup: true,
            user_count: 0,
            is_authenticated: false,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["success"], true);
        assert_eq!(json["needs_setup"], true);
        assert_eq!(json["user_count"], 0);
        assert_eq!(json["is_authenticated"], false);
        // Verify snake_case keys exist, not camelCase
        assert!(json.get("needsSetup").is_none());
        assert!(json.get("userCount").is_none());
        assert!(json.get("isAuthenticated").is_none());
    }

    #[test]
    fn test_auth_status_response_deserialization() {
        let raw = json!({
            "success": true,
            "needs_setup": false,
            "user_count": 3,
            "is_authenticated": true
        });
        let resp: AuthStatusResponse = serde_json::from_value(raw).unwrap();
        assert!(resp.success);
        assert!(!resp.needs_setup);
        assert_eq!(resp.user_count, 3);
        assert!(resp.is_authenticated);
    }

    #[test]
    fn test_refresh_token_request_deserialization() {
        let raw = r#"{"token":"eyJhbGciOiJIUzI1NiJ9"}"#;
        let req: RefreshTokenRequest = serde_json::from_str(raw).unwrap();
        assert_eq!(req.token, "eyJhbGciOiJIUzI1NiJ9");
    }

    #[test]
    fn test_refresh_token_request_missing_token() {
        let raw = r#"{}"#;
        let result = serde_json::from_str::<RefreshTokenRequest>(raw);
        assert!(result.is_err());
    }
}
