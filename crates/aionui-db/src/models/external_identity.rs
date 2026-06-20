use aionui_common::TimestampMs;
use serde::{Deserialize, Serialize};

/// Row mapping for external identity provider bindings.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ExternalIdentityRow {
    pub id: String,
    pub user_id: String,
    pub provider: String,
    pub provider_user_id: String,
    pub provider_union_id: Option<String>,
    pub provider_org_id: Option<String>,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub mobile: Option<String>,
    pub created_at: TimestampMs,
    pub updated_at: TimestampMs,
}
