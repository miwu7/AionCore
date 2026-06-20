use sqlx::SqlitePool;

use crate::error::DbError;
use crate::models::ExternalIdentityRow;
use crate::repository::external_identity::{IExternalIdentityRepository, UpsertExternalIdentityParams};

/// SQLite-backed implementation of [`IExternalIdentityRepository`].
#[derive(Clone, Debug)]
pub struct SqliteExternalIdentityRepository {
    pool: SqlitePool,
}

impl SqliteExternalIdentityRepository {
    pub fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }
}

#[async_trait::async_trait]
impl IExternalIdentityRepository for SqliteExternalIdentityRepository {
    async fn upsert(&self, params: UpsertExternalIdentityParams<'_>) -> Result<ExternalIdentityRow, DbError> {
        let id = aionui_common::generate_prefixed_id("extid");
        let now = aionui_common::now_ms();

        sqlx::query(
            "INSERT INTO external_identities \
                (id, user_id, provider, provider_user_id, provider_union_id, provider_org_id, \
                 display_name, email, mobile, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(provider, provider_user_id, provider_org_id) DO UPDATE SET \
                user_id = excluded.user_id, \
                provider_union_id = excluded.provider_union_id, \
                display_name = excluded.display_name, \
                email = excluded.email, \
                mobile = excluded.mobile, \
                updated_at = excluded.updated_at",
        )
        .bind(&id)
        .bind(params.user_id)
        .bind(params.provider)
        .bind(params.provider_user_id)
        .bind(params.provider_union_id)
        .bind(params.provider_org_id)
        .bind(params.display_name)
        .bind(params.email)
        .bind(params.mobile)
        .bind(now)
        .bind(now)
        .execute(&self.pool)
        .await?;

        self.find_by_provider_identity(params.provider, params.provider_user_id, params.provider_org_id)
            .await?
            .ok_or_else(|| DbError::Init("Upsert succeeded but external identity was not found".to_string()))
    }

    async fn find_by_provider_identity(
        &self,
        provider: &str,
        provider_user_id: &str,
        provider_org_id: Option<&str>,
    ) -> Result<Option<ExternalIdentityRow>, DbError> {
        let row = sqlx::query_as::<_, ExternalIdentityRow>(
            "SELECT * FROM external_identities \
             WHERE provider = ? \
               AND provider_user_id = ? \
               AND ((provider_org_id IS NULL AND ? IS NULL) OR provider_org_id = ?)",
        )
        .bind(provider)
        .bind(provider_user_id)
        .bind(provider_org_id)
        .bind(provider_org_id)
        .fetch_optional(&self.pool)
        .await?;

        Ok(row)
    }

    async fn list_by_user(&self, user_id: &str) -> Result<Vec<ExternalIdentityRow>, DbError> {
        let rows = sqlx::query_as::<_, ExternalIdentityRow>(
            "SELECT * FROM external_identities WHERE user_id = ? ORDER BY created_at ASC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows)
    }
}
