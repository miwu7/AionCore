use crate::error::DbError;
use crate::models::ExternalIdentityRow;

/// External identity provider binding data access abstraction.
#[async_trait::async_trait]
pub trait IExternalIdentityRepository: Send + Sync {
    /// Inserts or updates an external identity binding.
    async fn upsert(&self, params: UpsertExternalIdentityParams<'_>) -> Result<ExternalIdentityRow, DbError>;

    /// Finds a binding by provider identity.
    async fn find_by_provider_identity(
        &self,
        provider: &str,
        provider_user_id: &str,
        provider_org_id: Option<&str>,
    ) -> Result<Option<ExternalIdentityRow>, DbError>;

    /// Lists all external identities bound to a user.
    async fn list_by_user(&self, user_id: &str) -> Result<Vec<ExternalIdentityRow>, DbError>;
}

/// Parameters for inserting or updating an external identity binding.
#[derive(Debug)]
pub struct UpsertExternalIdentityParams<'a> {
    pub user_id: &'a str,
    pub provider: &'a str,
    pub provider_user_id: &'a str,
    pub provider_union_id: Option<&'a str>,
    pub provider_org_id: Option<&'a str>,
    pub display_name: Option<&'a str>,
    pub email: Option<&'a str>,
    pub mobile: Option<&'a str>,
}
