use aionui_db::{
    IExternalIdentityRepository, SqliteExternalIdentityRepository, UpsertExternalIdentityParams, init_database_memory,
};

async fn repo() -> (SqliteExternalIdentityRepository, aionui_db::Database) {
    let db = init_database_memory().await.unwrap();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, created_at, updated_at) \
         VALUES ('u_ding', 'dinguser', 'h', 1, 1)",
    )
    .execute(db.pool())
    .await
    .unwrap();
    (SqliteExternalIdentityRepository::new(db.pool().clone()), db)
}

fn dingtalk_identity(display_name: &'static str) -> UpsertExternalIdentityParams<'static> {
    UpsertExternalIdentityParams {
        user_id: "u_ding",
        provider: "dingtalk",
        provider_user_id: "ding_user_1",
        provider_union_id: Some("union_1"),
        provider_org_id: Some("corp_1"),
        display_name: Some(display_name),
        email: None,
        mobile: None,
    }
}

#[tokio::test]
async fn upsert_allows_lookup_by_provider_identity() {
    let (repo, _db) = repo().await;

    repo.upsert(dingtalk_identity("Alice")).await.unwrap();

    let found = repo
        .find_by_provider_identity("dingtalk", "ding_user_1", Some("corp_1"))
        .await
        .unwrap()
        .unwrap();

    assert_eq!(found.user_id, "u_ding");
    assert_eq!(found.provider, "dingtalk");
    assert_eq!(found.display_name.as_deref(), Some("Alice"));
}

#[tokio::test]
async fn list_by_user_returns_bound_identities() {
    let (repo, _db) = repo().await;

    repo.upsert(dingtalk_identity("Alice")).await.unwrap();

    let identities = repo.list_by_user("u_ding").await.unwrap();

    assert_eq!(identities.len(), 1);
    assert_eq!(identities[0].provider_user_id, "ding_user_1");
}

#[tokio::test]
async fn upsert_updates_existing_identity_profile() {
    let (repo, _db) = repo().await;

    let created = repo.upsert(dingtalk_identity("Alice")).await.unwrap();
    let updated = repo.upsert(dingtalk_identity("Alice Zhang")).await.unwrap();

    assert_eq!(updated.id, created.id);
    assert_eq!(updated.display_name.as_deref(), Some("Alice Zhang"));

    let identities = repo.list_by_user("u_ding").await.unwrap();
    assert_eq!(identities.len(), 1);
}
