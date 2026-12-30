//! SQLite peer for the opt-in Go integration test.
use laravel::{
    Application,
    auth::{Authenticatable, UserProvider},
    hash::PasswordHash,
    testing::MakesHttpRequests,
};
use laravel_rust_mcp_oauth::{McpAuthenticate, McpOAuth, McpOAuthServiceProvider};
use serde_json::{Value, json};

#[derive(Clone)]
struct User;
impl Authenticatable for User {
    type Id = String;
    fn auth_id(&self) -> String {
        "fixture".into()
    }
    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }
    fn remember_token(&self) -> Option<&str> {
        None
    }
}

struct Users;
impl UserProvider for Users {
    type User = User;
    async fn find(&self, id: &String) -> laravel::Result<Option<User>> {
        Ok((id == "fixture").then_some(User))
    }
    async fn find_for_login(&self, _: &str) -> laravel::Result<Option<User>> {
        Ok(None)
    }
    async fn update_password(&self, _: &User, _: &PasswordHash) -> laravel::Result<()> {
        Ok(())
    }
    async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> {
        Ok(())
    }
}

async fn mcp() -> &'static str {
    "ok"
}

#[tokio::main]
async fn main() {
    let path = std::env::args().nth(1).unwrap();
    let action = std::env::args().nth(2).unwrap();
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_env("DATABASE_URL", &format!("sqlite://{path}"))
        .with_env("DB_MAX_CONNECTIONS", "1")
        .with_env("APP_URL", "https://app.example")
        .with_env("CACHE_STORE", "memory")
        .with_env("MCP_OAUTH_MIGRATIONS", "false")
        .with_providers(|providers| {
            providers.add(McpOAuthServiceProvider::<Users>::new());
        })
        .with_services(|app| {
            app.instance(Users);
        })
        .with_routing(|routes, _| {
            routes.routes(|route| {
                route
                    .post("/mcp", mcp)
                    .middleware(McpAuthenticate::<User>::new().require_scopes(["mcp"]));
            });
        })
        .create();
    let input: Value = serde_json::from_reader(std::io::stdin()).unwrap();
    let field = |key: &str| input[key].as_str().unwrap();
    let result = match action.as_str() {
        "issue" => app.scope(async || {
            let pair = McpOAuth::testing().token_for(&User).await.unwrap();
            json!({"Access":pair.access, "Refresh":pair.refresh, "ClientID":pair.client_id, "GrantID":pair.grant_id})
        }).await,
        "rotate" => {
            app.post("/mcp").token(field("Access")).await.assert_ok();
            let response = app.post("/oauth/token").form([
                ("grant_type","refresh_token"), ("client_id",field("ClientID")), ("refresh_token",field("Refresh"))
            ]).await;
            response.assert_ok();
            let data = response.json();
            json!({"Access":data["access_token"],"Refresh":data["refresh_token"],"ClientID":input["ClientID"],"GrantID":input["GrantID"]})
        }
        "revoke" => {
            app.post("/mcp").token(field("Access")).await.assert_ok();
            app.scope(async || { assert!(McpOAuth::revoke(field("GrantID"), &User).await.unwrap()); }).await;
            Value::Null
        }
        "revoked" => {
            app.post("/mcp").token(field("Access")).await.assert_unauthorized();
            Value::Null
        }
        _ => panic!("unknown test action"),
    };
    serde_json::to_writer(std::io::stdout(), &result).unwrap();
}
