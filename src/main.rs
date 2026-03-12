use axum::{
    extract::{Request, State},
    http::{header, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use axum_server::tls_rustls::RustlsConfig;
use tower_http::{
    compression::CompressionLayer,
    cors::{AllowOrigin, CorsLayer},
    services::ServeFile,
    set_header::SetResponseHeaderLayer,
};
use sqlx::{sqlite::SqlitePoolOptions, Row, SqlitePool};
use serde::{Deserialize, Serialize};
use validator::{Validate, ValidationError};
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use rand::Rng;
use serde_json::json;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Clone)]
pub struct AppContext {
    pub db: SqlitePool,
    pub jwt_secret: String,
}

pub struct AuthSystem;

impl AuthSystem {
    pub async fn init_database(db_url: &str) -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect(db_url)
            .await
            .expect("Failed to connect to SQLite");

        sqlx::query("PRAGMA journal_mode=WAL;")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("PRAGMA synchronous=NORMAL;")
            .execute(&pool)
            .await
            .unwrap();

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                is_active BOOLEAN NOT NULL DEFAULT 1,
                token_version INTEGER NOT NULL DEFAULT 1
            );",
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS pending_activations (
                email TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                code TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );",
        )
        .execute(&pool)
        .await
        .unwrap();

        pool
    }

    pub fn get_cors_layer() -> CorsLayer {
        CorsLayer::new()
            .allow_origin(AllowOrigin::mirror_request())
            .allow_methods([Method::GET, Method::POST, Method::DELETE])
            .allow_headers([
                header::CONTENT_TYPE,
                header::AUTHORIZATION,
                header::HeaderName::from_static("x-requested-with"),
            ])
            .allow_credentials(true)
    }

    pub async fn get_tls_config() -> RustlsConfig {
        RustlsConfig::from_pem_file(
            PathBuf::from("localhost.pem"),
            PathBuf::from("localhost-key.pem"),
        )
        .await
        .expect("Failed to load TLS certificates")
    }
}

pub enum ProtocolError {
    BadRequest(String),
    Unauthorized,
    Internal,
    Validation(String),
}

impl ProtocolError {
    fn internal<E: std::fmt::Display>(err: E) -> Self {
        tracing::error!("Internal Protocol Error: {}", err);
        Self::Internal
    }
}

impl IntoResponse for ProtocolError {
    fn into_response(self) -> Response {
        let (status, msg) = match self {
            Self::BadRequest(m) => (StatusCode::BAD_REQUEST, m),
            Self::Validation(m) => (StatusCode::UNPROCESSABLE_ENTITY, m),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "Access Denied".to_string()),
            Self::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "Node Error".to_string()),
        };
        (status, Json(json!({ "error": msg }))).into_response()
    }
}

fn validate_password(password: &str) -> Result<(), ValidationError> {
    if password.len() < 8 {
        return Err(ValidationError::new("too_short"));
    }
    let has_alpha = password.chars().any(|c| c.is_alphabetic());
    let has_digit = password.chars().any(|c| c.is_numeric());
    if !has_alpha || !has_digit {
        return Err(ValidationError::new("invalid_format"));
    }
    Ok(())
}

#[derive(Deserialize, Validate)]
pub struct RegisterPayload {
    #[validate(length(min = 3, max = 20))]
    pub username: String,
    #[validate(email)]
    pub email: String,
    #[validate(
        custom(function = "validate_password", message = "Needs letters, numbers, min 8 chars")
    )]
    pub password: String,
    pub confirm_password: String,
}

#[derive(Deserialize, Validate)]
pub struct VerifyPayload {
    #[validate(email)]
    pub email: String,
    #[validate(length(equal = 6))]
    pub code: String,
}

#[derive(Deserialize)]
pub struct LoginPayload {
    pub username: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct UserProfile {
    pub username: String,
    pub email: String,
    pub status: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AuthClaims {
    pub sub: String,
    pub exp: usize,
    pub tv: i64,
}

async fn csrf_guard(req: Request, next: Next) -> Result<Response, StatusCode> {
    if req.method() == Method::POST || req.method() == Method::PUT || req.method() == Method::DELETE {
        if req.headers().get("X-Requested-With").map(|v| v.as_bytes()) != Some(b"XMLHttpRequest") {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    Ok(next.run(req).await)
}

async fn handle_register(
    State(ctx): State<AppContext>,
    Json(req): Json<RegisterPayload>,
) -> Result<StatusCode, ProtocolError> {
    req.validate().map_err(|e| ProtocolError::Validation(e.to_string()))?;
    if req.password != req.confirm_password {
        return Err(ProtocolError::BadRequest("Passwords mismatch".to_string()));
    }

    let exists = sqlx::query("SELECT 1 FROM users WHERE email = ? OR username = ?")
        .bind(&req.email)
        .bind(&req.username)
        .fetch_optional(&ctx.db)
        .await
        .map_err(ProtocolError::internal)?;

    if exists.is_some() {
        return Err(ProtocolError::BadRequest("User already exists".to_string()));
    }

    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(req.password.as_bytes(), &salt)
        .map_err(ProtocolError::internal)?
        .to_string();
    let code: String = (0..6)
        .map(|_| rand::thread_rng().gen_range(0..10).to_string())
        .collect();
    let exp = (Utc::now() + Duration::minutes(15)).timestamp();

    sqlx::query(
        "INSERT INTO pending_activations (email, username, password_hash, code, expires_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(email) DO UPDATE SET username=excluded.username, password_hash=excluded.password_hash, code=excluded.code, expires_at=excluded.expires_at",
    )
    .bind(&req.email)
    .bind(&req.username)
    .bind(&hash)
    .bind(&code)
    .bind(exp)
    .execute(&ctx.db)
    .await
    .map_err(ProtocolError::internal)?;

    tracing::info!("Verification code for {}: {}", req.email, code);
    Ok(StatusCode::ACCEPTED)
}

async fn handle_verify(
    State(ctx): State<AppContext>,
    jar: CookieJar,
    Json(req): Json<VerifyPayload>,
) -> Result<(CookieJar, StatusCode), ProtocolError> {
    let row = sqlx::query("SELECT * FROM pending_activations WHERE email = ?")
        .bind(&req.email)
        .fetch_optional(&ctx.db)
        .await
        .map_err(ProtocolError::internal)?
        .ok_or(ProtocolError::BadRequest("Invalid session".to_string()))?;

    if Utc::now().timestamp() > row.get::<i64, _>("expires_at") {
        return Err(ProtocolError::BadRequest("Code expired".to_string()));
    }
    if row.get::<String, _>("code") != req.code {
        return Err(ProtocolError::BadRequest("Invalid code".to_string()));
    }

    let mut tx = ctx.db.begin().await.map_err(ProtocolError::internal)?;
    sqlx::query("INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)")
        .bind(row.get::<String, _>("username"))
        .bind(&req.email)
        .bind(row.get::<String, _>("password_hash"))
        .execute(&mut *tx)
        .await
        .map_err(ProtocolError::internal)?;

    sqlx::query("DELETE FROM pending_activations WHERE email = ?")
        .bind(&req.email)
        .execute(&mut *tx)
        .await
        .map_err(ProtocolError::internal)?;

    tx.commit().await.map_err(ProtocolError::internal)?;

    let exp = (Utc::now() + Duration::days(7)).timestamp() as usize;
    let token = encode(
        &Header::default(),
        &AuthClaims {
            sub: row.get::<String, _>("username"),
            exp,
            tv: 1,
        },
        &EncodingKey::from_secret(ctx.jwt_secret.as_bytes()),
    )
    .map_err(ProtocolError::internal)?;

    let cookie = Cookie::build(("jwt", token))
        .http_only(true)
        .path("/")
        .same_site(SameSite::Strict)
        .max_age(time::Duration::days(7))
        .secure(true)
        .build();

    Ok((jar.add(cookie), StatusCode::OK))
}

async fn handle_login(
    State(ctx): State<AppContext>,
    jar: CookieJar,
    Json(req): Json<LoginPayload>,
) -> Result<(CookieJar, StatusCode), ProtocolError> {
    let row = sqlx::query("SELECT * FROM users WHERE username = ?")
        .bind(&req.username)
        .fetch_optional(&ctx.db)
        .await
        .map_err(ProtocolError::internal)?
        .ok_or(ProtocolError::Unauthorized)?;

    let hash_str: String = row.get("password_hash");
    let hash = PasswordHash::new(&hash_str).map_err(ProtocolError::internal)?;

    Argon2::default()
        .verify_password(req.password.as_bytes(), &hash)
        .map_err(|_| ProtocolError::Unauthorized)?;

    let tv: i64 = row.get("token_version");
    let exp = (Utc::now() + Duration::days(7)).timestamp() as usize;
    let token = encode(
        &Header::default(),
        &AuthClaims {
            sub: req.username,
            exp,
            tv,
        },
        &EncodingKey::from_secret(ctx.jwt_secret.as_bytes()),
    )
    .map_err(ProtocolError::internal)?;

    let cookie = Cookie::build(("jwt", token))
        .http_only(true)
        .path("/")
        .same_site(SameSite::Strict)
        .max_age(time::Duration::days(7))
        .secure(true)
        .build();

    Ok((jar.add(cookie), StatusCode::OK))
}

async fn handle_profile(
    State(ctx): State<AppContext>,
    jar: CookieJar,
) -> Result<Json<UserProfile>, ProtocolError> {
    let token = jar
        .get("jwt")
        .map(|c| c.value())
        .ok_or(ProtocolError::Unauthorized)?;
    let decoded = decode::<AuthClaims>(
        token,
        &DecodingKey::from_secret(ctx.jwt_secret.as_bytes()),
        &Validation::default(),
    )
    .map_err(|_| ProtocolError::Unauthorized)?;

    let row = sqlx::query("SELECT username, email, token_version FROM users WHERE username = ?")
        .bind(&decoded.claims.sub)
        .fetch_one(&ctx.db)
        .await
        .map_err(|_| ProtocolError::Unauthorized)?;

    let current_tv: i64 = row.get("token_version");
    if current_tv != decoded.claims.tv {
        return Err(ProtocolError::Unauthorized);
    }

    Ok(Json(UserProfile {
        username: row.get("username"),
        email: row.get("email"),
        status: "Authorized".to_string(),
    }))
}

async fn handle_logout(
    State(ctx): State<AppContext>,
    jar: CookieJar,
) -> Result<CookieJar, ProtocolError> {
    if let Some(token) = jar.get("jwt").map(|c| c.value()) {
        if let Ok(decoded) = decode::<AuthClaims>(
            token,
            &DecodingKey::from_secret(ctx.jwt_secret.as_bytes()),
            &Validation::default(),
        ) {
            let _ = sqlx::query("UPDATE users SET token_version = token_version + 1 WHERE username = ?")
                .bind(&decoded.claims.sub)
                .execute(&ctx.db)
                .await;
        }
    }
    Ok(jar.remove(Cookie::build(("jwt", "")).path("/").build()))
}

async fn handle_delete_account(
    State(ctx): State<AppContext>,
    jar: CookieJar,
) -> Result<CookieJar, ProtocolError> {
    let token = jar
        .get("jwt")
        .map(|c| c.value())
        .ok_or(ProtocolError::Unauthorized)?;

    let decoded = decode::<AuthClaims>(
        token,
        &DecodingKey::from_secret(ctx.jwt_secret.as_bytes()),
        &Validation::default(),
    )
    .map_err(|_| ProtocolError::Unauthorized)?;

    let username = decoded.claims.sub;

    let mut tx = ctx.db.begin().await.map_err(ProtocolError::internal)?;
    let result = sqlx::query("DELETE FROM users WHERE username = ?")
        .bind(&username)
        .execute(&mut *tx)
        .await
        .map_err(ProtocolError::internal)?;

    if result.rows_affected() == 0 {
        return Err(ProtocolError::Unauthorized);
    }

    tx.commit().await.map_err(ProtocolError::internal)?;

    Ok(jar.remove(Cookie::build(("jwt", "")).path("/").build()))
}

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt::init();

    let db_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let jwt_secret = std::env::var("JWT_SECRET").expect("JWT_SECRET must be set");

    let pool = AuthSystem::init_database(&db_url).await;
    let config = AuthSystem::get_tls_config().await;
    let cors = AuthSystem::get_cors_layer();

    let api_routes = Router::new()
        .route("/register", post(handle_register))
        .route("/verify", post(handle_verify))
        .route("/login", post(handle_login))
        .route("/logout", post(handle_logout))
        .route("/profile", get(handle_profile))
        .route("/account", delete(handle_delete_account))
        .route_layer(middleware::from_fn(csrf_guard));

    let app = Router::new()
        .route_service("/", ServeFile::new("static/index.html"))
        .nest("/api", api_routes)
        .layer(CompressionLayer::new())
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        ))
        .layer(cors)
        .with_state(AppContext { db: pool, jwt_secret });

    let addr = SocketAddr::from(([0, 0, 0, 0], 3000));
    tracing::info!("--- SECURE PROTOCOL NODE DEPLOYED ---");
    tracing::info!("Target: https://{}", addr);

    axum_server::bind_rustls(addr, config)
        .serve(app.into_make_service())
        .await
        .unwrap();
}