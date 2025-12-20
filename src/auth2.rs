use crate::db::UserRepository;
use sqlx::SqlitePool;
use std::env;
use rand::rngs::OsRng;
use rand::RngCore;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use tokio::net::UnixStream;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use serde_json::json;
use crate::common::Claims;

pub struct AppState {
    pub user_repo: UserRepository,
}

impl AppState {
    pub fn new(pool: SqlitePool) -> Self {
        Self {
            user_repo: UserRepository::new(pool),
        }
    }
}

pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
}

pub struct JwtConfig {

pub access_token_expiry_minutes: i64,
    pub refresh_token_expiry_days: i64,
}

impl JwtConfig {
    pub fn from_env() -> Self {
        
        JwtConfig {
            
access_token_expiry_minutes: env::var("ACCESS_TOKEN_EXPIRY_MINUTES")
                .unwrap_or_else(|_| "15".to_string())
                .parse()
                .unwrap_or(15),
            refresh_token_expiry_days: env::var("REFRESH_TOKEN_EXPIRY_DAYS")
                .unwrap_or_else(|_| "7".to_string())
                .parse()
                .unwrap_or(7),

        }
    }
}

fn signer_socket() -> String {
    let tmpdir = env::var("TMPDIR").unwrap();
format!("{}/jwt-signer.sock", tmpdir)
}

pub fn hash_password(password: &str) -> Result<String, bcrypt::BcryptError> {
    bcrypt::hash(password, bcrypt::DEFAULT_COST)
}

pub fn verify_password(password: &str, hash: &str) -> Result<bool, bcrypt::BcryptError> {
    bcrypt::verify(password, hash)
}


/// Generate a secure random refresh token.
/// 32 bytes → 256-bit token → encoded URL-safe.
pub fn create_refresh_token(_username: &str, _user_id: &str) -> Result<String, jsonwebtoken::errors::Error> {
    let mut bytes = [0u8; 32];      // 256 bits of entropy
    OsRng.fill_bytes(&mut bytes);

    let token = URL_SAFE_NO_PAD.encode(&bytes);

    Ok(token)
}

pub async fn create_token_pair(username: &str, user_id: &str) -> Result<TokenPair, anyhow::Error> {
    let access_token = create_access_token(username, user_id).await?;
    let refresh_token = create_refresh_token(username, user_id)?;
    
    Ok(TokenPair {
        access_token,
        refresh_token,
    })
}

pub async fn create_access_token(username: &str, user_id: &str) -> Result<String, anyhow::Error> {
    let path = signer_socket();

    let stream = UnixStream::connect(&path).await
        .map_err(|e| anyhow::anyhow!("Failed to connect to signer at {}: {}", path, e))?;

    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);

    let claims = Claims::new(username.to_string(), user_id.to_string());

    let request = json!({
        "cmd": "sign",
        "claims": claims
    });

    w.write_all(format!("{}\n", request).as_bytes()).await?;

    let mut response = String::new();
    reader.read_line(&mut response).await?;

    let response = response.trim();

    if let Some(token) = response.strip_prefix("TOKEN ") {
        Ok(token.to_string())
    } else if let Some(err) = response.strip_prefix("ERROR ") {
        Err(anyhow::anyhow!("Signer error: {}", err))
    } else {
        Err(anyhow::anyhow!("Invalid signer response: {}", response))
    }
}
/*
pub async fn validate_jwt(token: &str) -> Result<Claims, anyhow::Error> {
    let path = signer_socket();

    let stream = UnixStream::connect(&path).await?;
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);

    let request = json!({
        "cmd": "validate",
        "token": token
    });

    w.write_all(format!("{}\n", request).as_bytes()).await?;

    let mut response = String::new();
    reader.read_line(&mut response).await?;

    let response = response.trim();

    if let Some(claims_json) = response.strip_prefix("VALID ") {
        let claims: Claims = serde_json::from_str(claims_json)?;
        Ok(claims)
    } else if let Some(err) = response.strip_prefix("ERROR ") {
        Err(anyhow::anyhow!("JWT validation failed: {}", err))
    } else {
        Err(anyhow::anyhow!("Invalid signer response: {}", response))
    }
}
*/
