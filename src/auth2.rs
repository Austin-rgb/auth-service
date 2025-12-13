use crate::db::UserRepository;
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use std::env;
use rand::rngs::OsRng;
use rand::RngCore;
use uuid::Uuid;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use tokio::net::UnixStream;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use serde_json::json;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub user_id: String,
    pub token_type: String, // "access" or "refresh"
    pub exp: usize,
    pub iat: usize,
    pub jti: String, // new: unique token id (uuid)
}

impl Claims {

pub fn new(username: String, user_id: String) -> Self {
        let iat = Utc::now();
        let exp = iat + Duration::minutes(15); // Access token: 15 minutes

        Claims {
            sub: username,
            user_id,
            token_type: "access".to_string(),
            iat: iat.timestamp() as usize,
            exp: exp.timestamp() as usize,
            jti: Uuid::new_v4().to_string()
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
    // Read socket path from environment
    let path = std::env::var("F_SOCKET_PATH")
        .unwrap_or_else(|_| "/tmp/f_service.sock".to_string());

    // Connect to the signer process (B or C)
    let stream = UnixStream::connect(&path).await
        .map_err(|e| anyhow::anyhow!("Failed to connect to signer at {}: {}", path, e))?;

    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let mut response = String::new();

    // Create claims
    let claims = Claims::new(username.to_string(), user_id.to_string());
    let claims_json = serde_json::to_string(&claims)?;

    // Send claims to signer process
    w.write_all(format!("{}\n", claims_json).as_bytes()).await?;

    // Read the token response
    reader.read_line(&mut response).await?;

    let token = response.trim();
    if token.starts_with("TOKEN ") {
        Ok(token[6..].to_string()) // Strip "TOKEN " prefix
    } else {
        Err(anyhow::anyhow!("Invalid token response from signer: {}", token))
    }
}

pub async fn validate_jwt(token: &str) -> Result<Claims, anyhow::Error> {
    let path = std::env::var("F_SOCKET_PATH")
        .unwrap_or_else(|_| "/tmp/f_service.sock".to_string());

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

    let resp: serde_json::Value = serde_json::from_str(&response)?;
// Extract error message as owned string
let error_message = resp["error"]
    .as_str()
    .unwrap_or("Unknown error")
    .to_string();


    if !resp["ok"].as_bool().unwrap_or(false) {
        return Err(anyhow::anyhow!(error_message));
    }

    let claims: Claims = serde_json::from_value(resp["claims"].clone())?;

    Ok(claims)
}
