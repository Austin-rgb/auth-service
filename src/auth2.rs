use crate::db::UserRepository;
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use rand::{distributions::Alphanumeric, Rng};
use std::env;
use std::fs;
use crate::db;
use rand::rngs::OsRng;
use rand::RngCore;
use uuid::Uuid;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};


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

pub fn new_access_token(username: String, user_id: String) -> Self {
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
    pub private_key: String,
    pub public_key: String,
    pub expiration_hours: i64,
pub access_token_expiry_minutes: i64,
    pub refresh_token_expiry_days: i64,
}

impl JwtConfig {
    pub fn from_env() -> Self {
        let private_path = env::var("JWT_PRIVATE_KEY")
            .expect("Missing JWT_PRIVATE_KEY env variable (RSA private key PEM)");
        let private = fs::read_to_string(&private_path).expect("Failed to read private key file");

        let public_path = env::var("JWT_PUBLIC_KEY")
            .expect("Missing JWT_PUBLIC_KEY env variable (RSA public key PEM)");

        let public = fs::read_to_string(&public_path).expect("Failed to read private key file");

        JwtConfig {
            private_key: private,
            public_key: public,
            expiration_hours: env::var("JWT_EXPIRATION_HOURS")
                .unwrap_or_else(|_| "24".to_string())
                .parse()
                .unwrap_or(24),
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


pub fn validate_jwt(token: &str) -> Result<Claims, jsonwebtoken::errors::Error> {
    let config = JwtConfig::from_env();

    let public_key = DecodingKey::from_rsa_pem(config.public_key.as_bytes())
        .expect("Invalid RSA public key");

    let validation = Validation::new(Algorithm::RS256);

    decode::<Claims>(token, &public_key, &validation).map(|data| data.claims)
}

pub fn hash_password(password: &str) -> Result<String, bcrypt::BcryptError> {
    bcrypt::hash(password, bcrypt::DEFAULT_COST)
}

pub fn verify_password(password: &str, hash: &str) -> Result<bool, bcrypt::BcryptError> {
    bcrypt::verify(password, hash)
}

pub fn generate_refresh_token_string() -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(64)
        .map(char::from)
        .collect()
}

pub fn create_access_token(username: &str, user_id: &str) -> Result<String, jsonwebtoken::errors::Error> {
    let config = JwtConfig::from_env();
    let claims = Claims::new_access_token(username.to_string(), user_id.to_string());
    let header = Header::new(Algorithm::RS256);

    let private_key = EncodingKey::from_rsa_pem(config.private_key.as_bytes())
        .expect("Invalid RSA private key");

    encode(
        &header,
        &claims,
        &private_key,
    )
}


/// Generate a secure random refresh token.
/// 32 bytes → 256-bit token → encoded URL-safe.
pub fn create_refresh_token(_username: &str, _user_id: &str) -> Result<String, jsonwebtoken::errors::Error> {
    let mut bytes = [0u8; 32];      // 256 bits of entropy
    OsRng.fill_bytes(&mut bytes);

    let token = URL_SAFE_NO_PAD.encode(&bytes);

    Ok(token)
}

pub fn create_token_pair(username: &str, user_id: &str) -> Result<TokenPair, jsonwebtoken::errors::Error> {
    let access_token = create_access_token(username, user_id)?;
    let refresh_token = create_refresh_token(username, user_id)?;
    
    Ok(TokenPair {
        access_token,
        refresh_token,
    })
}

pub fn validate_access_token(token: &str) -> Result<Claims, jsonwebtoken::errors::Error> {
    validate_token(token, "access")
}


pub fn validate_token(token: &str, expected_type: &str) -> Result<Claims, jsonwebtoken::errors::Error> {
    let config = JwtConfig::from_env();
    
    let validation = Validation::new(Algorithm::RS256);
    let decoded = decode::<Claims>(
        token,
        &DecodingKey::from_rsa_pem(&config.public_key.as_bytes()).expect("Invalid rsa public key"),
        &validation,
    )?;
    
    // Check token type
    if decoded.claims.token_type != expected_type {
        return Err(jsonwebtoken::errors::ErrorKind::InvalidToken.into());
    }
    
    Ok(decoded.claims)
}
