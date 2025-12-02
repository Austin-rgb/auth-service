use crate::db::UserRepository;
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use std::env;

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
    pub exp: usize,
    pub iat: usize,
}

impl Claims {
    pub fn new(username: String, user_id: String) -> Self {
        let iat = Utc::now();
        let exp = iat + Duration::hours(24);

        Claims {
            sub: username,
            user_id,
            iat: iat.timestamp() as usize,
            exp: exp.timestamp() as usize,
        }
    }
}

pub struct JwtConfig {
    pub secret: String,
    pub expiration_hours: i64,
}

impl JwtConfig {
    pub fn from_env() -> Self {
        JwtConfig {
            secret: env::var("JWT_SECRET").unwrap_or_else(|_| {
                let default_secret = "my-super-secret-key-change-in-production".to_string();
                println!("Warning: Using default JWT secret. Set JWT_SECRET environment variable in production.");
                default_secret
            }),
            expiration_hours: env::var("JWT_EXPIRATION_HOURS")
                .unwrap_or_else(|_| "24".to_string())
                .parse()
                .unwrap_or(24),
        }
    }
}

pub fn create_jwt(username: &str, user_id: &str) -> Result<String, jsonwebtoken::errors::Error> {
    let config = JwtConfig::from_env();
    let claims = Claims::new(username.to_string(), user_id.to_string());
    
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(config.secret.as_bytes()),
    )
}

pub fn validate_jwt(token: &str) -> Result<Claims, jsonwebtoken::errors::Error> {
    let config = JwtConfig::from_env();
    
    decode::<Claims>(
        token,
        &DecodingKey::from_secret(config.secret.as_bytes()),
        &Validation::default(),
    )
    .map(|data| data.claims)
}

pub fn hash_password(password: &str) -> Result<String, bcrypt::BcryptError> {
    bcrypt::hash(password, bcrypt::DEFAULT_COST)
}

pub fn verify_password(password: &str, hash: &str) -> Result<bool, bcrypt::BcryptError> {
    bcrypt::verify(password, hash)
}
