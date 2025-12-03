use crate::db::UserRepository;
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use std::env;
use std::fs;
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
    pub fn new(username: String, user_id: String, expiration_hours: i64) -> Self {
        let iat = Utc::now();
        let exp = iat + Duration::hours(expiration_hours);

        Claims {
            sub: username,
            user_id,
            iat: iat.timestamp() as usize,
            exp: exp.timestamp() as usize,
        }
    }
}

pub struct JwtConfig {
    pub private_key: String,
    pub public_key: String,
    pub expiration_hours: i64,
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
        }
    }
}

pub fn create_jwt(username: &str, user_id: &str) -> Result<String, jsonwebtoken::errors::Error> {
    let config = JwtConfig::from_env();

    let claims = Claims::new(
        username.to_string(),
        user_id.to_string(),
        config.expiration_hours,
    );

    let header = Header::new(Algorithm::RS256);

    let private_key = EncodingKey::from_rsa_pem(config.private_key.as_bytes())
        .expect("Invalid RSA private key");

    encode(&header, &claims, &private_key)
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
