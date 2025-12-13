use tokio::net::UnixListener;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use jsonwebtoken::{
    encode, decode,
    Header, Validation,
    EncodingKey, DecodingKey, Algorithm,
};

use anyhow::{Context, Result};
use std::env;

mod common;
use common::Claims;

use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(tag = "cmd")]
enum Request {
    #[serde(rename = "sign")]
    Sign { claims: Claims },

    #[serde(rename = "validate")]
    Validate { token: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    let tmpdir = env::var("TMPDIR").unwrap_or_else(|_| "/tmp".to_string());
    let path = format!("{}/jwt-hs256.sock", tmpdir);
    let _ = std::fs::remove_file(&path);

    let listener = UnixListener::bind(&path)?;
    println!("HS256 signer ready at {}", path);

    let secret = env::var("SECRET").context("SECRET not defined")?;

    loop {
        let (stream, _) = listener.accept().await?;
        let secret = secret.clone();

        tokio::spawn(async move {
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut line = String::new();

            while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                let req: Result<Request, _> = serde_json::from_str(line.trim());

                match req {
                    Ok(Request::Sign { claims }) => {
                        let token = encode(
                            &Header::new(Algorithm::HS256),
                            &claims,
                            &EncodingKey::from_secret(secret.as_bytes()),
                        );

                        match token {
                            Ok(t) => {
                                let _ = w.write_all(format!("TOKEN {}\n", t).as_bytes()).await;
                            }
                            Err(e) => {
                                let _ = w.write_all(format!("ERROR {}\n", e).as_bytes()).await;
                            }
                        }
                    }

                    Ok(Request::Validate { token }) => {
                        let validation = Validation::new(Algorithm::HS256);

                        match decode::<Claims>(
                            &token,
                            &DecodingKey::from_secret(secret.as_bytes()),
                            &validation,
                        ) {
                            Ok(data) => {
                                let claims_json = serde_json::to_string(&data.claims).unwrap();
                                let _ = w.write_all(
                                    format!("VALID {}\n", claims_json).as_bytes()
                                ).await;
                            }
                            Err(e) => {
                                let _ = w.write_all(format!("ERROR {}\n", e).as_bytes()).await;
                            }
                        }
                    }

                    Err(e) => {
                        let _ = w.write_all(format!("ERROR invalid request: {}\n", e).as_bytes()).await;
                    }
                }

                line.clear();
            }
        });
    }
}
