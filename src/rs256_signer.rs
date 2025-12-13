use tokio::net::UnixListener;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use jsonwebtoken::{encode, decode, Header, Validation, Algorithm, EncodingKey, DecodingKey};
use anyhow::{Result, Context};
use serde_json::Value;
use std::env;

mod common;
use common::Claims;

#[tokio::main]
async fn main() -> Result<()> {
    let tmpdir = env::var("TMPDIR").unwrap();
    let socket_path = format!("{}/jwt-signer.sock", tmpdir);
    let _ = std::fs::remove_file(&socket_path);

    let private_key = env::var("RSA_PRIVATE_KEY")
        .context("RSA_PRIVATE_KEY missing")?;
    let public_key = env::var("RSA_PUBLIC_KEY")
        .context("RSA_PUBLIC_KEY missing")?;

    let enc_key = EncodingKey::from_rsa_pem(private_key.as_bytes())?;
    let dec_key = DecodingKey::from_rsa_pem(public_key.as_bytes())?;

    let listener = UnixListener::bind(&socket_path)?;
    println!("RS256 signer listening on {}", socket_path);

    loop {
        let (stream, _) = listener.accept().await?;
        let enc_key = enc_key.clone();
        let dec_key = dec_key.clone();

        tokio::spawn(async move {
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut line = String::new();

            while reader.read_line(&mut line).await.unwrap() > 0 {
                let request: Value = match serde_json::from_str(line.trim()) {
                    Ok(v) => v,
                    Err(_) => {
                        let _ = w.write_all(b"ERROR Invalid JSON\n").await;
                        line.clear();
                        continue;
                    }
                };

                match request["cmd"].as_str() {
                    Some("sign") => {
                        let claims: Claims =
                            match serde_json::from_value(request["claims"].clone()) {
                                Ok(c) => c,
                                Err(_) => {
                                    let _ = w.write_all(b"ERROR Invalid claims\n").await;
                                    line.clear();
                                    continue;
                                }
                            };

                        let token = encode(
                            &Header::new(Algorithm::RS256),
                            &claims,
                            &enc_key,
                        );

                        match token {
                            Ok(t) => {
                                let _ = w
                                    .write_all(format!("TOKEN {}\n", t).as_bytes())
                                    .await;
                            }
                            Err(e) => {
                                let _ = w
                                    .write_all(format!("ERROR {}\n", e).as_bytes())
                                    .await;
                            }
                        }
                    }

                    Some("validate") => {
                        let token = request["token"].as_str().unwrap_or("");

                        let validation = Validation::new(Algorithm::RS256);

                        match decode::<Claims>(token, &dec_key, &validation) {
                            Ok(data) => {
                                let claims_json =
                                    serde_json::to_string(&data.claims).unwrap();
                                let _ = w
                                    .write_all(format!("VALID {}\n", claims_json).as_bytes())
                                    .await;
                            }
                            Err(e) => {
                                let _ = w
                                    .write_all(format!("ERROR {}\n", e).as_bytes())
                                    .await;
                            }
                        }
                    }

                    _ => {
                        let _ = w.write_all(b"ERROR Unknown command\n").await;
                    }
                }

                line.clear();
            }
        });
    }
}
