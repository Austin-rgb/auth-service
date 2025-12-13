use tokio::net::UnixListener;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use jsonwebtoken::{encode, Header, EncodingKey};
use anyhow::{Context, Result};
use std::env;

mod common;
use common::Claims;

#[tokio::main]
async fn main() -> Result<()> {
    // Read socket path
    let path = env::var("SOCK_PATH")
        .context("SOCK_PATH not defined")?;

    // Remove old socket if exists
    let _ = std::fs::remove_file(&path);

    // Bind unix socket
    let listener = UnixListener::bind(&path)?;
    println!("Process C (RS256) ready");

    // Load RSA private key
    let key_path = env::var("KEY_PATH")
        .context("KEY_PATH not defined")?;
    let private_key = std::fs::read(&key_path)
        .context("Failed to read private key")?;

    loop {
        let (stream, _) = listener.accept().await?;
        let key_data = private_key.clone();

        tokio::spawn(async move {
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut line = String::new();

            while let Ok(n) = reader.read_line(&mut line).await {
                if n == 0 {
                    break; // connection closed
                }

                let claims: Claims = match serde_json::from_str(line.trim()) {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = w.write_all(b"ERROR invalid JSON\n").await;
                        eprintln!("Invalid claims: {e}");
                        line.clear();
                        continue;
                    }
                };

                // Create RS256 JWT
                let token = match encode(
                    &Header::new(jsonwebtoken::Algorithm::RS256),
                    &claims,
                    &EncodingKey::from_rsa_pem(&key_data).unwrap(),
                ) {
                    Ok(t) => t,
                    Err(e) => {
                        let _ = w.write_all(b"ERROR signing token\n").await;
                        eprintln!("Token error: {e}");
                        line.clear();
                        continue;
                    }
                };

                // Write token response
                if let Err(_) = w.write_all(format!("TOKEN {}\n", token).as_bytes()).await {
                    break;
                }

                line.clear();
            }
        });
    }
}
