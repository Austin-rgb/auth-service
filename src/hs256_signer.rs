use tokio::net::UnixListener;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use jsonwebtoken::{encode, Header, EncodingKey};
use anyhow::{Context,Result};
use std::env;
mod common;
use common::Claims;

#[tokio::main]
async fn main() -> Result<()> {
    // Read socket path from environment
let tmpdir = std::env::var("TMPDIR").unwrap();
    let path = format!("{}/jwt-auth.sock",tmpdir);
    let _ = std::fs::remove_file(&path);

    let listener = UnixListener::bind(&path)?;
    println!("Process HS256 signer ready");

    let secret = env::var("SECRET").context("SECRET not defined")?;

    loop {
        let (stream, _) = listener.accept().await?;
let value = secret.clone();
        tokio::spawn(async move {
            let (r, mut w) = stream.into_split();
            let mut reader = BufReader::new(r);
            let mut line = String::new();

            while reader.read_line(&mut line).await.unwrap() > 0 {
                let claims: Claims = serde_json::from_str(&line.trim()).unwrap();
                
                let token = encode(
                    &Header::default(),
                    &claims,
                    &EncodingKey::from_secret(value.as_bytes()),
                ).unwrap();

                w.write_all(format!("TOKEN {}\n", token).as_bytes())
                    .await.unwrap();

                line.clear();
            }
        });
    }
}
