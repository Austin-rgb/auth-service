// main.rs
use dotenvy::dotenv;
use actix_web::{ App, HttpServer, middleware};
use ferrumec::di::inject as run_async;
use auth::{Module};
// 1. Import tracing-subscriber
use tracing_subscriber::{fmt, prelude::*, EnvFilter};

#[actix_web::main]
async fn main() -> std::io::Result<()> {
dotenv().ok();
    // 2. Initialize tracing-subscriber instead of env_logger
    tracing_subscriber::registry()
        .with(fmt::layer())
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| {
            "info".into()
        }))
        .init();

    tracing::info!("Starting Notification Preferences Service...");

    let notifications_module = match run_async(Module::new).await {
        Ok(r) => r.await,
        Err(e) => {
            tracing::error!("Error in initializing module: {e}");
            panic!()
        }
    };

    HttpServer::new(move || {
        App::new()
            .wrap(middleware::Logger::default()) // Logs HTTP requests
            .wrap(middleware::Compress::default())
            .configure(|cfg| {
                notifications_module.config(cfg, "/api");
            })
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}

