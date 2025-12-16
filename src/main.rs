use actix_web::{web, App, HttpServer};
use dotenv::dotenv;
use sqlx::sqlite::SqlitePoolOptions;
use std::env;
use std::fs;

mod common;
mod auth2;
mod db;
mod handlers;
mod middleware;
mod models;

use auth2::AppState;
use handlers::{login, protected, register};

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    dotenv().ok();
    env_logger::init();

    // Database connection
    let database_url = env::var("DATABASE_URL")
        .unwrap_or_else(|_| "sqlite:auth.db".to_string());

    if !std::path::Path::new(&database_url).exists() {
        fs::File::create(&database_url)
            .expect("Failed to create database file");
    }

    println!("Connecting to database: {}", database_url);

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .connect(&database_url)
        .await
        .expect("Failed to create database pool");

    // Initialize database schema
    let app_state = AppState::new(pool.clone());
    app_state
        .user_repo
        .init()
        .await
        .expect("Failed to initialize database");

    let host = env::var("HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let port = env::var("PORT").unwrap_or_else(|_| "8080".to_string());
    let bind_address = format!("{}:{}", host, port);

    println!("Starting server on http://{}", bind_address);

    HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(AppState::new(pool.clone())))
            .service(
                web::scope("/api")
                    // 🔓 PUBLIC AUTH ROUTES
                    .service(
                        web::scope("/auth")
                            .route("/register", web::post().to(register))
                            .route("/login", web::post().to(login))
                            .route("/refresh", web::post().to(handlers::refresh))
                            .route("/logout", web::post().to(handlers::logout))
                            .route(
                                "/request_password_reset",
                                web::post().to(handlers::request_password_reset),
                            )
                            .route(
                                "/confirm_password_reset",
                                web::post().to(handlers::confirm_password_reset),
                            ),
                    )
                    // 🔐 PROTECTED ROUTES
                    .service(
                        web::scope("")
                            .wrap(middleware::Auth)
                            .route("/protected", web::get().to(protected))
                            .route(
                                "/change_password",
                                web::post().to(handlers::change_password),
                            ),
                    ),
            )
    })
    .bind(&bind_address)?
    .run()
    .await
}
