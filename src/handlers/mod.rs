use actix_web::{web, HttpResponse, Responder};
use crate::auth2;
use crate::common::Claims;
use crate::db::DbError;
use crate::models::{ApiResponse, LoginRequest, LoginResponse, LogoutRequest, LogoutResponse, RefreshRequest, RefreshResponse, ProtectedResponse, RegisterRequest};

pub async fn register(
    data: web::Data<auth2::AppState>,
    req: web::Json<RegisterRequest>,
) -> impl Responder {
    // Validate input
    if req.username.is_empty() || req.password.is_empty() {
        return HttpResponse::BadRequest()
            .json(ApiResponse::<()>::error("Username and password are required"));
    }
    
    if req.password.len() < 6 {
        return HttpResponse::BadRequest()
            .json(ApiResponse::<()>::error("Password must be at least 6 characters"));
    }
    
    // Hash password
    let password_hash = match auth2::hash_password(&req.password) {
        Ok(hash) => hash,
        Err(_) => {
            return HttpResponse::InternalServerError()
                .json(ApiResponse::<()>::error("Failed to hash password"))
        }
    };
    
    // Create user in database
    match data.user_repo.create_user(&req.username, &password_hash).await {
        Ok(user) => {
            println!("User created: {}", user.username);
            HttpResponse::Created().json(ApiResponse::success(
                (),
                &format!("User '{}' registered successfully", req.username),
            ))
        }
        Err(DbError::UserExists) => {
            HttpResponse::Conflict().json(ApiResponse::<()>::error("Username already exists"))
        }
        Err(e) => {
            println!("Database error: {:?}", e);
            HttpResponse::InternalServerError().json(ApiResponse::<()>::error("Database error"))
        }
    }
}

pub async fn login(
    data: web::Data<auth2::AppState>,
    req: web::Json<LoginRequest>,
) -> impl Responder {
    // Validate input
    if req.username.is_empty() || req.password.is_empty() {
        return HttpResponse::BadRequest()
            .json(ApiResponse::<()>::error("Username and password are required"));
    }
    
    // Get user from database
    let user = match data.user_repo.get_user_by_username(&req.username).await {
        Ok(user) => user,
        Err(DbError::UserNotFound) => {
            return HttpResponse::Unauthorized()
                .json(ApiResponse::<()>::error("Invalid credentials"))
        }
        Err(e) => {
            println!("Database error: {:?}", e);
            return HttpResponse::InternalServerError()
                .json(ApiResponse::<()>::error("Database error"));
        }
    };
    
    // Verify password
    match auth2::verify_password(&req.password, &user.password_hash) {
        Ok(is_valid) => {
            if !is_valid {
                return HttpResponse::Unauthorized()
                    .json(ApiResponse::<()>::error("Invalid credentials"));
            }
            
            // Create JWT token
            match auth2::create_token_pair(&user.username, &user.id).await {
                Ok(token) => {
                    let config = auth2::JwtConfig::from_env();
                    let _ = data.user_repo.create_refresh_token(
                                    &user.id,
                                    &token.refresh_token,
                                    config.refresh_token_expiry_days,
                                ).await;
                    
                    HttpResponse::Ok().json(ApiResponse::success(
                        LoginResponse {
                            access_token: token.access_token,
                                refresh_token: token.refresh_token,
                                token_type: "Bearer".to_string(),
                                expires_in: config.access_token_expiry_minutes as u64 * 60, // Convert to seconds
 },
                        "Login successful",
                    ))
                }
                Err(e) => {
                    println!("JWT creation error: {:?}", e);
                    HttpResponse::InternalServerError()
                        .json(ApiResponse::<()>::error("Failed to create token"))
                }
            }
        }
        Err(e) => {
            println!("Password verification error: {:?}", e);
            HttpResponse::InternalServerError()
                .json(ApiResponse::<()>::error("Failed to verify password"))
        }
    }
}

pub async fn protected(claims: web::ReqData<Claims>) -> impl Responder {
    let claims = claims.into_inner();
    HttpResponse::Ok().json(ApiResponse::success(
        ProtectedResponse {
            username: claims.sub.clone(),
            user_id: claims.user_id.clone(),
            message: "Access granted to protected route".to_string(),
        },
        "Protected data retrieved successfully",
    ))
}

pub async fn refresh(
    data: web::Data<auth2::AppState>,
    req: web::Json<RefreshRequest>,
) -> impl Responder {
    let refresh_token = req.refresh_token.trim();
    
    if refresh_token.is_empty() {
        return HttpResponse::BadRequest()
            .json(ApiResponse::<()>::error("Refresh token is required"));
    }
    

    // Check if refresh token exists and is valid in database
    let db_token = match data.user_repo.get_refresh_token(refresh_token).await {
        Ok(token) => token,
        Err(DbError::RefreshTokenNotFound) => {
            return HttpResponse::Unauthorized()
                .json(ApiResponse::<()>::error("Refresh token not found or revoked"));
        }
        Err(e) => {
            println!("Database error: {:?}", e);
            return HttpResponse::InternalServerError()
                .json(ApiResponse::<()>::error("Database error"));
        }
    };
    
    // Check if token is expired
    if db_token.expires_at < chrono::Utc::now() {
        return HttpResponse::Unauthorized()
            .json(ApiResponse::<()>::error("Refresh token expired"));
    }
    
    // Check if token is revoked
    if db_token.revoked {
        return HttpResponse::Unauthorized()
            .json(ApiResponse::<()>::error("Refresh token revoked"));
    }
    
    // Get user to verify they still exist
    let user = match data.user_repo.get_user_by_id(&db_token.user_id).await {
        Ok(user) => user,
        Err(DbError::UserNotFound) => {
            return HttpResponse::Unauthorized()
                .json(ApiResponse::<()>::error("User not found"));
        }
        Err(e) => {
            println!("Database error: {:?}", e);
            return HttpResponse::InternalServerError()
                .json(ApiResponse::<()>::error("Database error"));
        }
    };
    
    // Revoke the old refresh token (optional: you can keep it or revoke it)
    // For better security, revoke the old token (one-time use)
    if let Err(e) = data.user_repo.revoke_refresh_token(refresh_token).await {
        println!("Failed to revoke old refresh token: {:?}", e);
        // Continue anyway - the token will still expire
    }
    
    // Create new token pair
    match auth2::create_token_pair(&user.username, &user.id).await {
        Ok(token_pair) => {
            // Store new refresh token in database
            let config = auth2::JwtConfig::from_env();
            match data.user_repo.create_refresh_token(
                &user.id,
                &token_pair.refresh_token,
                config.refresh_token_expiry_days,
            ).await {
                Ok(_) => {
                    let response = RefreshResponse {
                        access_token: token_pair.access_token,
                        refresh_token: token_pair.refresh_token,
                        token_type: "Bearer".to_string(),
                        expires_in: config.access_token_expiry_minutes as u64 * 60,
                    };
                    
                    HttpResponse::Ok().json(ApiResponse::success(
                        response,
                        "Token refreshed successfully",
                    ))
                }
                Err(e) => {
                    println!("Failed to store new refresh token: {:?}", e);
                    HttpResponse::InternalServerError()
                        .json(ApiResponse::<()>::error("Failed to store refresh token"))
                }
            }
        }
        Err(e) => {
            println!("JWT creation error: {:?}", e);
            HttpResponse::InternalServerError()
                .json(ApiResponse::<()>::error("Failed to create tokens"))
        }
    }
}

pub async fn logout(
    data: web::Data<auth2::AppState>,
    req: web::Json<LogoutRequest>,
) -> impl Responder {
    let refresh_token = req.refresh_token.trim();
    
    if refresh_token.is_empty() {
        return HttpResponse::BadRequest()
            .json(ApiResponse::<()>::error("Refresh token is required"));
    }
    
    // Revoke the refresh token
    match data.user_repo.revoke_refresh_token(refresh_token).await {
        Ok(_) => {
            let response = LogoutResponse {
                message: "Logged out successfully".to_string(),
            };
            
            HttpResponse::Ok().json(ApiResponse::success(
                response,
                "Logout successful",
            ))
        }
        Err(DbError::RefreshTokenNotFound) => {
            HttpResponse::NotFound()
                .json(ApiResponse::<()>::error("Refresh token not found"))
        }
        Err(e) => {
            println!("Database error: {:?}", e);
            HttpResponse::InternalServerError()
                .json(ApiResponse::<()>::error("Database error"))
        }
    }
}

