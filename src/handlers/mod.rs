use actix_web::{web, HttpResponse, Responder};
use crate::auth2::{self, Claims};
use crate::db::DbError;
use crate::models::{ApiResponse, LoginRequest, LoginResponse, ProtectedResponse, RegisterRequest};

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
            match auth2::create_jwt(&user.username, &user.id) {
                Ok(token) => {
                    HttpResponse::Ok().json(ApiResponse::success(
                        LoginResponse { token },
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
