use actix_web::{App, HttpResponse, HttpServer, web};
use chrono::{Duration, Utc};
use dashmap::DashMap;
use lazy_static::lazy_static;
use log::{error, info};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

// In-Memory "Database"
lazy_static! {
    static ref USERS: DashMap<String, User> = {
        let map = DashMap::new();
        map.insert(
            "karen@example.com".to_string(),
            User {
                email: "karen@example.com".to_string(),
                account_details: "Electricity Account #12345 - Active".to_string(),
            },
        );
        map
    };
    static ref TOKEN_STORE: DashMap<String, TokenData> = DashMap::new();
}

// Models
#[derive(Debug, Clone, Serialize)]
struct User {
    email: String,
    account_details: String,
}

#[derive(Debug, Clone)]
struct TokenData {
    email: String,
    expires_at: i64,
}

// Request Payloads
#[derive(Deserialize)]
struct ForgotPasswordRequest {
    email: String,
}

#[derive(Deserialize)]
struct ResetPasswordRequest {
    token: String,
    new_password: String,
}

// --- VULNERABLE LOGIC using SHA-256 ---
async fn vulnerable_forgot_password(payload: web::Json<ForgotPasswordRequest>) -> HttpResponse {
    let email = &payload.email;
    info!("[VULNERABLE] Password reset requested for: {}", email);

    if USERS.contains_key(email) {
        let mut hasher = Sha256::new();
        hasher.update(email.as_bytes());
        let token = format!("{:x}", hasher.finalize());

        TOKEN_STORE.insert(
            token.clone(),
            TokenData {
                email: email.clone(),
                expires_at: (Utc::now() + Duration::hours(1)).timestamp(),
            },
        );
        info!(
            "[VULNERABLE] Generated predictable SHA-256 token {} for {}",
            token, email
        );
    }

    HttpResponse::Ok().json("If your account exists, a password reset link has been sent.")
}

// --- DEADLOCK FIX in vulnerable_reset_password ---
async fn vulnerable_reset_password(payload: web::Json<ResetPasswordRequest>) -> HttpResponse {
    let token = &payload.token;
    info!(
        "[VULNERABLE] Attempting to reset password with token: {}",
        token
    );

    // Atomically remove the token to get its data. This avoids the deadlock.
    if let Some((_key, token_data)) = TOKEN_STORE.remove(token) {
        // The lock is released now. Check expiry.
        if Utc::now().timestamp() > token_data.expires_at {
            error!("[VULNERABLE] Expired token used and removed: {}", token);
            return HttpResponse::BadRequest().json("Token has expired.");
        }

        info!(
            "[VULNERABLE] SUCCESS: Account for {} taken over with predictable token",
            token_data.email
        );
        HttpResponse::Ok().json(format!("Password for {} has been reset.", token_data.email))
    } else {
        error!("[VULNERABLE] Invalid token provided: {}", token);
        HttpResponse::BadRequest().json("Invalid token.")
    }
}

// --- SECURE LOGIC using UUID ---
async fn secure_forgot_password(payload: web::Json<ForgotPasswordRequest>) -> HttpResponse {
    let email = &payload.email;
    info!("[SECURE] Password reset requested for: {}", email);

    if USERS.contains_key(email) {
        let token = Uuid::new_v4().to_string();
        TOKEN_STORE.insert(
            token.clone(),
            TokenData {
                email: email.clone(),
                expires_at: (Utc::now() + Duration::hours(1)).timestamp(),
            },
        );
        info!(
            "[SECURE] Generated secure random token {} for {}",
            token, email
        );
    }
    HttpResponse::Ok()
        .json("If an account with that email exists, a password reset link has been sent.")
}

// --- DEADLOCK FIX in secure_reset_password ---
async fn secure_reset_password(payload: web::Json<ResetPasswordRequest>) -> HttpResponse {
    let token = &payload.token;
    info!(
        "[SECURE] Attempting to reset password with token: {}",
        token
    );

    // Atomically remove the token to get its data. This avoids the deadlock.
    if let Some((_key, token_data)) = TOKEN_STORE.remove(token) {
        // The lock is released now. Check expiry.
        if Utc::now().timestamp() > token_data.expires_at {
            error!("[SECURE] Expired token used and removed: {}", token);
            return HttpResponse::BadRequest().json("Token has expired.");
        }

        info!(
            "[SECURE] SUCCESS: Password for {} reset with secure token",
            token_data.email
        );
        HttpResponse::Ok().json(format!(
            "Password for {} has been securely reset.",
            token_data.email
        ))
    } else {
        error!("[SECURE] Invalid token provided: {}", token);
        HttpResponse::BadRequest().json("Invalid token.")
    }
}

// --- Application Setup ---
#[actix_web::main]
async fn main() -> std::io::Result<()> {
    env_logger::init_from_env(env_logger::Env::new().default_filter_or("info"));
    info!("Starting server at http://127.0.0.1:8080");

    HttpServer::new(|| {
        App::new()
            .service(
                web::scope("/vulnerable")
                    .route(
                        "/forgot-password",
                        web::post().to(vulnerable_forgot_password),
                    )
                    .route("/reset-password", web::post().to(vulnerable_reset_password)),
            )
            .service(
                web::scope("/secure")
                    .route("/forgot-password", web::post().to(secure_forgot_password))
                    .route("/reset-password", web::post().to(secure_reset_password)),
            )
    })
    .bind(("127.0.0.1", 8080))?
    .run()
    .await
}
