use actix_web::{get, post, web, HttpResponse};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth;
use crate::models::{EmailLog, Role, TwoFactorChallenge, User};
use crate::state::AppState;

/// 2FA codes are valid for 5 minutes after creation.
const CODE_TTL_MINUTES: i64 = 5;

#[derive(Serialize)]
struct SeededUser {
    id: String,
    full_name: String,
    email: String,
    role: Role,
}

/// Create the two fixed users (Admin + James Bond) used for validation.
/// Idempotent: re-running clears and recreates them so the flow is repeatable.
#[post("/seed/users")]
async fn seed_users(state: web::Data<AppState>) -> HttpResponse {
    let now = Utc::now().to_rfc3339();

    let make = |full_name: &str, email: &str, password: &str, role: Role| User {
        id: Uuid::new_v4().to_string(),
        full_name: full_name.to_string(),
        email: email.to_string(),
        hashed_password: auth::hash_password(password),
        role,
        created_at: now.clone(),
        updated_at: now.clone(),
    };

    let seeded = vec![
        make("Admin", "admin@example.com", "Admin@123", Role::Admin),
        make(
            "James Bond",
            "jamesbond@example.com",
            "Bond@123",
            Role::Staff,
        ),
    ];

    let response: Vec<SeededUser> = seeded
        .iter()
        .map(|u| SeededUser {
            id: u.id.clone(),
            full_name: u.full_name.clone(),
            email: u.email.clone(),
            role: u.role,
        })
        .collect();

    let mut users = state.users.lock().unwrap();
    *users = seeded;

    HttpResponse::Ok().json(serde_json::json!({
        "message": "Seeded users. Passwords -> admin@example.com:Admin@123, jamesbond@example.com:Bond@123",
        "users": response,
    }))
}

#[derive(Deserialize)]
struct LoginRequest {
    email: String,
    password: String,
}

///  credentials, create a 2FA challenge, "send" the
/// code via an email log, and return a `login_challenge_id` — NOT a JWT.
#[post("/auth/login")]
async fn login(state: web::Data<AppState>, body: web::Json<LoginRequest>) -> HttpResponse {
    // Look up the user and verify the password.
    let user = {
        let users = state.users.lock().unwrap();
        users.iter().find(|u| u.email == body.email).cloned()
    };

    let user = match user {
        Some(u) if auth::verify_password(&body.password, &u.hashed_password) => u,
        _ => {
            return HttpResponse::Unauthorized()
                .json(serde_json::json!({ "error": "invalid email or password" }));
        }
    };

    // Create the one-time code and store only its hash on the challenge.
    let code = auth::generate_code();
    let now = Utc::now();
    let challenge = TwoFactorChallenge {
        id: Uuid::new_v4().to_string(),
        user_email: user.email.clone(),
        code_hash: auth::hash_code(&code),
        expires_at: now + Duration::minutes(CODE_TTL_MINUTES),
        used: false,
        created_at: now.to_rfc3339(),
    };
    let challenge_id = challenge.id.clone();

    // "Send" the email by recording it in the dev email log (plain code lives
    // here, just like it would inside a real outbound email).
    let email = EmailLog {
        id: Uuid::new_v4().to_string(),
        to: user.email.clone(),
        subject: "Your verification code".to_string(),
        code: code.clone(),
        body: format!("Your 2FA code is {code}. It expires in {CODE_TTL_MINUTES} minutes."),
        created_at: now.to_rfc3339(),
    };

    // Also print to the console for convenience during local testing.
    println!("[2FA] code for {} -> {}", user.email, code);

    state.challenges.lock().unwrap().push(challenge);
    state.email_logs.lock().unwrap().push(email);

    HttpResponse::Ok().json(serde_json::json!({
        "login_challenge_id": challenge_id,
        "message": "2FA code sent. Check GET /dev/email-logs/latest for the code.",
    }))
}

#[derive(Deserialize)]
struct VerifyRequest {
    login_challenge_id: String,
    code: String,
}

/// erify the code for a challenge and, on success, issue the
/// JWT access token. Rejects wrong, expired, or already-used codes.
#[post("/auth/verify-2fa")]
async fn verify_2fa(state: web::Data<AppState>, body: web::Json<VerifyRequest>) -> HttpResponse {
    let mut challenges = state.challenges.lock().unwrap();

    let challenge = match challenges
        .iter_mut()
        .find(|c| c.id == body.login_challenge_id)
    {
        Some(c) => c,
        None => {
            return HttpResponse::BadRequest()
                .json(serde_json::json!({ "error": "unknown login_challenge_id" }));
        }
    };

    if challenge.used {
        return HttpResponse::BadRequest()
            .json(serde_json::json!({ "error": "code already used" }));
    }

    if Utc::now() > challenge.expires_at {
        return HttpResponse::BadRequest().json(serde_json::json!({ "error": "code expired" }));
    }

    if auth::hash_code(&body.code) != challenge.code_hash {
        return HttpResponse::BadRequest().json(serde_json::json!({ "error": "invalid code" }));
    }

    // Valid code: consume it so it can never be reused.
    challenge.used = true;
    let user_email = challenge.user_email.clone();
    drop(challenges);

    let user = {
        let users = state.users.lock().unwrap();
        users.iter().find(|u| u.email == user_email).cloned()
    };

    let user = match user {
        Some(u) => u,
        None => {
            return HttpResponse::InternalServerError()
                .json(serde_json::json!({ "error": "user no longer exists" }));
        }
    };

    let token = auth::create_jwt(&user);

    HttpResponse::Ok().json(serde_json::json!({
        "access_token": token,
        "token_type": "Bearer",
        "user": {
            "email": user.email,
            "role": user.role,
        },
    }))
}

/// Development helper: return the most recently "sent" email so a tester can
/// read the verification code without real email delivery.
#[get("/dev/email-logs/latest")]
async fn latest_email_log(state: web::Data<AppState>) -> HttpResponse {
    let logs = state.email_logs.lock().unwrap();
    match logs.last() {
        Some(log) => HttpResponse::Ok().json(log),
        None => HttpResponse::NotFound().json(serde_json::json!({ "error": "no emails sent yet" })),
    }
}

/// Register all auth/dev routes with the actix app.
pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(seed_users)
        .service(login)
        .service(verify_2fa)
        .service(latest_email_log);
}
