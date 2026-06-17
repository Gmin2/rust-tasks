use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::models::{Role, User};

/// Dev-only signing secret. In production this would come from the environment.
const JWT_SECRET: &[u8] = b"super-secret-dev-key-change-me";

/// How long an issued access token stays valid.
const TOKEN_TTL_HOURS: i64 = 1;

/// JWT payload. `sub` is the user's email, plus their role and an expiry.
#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String,
    pub role: Role,
    pub exp: usize,
}

/// Hash a plain password with bcrypt for storage.
pub fn hash_password(plain: &str) -> String {
    bcrypt::hash(plain, bcrypt::DEFAULT_COST).expect("bcrypt hashing failed")
}

/// Check a plain password against a stored bcrypt hash.
pub fn verify_password(plain: &str, hashed: &str) -> bool {
    bcrypt::verify(plain, hashed).unwrap_or(false)
}

/// Generate a fresh 6-digit one-time code (as a string, e.g. "048213").
pub fn generate_code() -> String {
    let n: u32 = rand::thread_rng().gen_range(0..1_000_000);
    format!("{:06}", n)
}

/// SHA-256 hash of a code, hex-encoded. Used so the challenge record never
/// stores the code in plain text.
pub fn hash_code(code: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(code.as_bytes());
    hex::encode(hasher.finalize())
}

/// Issue a signed JWT for a verified user.
pub fn create_jwt(user: &User) -> String {
    let exp = (Utc::now() + Duration::hours(TOKEN_TTL_HOURS)).timestamp() as usize;
    let claims = Claims {
        sub: user.email.clone(),
        role: user.role,
        exp,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(JWT_SECRET),
    )
    .expect("jwt encoding failed")
}

/// Decode and validate a JWT, returning its claims. Used by the task
/// endpoints to identify the caller and enforce roles.
pub fn decode_jwt(token: &str) -> Option<Claims> {
    decode::<Claims>(
        token,
        &DecodingKey::from_secret(JWT_SECRET),
        &Validation::default(),
    )
    .map(|data| data.claims)
    .ok()
}

/// Extract claims from an `Authorization: Bearer <token>` header value.
/// Returns `None` if the header is missing, malformed, or the token is invalid.
pub fn claims_from_header(header: Option<&str>) -> Option<Claims> {
    let token = header?.strip_prefix("Bearer ")?;
    decode_jwt(token)
}
