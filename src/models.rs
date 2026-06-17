use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Roles a user can have. Serializes to lowercase ("admin" / "staff")
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Staff,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[allow(dead_code)]
pub enum Priority {
    High,
    Medium,
    Low,
}

/// A registered user. `hashed_password` is a bcrypt hash, never plain text.
#[derive(Debug, Clone)]
pub struct User {
    pub id: String,
    pub full_name: String,
    pub email: String,
    pub hashed_password: String,
    pub role: Role,
    pub created_at: String,
    pub updated_at: String,
}

/// A pending two-factor login challenge created on `POST /auth/login`.
///
/// The one-time code is stored only as a SHA-256 hash (`code_hash`), so the
/// plain code never lives in this record. It can be used once and expires
/// 5 minutes after creation.
#[derive(Debug, Clone)]
pub struct TwoFactorChallenge {
    pub id: String,
    pub user_email: String,
    pub code_hash: String,
    pub expires_at: DateTime<Utc>,
    pub used: bool,
    pub created_at: String,
}

/// A development-only record of an "email" we would have sent. This is what
/// `GET /dev/email-logs/latest` reads from so a tester can grab the code.
/// It mirrors a real outbound email, so the plain code lives here on purpose.
#[derive(Debug, Clone, Serialize)]
pub struct EmailLog {
    pub id: String,
    pub to: String,
    pub subject: String,
    pub code: String,
    pub body: String,
    pub created_at: String,
}

/// Task entity. `assigned_to_id` is `None` until an admin assigns the task.
#[derive(Debug, Clone, Serialize)]
pub struct Task {
    pub id: String,
    pub title: String,
    pub description: String,
    pub status: String,
    pub priority: Priority,
    pub created_by_id: String,
    pub assigned_to_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// The shape of a task as returned by `GET /tasks/view-my-tasks`. This is the
/// projection the spec requires (and what the view cache stores). `assigned_to`
/// is the assignee's email, resolved from their id.
#[derive(Debug, Clone, Serialize)]
pub struct TaskView {
    pub id: String,
    pub title: String,
    pub status: String,
    pub priority: Priority,
    pub assigned_to: String,
}
