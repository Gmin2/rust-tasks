use std::collections::HashMap;
use std::sync::Mutex;

use crate::models::{EmailLog, Task, TaskView, TwoFactorChallenge, User};

/// In-memory application state.
///
/// Everything lives behind a `Mutex` so handlers can read/write safely across
/// actix worker threads. This is intentionally simple (no database) — swapping
/// these `Vec`s for a real store later only touches this file plus the helpers.
pub struct AppState {
    pub users: Mutex<Vec<User>>,
    pub challenges: Mutex<Vec<TwoFactorChallenge>>,
    pub email_logs: Mutex<Vec<EmailLog>>,
    pub tasks: Mutex<Vec<Task>>,
    /// Cache for `GET /tasks/view-my-tasks`, keyed by user email. A present
    /// entry means a previous request already built the list from the DB, so
    /// the next read is a cache hit. Invalidated when tasks are (re)assigned.
    pub view_cache: Mutex<HashMap<String, Vec<TaskView>>>,
}

impl AppState {
    pub fn new() -> Self {
        AppState {
            users: Mutex::new(Vec::new()),
            challenges: Mutex::new(Vec::new()),
            email_logs: Mutex::new(Vec::new()),
            tasks: Mutex::new(Vec::new()),
            view_cache: Mutex::new(HashMap::new()),
        }
    }
}
