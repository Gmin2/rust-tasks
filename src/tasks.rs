use actix_web::{get, post, web, HttpRequest, HttpResponse};
use chrono::Utc;
use serde::Deserialize;
use uuid::Uuid;

use crate::auth::{self, Claims};
use crate::models::{Priority, Role, Task, TaskView};
use crate::state::AppState;

/// Pull and validate the bearer token off a request. On failure returns the
/// `401` response to send back, so handlers can `?`-style early-return.
fn authenticate(req: &HttpRequest) -> Result<Claims, HttpResponse> {
    let header = req
        .headers()
        .get("Authorization")
        .and_then(|h| h.to_str().ok());

    auth::claims_from_header(header).ok_or_else(|| {
        HttpResponse::Unauthorized()
            .json(serde_json::json!({ "error": "missing or invalid bearer token" }))
    })
}

/// Require the caller to be an admin, otherwise return `403 Forbidden`.
fn require_admin(claims: &Claims) -> Result<(), HttpResponse> {
    if claims.role == Role::Admin {
        Ok(())
    } else {
        Err(HttpResponse::Forbidden()
            .json(serde_json::json!({ "error": "only admins can perform this action" })))
    }
}

/// Resolve an email to a user id using the current user store.
fn user_id_for_email(state: &AppState, email: &str) -> Option<String> {
    state
        .users
        .lock()
        .unwrap()
        .iter()
        .find(|u| u.email == email)
        .map(|u| u.id.clone())
}


#[derive(Deserialize)]
struct CreateTaskRequest {
    title: String,
    #[serde(default)]
    description: String,
    priority: Priority,
}

/// Create a task. Admin only — staff callers get `403`.
#[post("/tasks")]
async fn create_task(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<CreateTaskRequest>,
) -> HttpResponse {
    let claims = match authenticate(&req) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(&claims) {
        return resp;
    }

    // The token's `sub` is the admin's email; resolve it to their id.
    let creator_id = match user_id_for_email(&state, &claims.sub) {
        Some(id) => id,
        None => {
            return HttpResponse::InternalServerError()
                .json(serde_json::json!({ "error": "creator user not found" }));
        }
    };

    let now = Utc::now().to_rfc3339();
    let task = Task {
        id: Uuid::new_v4().to_string(),
        title: body.title.clone(),
        description: body.description.clone(),
        status: "todo".to_string(),
        priority: body.priority,
        created_by_id: creator_id,
        assigned_to_id: None,
        created_at: now.clone(),
        updated_at: now,
    };

    state.tasks.lock().unwrap().push(task.clone());

    HttpResponse::Created().json(task)
}

#[derive(Deserialize)]
struct AssignRequest {
    task_ids: Vec<String>,
    assignee_email: String,
}

/// Assign one or more existing tasks to a user. Admin only. Invalidates the
/// assignee's cached task view so their next read rebuilds from the DB.
#[post("/tasks/assign")]
async fn assign_tasks(
    req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<AssignRequest>,
) -> HttpResponse {
    let claims = match authenticate(&req) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Err(resp) = require_admin(&claims) {
        return resp;
    }

    // Make sure the assignee exists before touching any tasks.
    let assignee_id = match user_id_for_email(&state, &body.assignee_email) {
        Some(id) => id,
        None => {
            return HttpResponse::BadRequest()
                .json(serde_json::json!({ "error": "assignee email not found" }));
        }
    };

    let now = Utc::now().to_rfc3339();
    let mut tasks = state.tasks.lock().unwrap();
    let mut assigned = Vec::new();
    let mut missing = Vec::new();

    for id in &body.task_ids {
        match tasks.iter_mut().find(|t| &t.id == id) {
            Some(task) => {
                task.assigned_to_id = Some(assignee_id.clone());
                task.updated_at = now.clone();
                assigned.push(id.clone());
            }
            None => missing.push(id.clone()),
        }
    }
    drop(tasks);

    // Assignments changed what this user can see — drop their cached view.
    state
        .view_cache
        .lock()
        .unwrap()
        .remove(&body.assignee_email);

    HttpResponse::Ok().json(serde_json::json!({
        "assignee": body.assignee_email,
        "assigned_task_ids": assigned,
        "not_found_task_ids": missing,
        "total_assigned": assigned.len(),
    }))
}


/// Return the tasks assigned to the calling user, with cache metadata.
///
/// First call for a user builds the list from the DB (`cache.hit = false`) and
/// stores it; subsequent calls serve the stored list (`cache.hit = true`) until
/// an assignment invalidates it.
#[get("/tasks/view-my-tasks")]
async fn view_my_tasks(req: HttpRequest, state: web::Data<AppState>) -> HttpResponse {
    let claims = match authenticate(&req) {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let email = claims.sub.clone();

    // Cache lookup first.
    if let Some(cached) = state.view_cache.lock().unwrap().get(&email).cloned() {
        return build_response(&email, claims.role, &cached, true);
    }

    // Cache miss: build the view from the database.
    let my_id = match user_id_for_email(&state, &email) {
        Some(id) => id,
        None => {
            return HttpResponse::Unauthorized()
                .json(serde_json::json!({ "error": "user not found" }));
        }
    };

    let views: Vec<TaskView> = state
        .tasks
        .lock()
        .unwrap()
        .iter()
        .filter(|t| t.assigned_to_id.as_deref() == Some(my_id.as_str()))
        .map(|t| TaskView {
            id: t.id.clone(),
            title: t.title.clone(),
            status: t.status.clone(),
            priority: t.priority,
            assigned_to: email.clone(),
        })
        .collect();

    // Store for next time, then respond as a miss.
    state
        .view_cache
        .lock()
        .unwrap()
        .insert(email.clone(), views.clone());

    build_response(&email, claims.role, &views, false)
}

/// Assemble the spec response body for the view endpoint.
fn build_response(email: &str, role: Role, tasks: &[TaskView], cache_hit: bool) -> HttpResponse {
    HttpResponse::Ok().json(serde_json::json!({
        "user": {
            "email": email,
            "role": role,
        },
        "tasks": tasks,
        "summary": {
            "total_assigned_tasks": tasks.len(),
        },
        "cache": {
            "hit": cache_hit,
        },
    }))
}

/// Register all task routes with the actix app.
pub fn configure(cfg: &mut web::ServiceConfig) {
    cfg.service(create_task)
        .service(assign_tasks)
        .service(view_my_tasks);
}
