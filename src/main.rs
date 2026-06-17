use actix_web::{get, web, App, HttpResponse, HttpServer};

mod auth;
mod models;
mod routes;
mod state;
mod tasks;

use state::AppState;

#[get("/health")]
async fn health() -> HttpResponse {
    HttpResponse::Ok().json(serde_json::json!({ "status": "ok" }))
}

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    // Shared in-memory state for all worker threads.
    let app_state = web::Data::new(AppState::new());

    println!("Task API listening on http://127.0.0.1:4000");

    HttpServer::new(move || {
        App::new()
            .app_data(app_state.clone())
            .service(health)
            .configure(routes::configure)
            .configure(tasks::configure)
    })
    .bind(("127.0.0.1", 4000))?
    .run()
    .await
}
