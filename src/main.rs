use privacylens::api::{AppState, build_router};
use privacylens::config::AppConfig;
use privacylens::db::AnalysisRepository;
use privacylens::llm::{HttpLlmClient, PrivacyAnalyzer};
use std::sync::Arc;
use tracing::{info, warn};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main]
async fn main() {
    let _ = dotenvy::dotenv();

    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "privacylens=info,tower_http=info".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let config = AppConfig::from_env();
    let bind_addr = config.bind_addr.clone();
    let db_url = config.database_url.clone();

    let repository = match AnalysisRepository::connect_and_init(&db_url).await {
        Ok(repo) => {
            info!("Connected to SQLite analysis database");
            Some(Arc::new(repo))
        }
        Err(err) => {
            warn!(error = %err, "Database unavailable; continuing without persistence");
            None
        }
    };

    let llm_client = Arc::new(HttpLlmClient::new());
    let analyzer = PrivacyAnalyzer::new(config, llm_client);
    let state = AppState {
        analyzer,
        repository,
    };

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .expect("failed to bind TCP listener");

    info!(addr = %bind_addr, "privacyLens AI Intelligence Engine listening");
    axum::serve(listener, app)
        .await
        .expect("server terminated with error");
}
