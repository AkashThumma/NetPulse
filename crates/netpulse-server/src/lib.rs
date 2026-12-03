pub mod routes;
pub mod state;

use netpulse_storage::SqliteStore;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;

pub use routes::build_router;
pub use state::{AppState, CaptureStatusDto, ServerEvent, StartCaptureRequest};

/// Start the Axum HTTP + WebSocket backend bound strictly to loopback by default.
pub async fn run_server(
    bind_addr: SocketAddr,
    data_dir: PathBuf,
    allow_non_loopback: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if !bind_addr.ip().is_loopback() && !allow_non_loopback {
        return Err(format!(
            "Refusing to bind NetPulse API to non-loopback address {bind_addr}. Use 127.0.0.1 for local desktop security."
        )
        .into());
    }

    let db_path = data_dir.join("netpulse.db");
    let store = SqliteStore::open(&db_path)?;
    let state = AppState::new(store, data_dir)?;
    let app = build_router(Arc::clone(&state));

    let listener = TcpListener::bind(bind_addr).await?;
    println!("NetPulse API & WebSocket server listening on http://{bind_addr}");

    let shutdown_state = Arc::clone(&state);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            println!("\nShutting down NetPulse server cleanly...");
            let _ = shutdown_state.stop_capture().await;
        })
        .await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use netpulse_capture::{LinkType, RawPacket};
    use netpulse_parser::parse_packet;
    use tokio::net::TcpListener;
    use tower::ServiceExt;

    #[tokio::test]
    async fn api_health_filter_validation_and_websocket_stream_work() {
        let temp_dir = std::env::temp_dir().join(format!("netpulse_srv_test_{}", state::now_ns()));
        let store = SqliteStore::open_in_memory().unwrap();
        let app_state = AppState::new(store, temp_dir.clone()).unwrap();

        // Feed a real parsed packet into engine so WebSocket initial state & /api/analytics have real data.
        let raw = RawPacket {
            index: 1,
            timestamp_ns: 1_700_000_000_000_000_000,
            captured_len: 34,
            original_len: 34,
            link_type: LinkType::Ethernet,
            data: vec![
                0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x08, 0x00,
                0x45, 0x00, 0x00, 0x14, 0x00, 0x01, 0x40, 0x00, 64, 6, 0, 0, 192, 168, 1, 5, 1, 1,
                1, 1,
            ],
        };
        let dec = parse_packet(&raw);
        app_state.engine.write().await.process_packet(
            1,
            &dec,
            netpulse_capture::VisibilityScope::HostAndBroadcastOnly,
        );

        let router = build_router(Arc::clone(&app_state));
        let resp = router
            .clone()
            .oneshot(Request::get("/api/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Invalid display filter returns 400 Bad Request cleanly.
        let bad_filter = router
            .clone()
            .oneshot(
                Request::get("/api/packets?filter=unknown_field==1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_filter.status(), StatusCode::BAD_REQUEST);

        // Live WebSocket upgrade test on ephemeral loopback port.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let (mut stream, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/ws/live"))
            .await
            .expect("ws connect");
        use futures_util::StreamExt;
        let msg = stream
            .next()
            .await
            .expect("initial ws message")
            .expect("ok");
        let text = msg.into_text().expect("text frame");
        assert!(text.contains("capture_state"));

        srv_handle.abort();
        let _ = std::fs::remove_dir_all(temp_dir);
    }
}
