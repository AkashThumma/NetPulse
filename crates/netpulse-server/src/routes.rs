use crate::state::{AppState, ServerEvent, StartCaptureRequest};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use netpulse_capture::{list_interfaces, probe_router_capabilities};
use netpulse_storage::{AppSettings, StorageBackend};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::broadcast::error::RecvError;
use tower_http::cors::CorsLayer;

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

fn json_err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(ErrorBody { error: msg.into() })).into_response()
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin([
            HeaderValue::from_static("http://localhost:5173"),
            HeaderValue::from_static("http://127.0.0.1:5173"),
            HeaderValue::from_static("http://localhost:8787"),
            HeaderValue::from_static("http://127.0.0.1:8787"),
        ])
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([header::CONTENT_TYPE]);

    Router::new()
        .route("/api/health", get(health))
        .route("/api/status", get(get_status))
        .route("/api/interfaces", get(get_interfaces))
        .route("/api/router/probe", get(probe_router))
        .route("/api/capture/start", post(start_capture))
        .route("/api/capture/stop", post(stop_capture))
        .route("/api/capture/import", post(import_capture))
        .route("/api/packets", get(get_packets))
        .route(
            "/api/packets/{capture_id}/{packet_no}",
            get(get_packet_detail),
        )
        .route("/api/devices", get(get_devices))
        .route("/api/devices/discover", post(discover_devices))
        .route("/api/dns", get(get_dns))
        .route("/api/analytics", get(get_analytics))
        .route("/api/alerts", get(get_alerts))
        .route("/api/alerts/{id}/ack", post(ack_alert))
        .route("/api/captures", get(list_captures))
        .route("/api/captures/{id}", delete(delete_capture))
        .route("/api/captures/{id}/export/pcap", get(export_pcap))
        .route("/api/captures/{id}/export/csv", get(export_csv))
        .route("/api/settings", get(get_settings).put(update_settings))
        .route("/ws/live", get(ws_live))
        .with_state(state)
        .layer(cors)
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok", "service": "netpulse" }))
}

async fn get_status(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Json(state.status().await)
}

async fn get_interfaces() -> Response {
    match tokio::task::spawn_blocking(list_interfaces).await {
        Ok(Ok(ifaces)) => Json(ifaces).into_response(),
        Ok(Err(err)) => json_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
        Err(err) => json_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

#[derive(Deserialize)]
struct ProbeQuery {
    gateway: Option<String>,
}

async fn probe_router(State(state): State<Arc<AppState>>, Query(q): Query<ProbeQuery>) -> Response {
    let gw = if let Some(g) = q.gateway {
        g
    } else {
        let eng = state.engine.read().await;
        eng.inventory
            .gateway_ips()
            .iter()
            .next()
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "192.168.1.1".to_string())
    };
    match tokio::task::spawn_blocking(move || probe_router_capabilities(&gw)).await {
        Ok(report) => Json(report).into_response(),
        Err(err) => json_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn start_capture(
    State(state): State<Arc<AppState>>,
    Json(req): Json<StartCaptureRequest>,
) -> Response {
    match state.start_capture(req).await {
        Ok(status) => Json(status).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn stop_capture(State(state): State<Arc<AppState>>) -> Response {
    match state.stop_capture().await {
        Ok(status) => Json(status).into_response(),
        Err(msg) => json_err(StatusCode::INTERNAL_SERVER_ERROR, msg),
    }
}

#[derive(Deserialize)]
struct ImportRequest {
    path: String,
}

async fn import_capture(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ImportRequest>,
) -> Response {
    let p = PathBuf::from(&req.path);
    match state.import_capture_file(&p).await {
        Ok(id) => Json(serde_json::json!({ "capture_id": id })).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

#[derive(Deserialize)]
struct PacketsQuery {
    capture_id: Option<i64>,
    filter: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

async fn get_packets(
    State(state): State<Arc<AppState>>,
    Query(q): Query<PacketsQuery>,
) -> Response {
    let limit = q.limit.unwrap_or(200).min(2000);
    let offset = q.offset.unwrap_or(0);
    match state
        .query_packets_filtered(q.capture_id, q.filter.as_deref(), limit, offset)
        .await
    {
        Ok(rows) => Json(rows).into_response(),
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn get_packet_detail(
    State(state): State<Arc<AppState>>,
    Path((capture_id, packet_no)): Path<(i64, u64)>,
) -> Response {
    match state.get_packet_detail(capture_id, packet_no).await {
        Ok(Some((decoded, raw_bytes))) => Json(serde_json::json!({
            "decoded": decoded,
            "raw_bytes": raw_bytes,
        }))
        .into_response(),
        Ok(None) => json_err(
            StatusCode::NOT_FOUND,
            "Packet bytes unavailable (either capture deleted or packet byte retention disabled).",
        ),
        Err(msg) => json_err(StatusCode::INTERNAL_SERVER_ERROR, msg),
    }
}

async fn get_devices(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let devices = state.engine.read().await.devices();
    Json(devices)
}

#[derive(Deserialize)]
struct DiscoverBody {
    #[serde(default = "default_true")]
    active_arp: bool,
}

fn default_true() -> bool {
    true
}

async fn discover_devices(
    State(state): State<Arc<AppState>>,
    body: Option<Json<DiscoverBody>>,
) -> Response {
    let active_arp = body.map(|b| b.active_arp).unwrap_or(true);
    match state.run_discovery(active_arp).await {
        Ok(report) => Json(report).into_response(),
        Err(msg) => json_err(StatusCode::INTERNAL_SERVER_ERROR, msg),
    }
}

#[derive(Deserialize)]
struct DnsQueryParams {
    domain: Option<String>,
    device: Option<String>,
    limit: Option<usize>,
}

async fn get_dns(State(state): State<Arc<AppState>>, Query(q): Query<DnsQueryParams>) -> Response {
    let limit = q.limit.unwrap_or(500).min(2000);
    let in_mem = {
        let eng = state.engine.read().await;
        eng.analytics
            .dns_logs(q.domain.as_deref(), q.device.as_deref())
    };
    if !in_mem.is_empty() {
        return Json(in_mem.into_iter().take(limit).collect::<Vec<_>>()).into_response();
    }
    let store = state.store.clone();
    match tokio::task::spawn_blocking(move || {
        store.query_dns(q.domain.as_deref(), q.device.as_deref(), limit)
    })
    .await
    {
        Ok(Ok(rows)) => Json(rows).into_response(),
        Ok(Err(err)) => json_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
        Err(err) => json_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn get_analytics(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let snap = state.engine.read().await.analytics_snapshot();
    Json(snap)
}

async fn get_alerts(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let alerts = state.engine.read().await.security.list_alerts();
    Json(alerts)
}

async fn ack_alert(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    let found = state.engine.write().await.security.acknowledge(&id);
    if !found {
        return json_err(StatusCode::NOT_FOUND, "Alert not found");
    }
    let store = state.store.clone();
    let _ = tokio::task::spawn_blocking(move || store.acknowledge_alert(&id)).await;
    Json(serde_json::json!({ "acknowledged": true })).into_response()
}

async fn list_captures(State(state): State<Arc<AppState>>) -> Response {
    let store = state.store.clone();
    match tokio::task::spawn_blocking(move || store.list_captures()).await {
        Ok(Ok(list)) => Json(list).into_response(),
        Ok(Err(err)) => json_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
        Err(err) => json_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn delete_capture(State(state): State<Arc<AppState>>, Path(id): Path<i64>) -> Response {
    {
        let guard = state.active_capture.lock().await;
        if guard
            .as_ref()
            .is_some_and(|s| s.capture_id == id && !s.control.is_stopping())
        {
            return json_err(
                StatusCode::CONFLICT,
                "Cannot delete an actively running capture. Stop it first.",
            );
        }
    }

    let store = state.store.clone();
    match tokio::task::spawn_blocking(move || store.delete_capture(id)).await {
        Ok(Ok(maybe_path)) => {
            if let Some(p) = maybe_path {
                let path = PathBuf::from(p);
                if path.starts_with(&state.data_dir) {
                    let _ = std::fs::remove_file(path);
                }
            }
            Json(serde_json::json!({ "deleted": true })).into_response()
        }
        Ok(Err(err)) => json_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
        Err(err) => json_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn export_pcap(State(state): State<Arc<AppState>>, Path(id): Path<i64>) -> Response {
    let store = state.store.clone();
    let cap = match tokio::task::spawn_blocking(move || store.get_capture(id)).await {
        Ok(Ok(Some(c))) => c,
        Ok(Ok(None)) => return json_err(StatusCode::NOT_FOUND, "Capture not found"),
        Ok(Err(err)) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
        Err(err) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    };

    let Some(path) = cap.pcap_path else {
        return json_err(
            StatusCode::NOT_FOUND,
            "No PCAP file stored for this capture (packet byte retention was disabled).",
        );
    };

    let read_res = tokio::task::spawn_blocking(move || std::fs::read(&path)).await;
    match read_res {
        Ok(Ok(bytes)) => {
            let mut resp = Response::new(axum::body::Body::from(bytes));
            let headers = resp.headers_mut();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/vnd.tcpdump.pcap"),
            );
            if let Ok(disp) = HeaderValue::from_str(&format!(
                "attachment; filename=\"netpulse_capture_{id}.pcap\""
            )) {
                headers.insert(header::CONTENT_DISPOSITION, disp);
            }
            resp
        }
        Ok(Err(err)) => json_err(
            StatusCode::NOT_FOUND,
            format!("Failed reading PCAP file: {err}"),
        ),
        Err(err) => json_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

#[derive(Deserialize)]
struct CsvQuery {
    filter: Option<String>,
}

async fn export_csv(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
    Query(q): Query<CsvQuery>,
) -> Response {
    match state.export_capture_csv(id, q.filter.as_deref()).await {
        Ok(csv) => {
            let mut resp = Response::new(axum::body::Body::from(csv));
            let headers = resp.headers_mut();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/csv; charset=utf-8"),
            );
            if let Ok(disp) = HeaderValue::from_str(&format!(
                "attachment; filename=\"netpulse_capture_{id}.csv\""
            )) {
                headers.insert(header::CONTENT_DISPOSITION, disp);
            }
            resp
        }
        Err(msg) => json_err(StatusCode::BAD_REQUEST, msg),
    }
}

async fn get_settings(State(state): State<Arc<AppState>>) -> Response {
    let store = state.store.clone();
    match tokio::task::spawn_blocking(move || store.get_settings()).await {
        Ok(Ok(s)) => Json(s).into_response(),
        Ok(Err(err)) => json_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
        Err(err) => json_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn update_settings(
    State(state): State<Arc<AppState>>,
    Json(settings): Json<AppSettings>,
) -> Response {
    if let Some(manuf_path) = &settings.manuf_file_path
        && !manuf_path.trim().is_empty()
    {
        let mut eng = state.engine.write().await;
        if let Err(err) = eng
            .vendor_db
            .load_manuf_file(std::path::Path::new(manuf_path))
        {
            return json_err(
                StatusCode::BAD_REQUEST,
                format!("Failed loading OUI/manuf file '{manuf_path}': {err}"),
            );
        }
    }

    let store = state.store.clone();
    let cloned = settings.clone();
    match tokio::task::spawn_blocking(move || store.save_settings(&cloned)).await {
        Ok(Ok(())) => Json(settings).into_response(),
        Ok(Err(err)) => json_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
        Err(err) => json_err(StatusCode::INTERNAL_SERVER_ERROR, err.to_string()),
    }
}

async fn ws_live(ws: WebSocketUpgrade, State(state): State<Arc<AppState>>) -> Response {
    ws.on_upgrade(move |socket| handle_ws_client(socket, state))
}

async fn handle_ws_client(mut socket: WebSocket, state: Arc<AppState>) {
    let mut rx = state.events_tx.subscribe();

    // Send initial state snapshot immediately upon connect.
    let status = state.status().await;
    let (analytics, devices) = {
        let eng = state.engine.read().await;
        (eng.analytics_snapshot(), eng.devices())
    };
    let initial_events = [
        ServerEvent::CaptureState {
            status: status.clone(),
        },
        ServerEvent::DevicesUpdated { devices },
        ServerEvent::StatsTick {
            analytics,
            capture: status,
        },
    ];
    for ev in initial_events {
        if let Ok(json) = serde_json::to_string(&ev)
            && socket.send(Message::Text(json.into())).await.is_err()
        {
            return;
        }
    }

    loop {
        tokio::select! {
            recv_res = rx.recv() => {
                match recv_res {
                    Ok(ev) => {
                        if let Ok(json) = serde_json::to_string(&ev)
                            && socket.send(Message::Text(json.into())).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => break,
                }
            }
            ws_msg = socket.recv() => {
                match ws_msg {
                    Some(Ok(Message::Close(_))) | None => break,
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(_)) => break,
                }
            }
        }
    }
}
