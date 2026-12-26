use crate::cwmp;
use crate::db::{Db, DeviceListQuery};
use crate::integrations::importer;
use crate::vendor::{VendorEngine, VendorProfile};
use axum::{
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, Path, Query, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::IntoResponse,
    routing::{delete, get, post, put},
    Json, Router,
};
use rust_embed::RustEmbed;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tower_http::cors::CorsLayer;

#[derive(RustEmbed)]
#[folder = "web/"]
struct WebAssets;

#[derive(Clone)]
pub struct AuthSession {
    pub username: String,
    pub display_name: String,
    pub role: String,
}

#[derive(Clone)]
pub struct ApiState {
    pub db: Db,
    pub vendor: VendorEngine,
    pub auth_tokens: Arc<Mutex<HashMap<String, AuthSession>>>,
    pub login_limits: Arc<Mutex<HashMap<String, LoginAttempt>>>,
    pub sessions: Arc<Mutex<HashMap<String, cwmp::CwmpSession>>>,
    pub started_at: Instant,
    pub resources: crate::resources::ResourceMonitor,
}

const LOGIN_MAX_FAILURES: u32 = 5;
const LOGIN_FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
const LOGIN_LOCKOUT_DURATION: Duration = Duration::from_secs(15 * 60);

#[derive(Clone)]
pub struct LoginAttempt {
    pub failures: u32,
    pub first_failure: Instant,
    pub locked_until: Option<Instant>,
}

#[derive(Deserialize)]
pub struct PaginationQuery {
    pub page: Option<u32>,
    pub limit: Option<u32>,
    pub device_id: Option<String>,
    pub status: Option<String>,
    pub code: Option<String>,
}

#[derive(Deserialize)]
pub struct ParamPageQuery {
    pub page: Option<u32>,
    pub limit: Option<u32>,
    pub q: Option<String>,
}

#[derive(Deserialize)]
pub struct SetParamsReq {
    pub params: Vec<SetParamItem>,
    pub summon: Option<bool>,
}

#[derive(Deserialize)]
pub struct SetParamItem {
    pub name: String,
    pub value: String,
    pub param_type: Option<String>,
}

#[derive(Deserialize)]
pub struct QuickWifiReq {
    pub ssid: Option<String>,
    pub password: Option<String>,
    pub security_mode: Option<String>, // 11i, WPAand11i, None
    pub wlan_index: Option<u32>,       // 1..8 (default 1)
    pub enable: Option<bool>,
}

#[derive(Deserialize)]
pub struct TagReq {
    pub tag: String,
}

#[derive(Deserialize)]
pub struct DeleteObjReq {
    pub object_name: String,
}

#[derive(Deserialize)]
pub struct PushFirmwareReq {
    #[serde(default)]
    pub url: String,
    pub file_type: Option<String>,
    pub size: Option<u64>,
    #[serde(default, alias = "fileName", alias = "file_name", alias = "acs_file_id")]
    pub file_id: Option<String>,
    #[serde(default, alias = "acsUrl", alias = "acs_base_url", alias = "base_url")]
    pub acs_url: Option<String>,
}

#[derive(Deserialize)]
pub struct PingDiagReq {
    pub host: String,
    pub count: Option<u32>,
}

#[derive(Deserialize)]
pub struct TraceRouteReq {
    pub host: String,
    #[serde(default, alias = "maxHops")]
    pub max_hops: Option<u32>,
    #[serde(default)]
    pub tries: Option<u32>,
    #[serde(default, alias = "timeoutMs")]
    pub timeout_ms: Option<u32>,
}

#[derive(Deserialize)]
pub struct AddWanReq {
    pub slot_type: String,           // WANPPPConnection or WANIPConnection
    pub wan_conn_dev: Option<u32>,   // default 1
    pub slot_index: Option<u32>,     // 1..4 (used for SetParameterValues)
    pub create_new_object: Option<bool>,
    pub conn_mode: String,           // IP_Routed, PPPoE_Routed, PPPoE_Bridged, IP_Bridged
    pub service_list: String,        // INTERNET, TR069,INTERNET, Other
    pub vlan_id: Option<String>,
    pub pppoe_user: Option<String>,
    pub pppoe_pass: Option<String>,
    pub bind_interfaces: Option<String>, // comma-separated LAN/WLAN interfaces
    pub dhcp_enable: Option<bool>,       // enable/disable DHCP service on bound LAN/SSID
}

#[derive(Deserialize)]
pub struct AddPortMappingReq {
    #[serde(default)]
    pub wan_base: String,
    #[serde(default)]
    pub object_path: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub protocol: String,
    pub external_port: u32,
    pub internal_port: u32,
    pub internal_client: String,
    #[serde(default)]
    pub external_port_end: Option<u32>,
    #[serde(default)]
    pub internal_port_end: Option<u32>,
    #[serde(default)]
    pub remote_host: String,
    #[serde(default)]
    pub enabled: Option<bool>,
}

#[derive(Deserialize)]
pub struct ImportGenieReq {
    pub nbi_url: String,
}

#[derive(Deserialize)]
pub struct LoginReq {
    pub username: String,
    pub password: String,
}

#[derive(Deserialize)]
pub struct CreateUserReq {
    pub username: String,
    #[serde(default)]
    pub display_name: String,
    pub password: String,
    pub role: String,
    pub enabled: Option<bool>,
}

#[derive(Deserialize)]
pub struct UpdateUserReq {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    pub role: String,
    pub enabled: Option<bool>,
}

#[derive(Deserialize)]
pub struct BulkDeleteStrReq {
    pub ids: Vec<String>,
}

pub fn admin_router(state: ApiState) -> Router {
    let max_upload_bytes: usize = std::env::var("ACS_FILE_MAX_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(|v: usize| v.clamp(1024 * 1024, 1024 * 1024 * 1024))
        .unwrap_or(128 * 1024 * 1024);
    Router::new()
        .route("/api/health", get(health))
        .route("/api/resources", get(get_resources))
        .route("/metrics", get(metrics))
        .route("/api/auth/me", get(auth_me))
        .route("/api/auth/login", post(auth_login))
        .route("/api/auth/logout", post(auth_logout))
        .route("/api/branding", get(get_branding))
        .route("/api/users", get(list_users).post(create_user))
        .route(
            "/api/users/{username}",
            put(update_user).delete(delete_user),
        )
        .route("/api/logo", get(get_logo).delete(delete_logo))
        .route("/api/upload-logo", post(upload_logo))
        .route("/api/stats", get(get_stats))
        .route("/api/profiles", get(list_profiles).post(create_profile))
        .route(
            "/api/profiles/{id}",
            put(update_profile).delete(delete_profile),
        )
        .route("/api/devices", get(list_devices))
        .route("/api/devices/bulk-delete", post(bulk_delete_devices))
        .route("/api/devices/bulk-superuser", post(bulk_set_superuser))
        .route("/api/devices/bulk-user", post(bulk_set_regular_user))
        .route("/api/devices/bulk-wan-user", post(bulk_set_wan_user))
        .route("/api/devices/bulk-wan-access", post(bulk_set_wan_access))
        .route("/api/devices/bulk-inform-interval", post(bulk_set_inform_interval))
        .route("/api/devices/bulk-acs-url", post(bulk_set_acs_url))
        .route("/api/devices/{id}", get(get_device_detail).delete(delete_device_api))
        .route("/api/devices/{id}/summon", post(summon_device))
        .route("/api/devices/{id}/refresh", post(refresh_device))
        .route("/api/devices/{id}/full-scan", post(full_scan_device))
        .route("/api/devices/{id}/ping", post(ping_diag_device))
        .route("/api/devices/{id}/traceroute", post(traceroute_diag_device))
        .route("/api/devices/{id}/reboot", post(reboot_device))
        .route("/api/devices/{id}/factory-reset", post(factory_reset_device))
        .route("/api/devices/{id}/delete-object", post(delete_device_object))
        .route("/api/devices/{id}/download", post(push_firmware_device))
        .route("/api/devices/{id}/tasks/clear", post(clear_pending_tasks_api))
        .route("/api/devices/{id}/tags", post(add_device_tag))
        .route("/api/devices/{id}/tags/{tag}", delete(remove_device_tag))
        .route("/api/devices/{id}/params", get(get_device_params_page).post(set_device_params))
        .route(
            "/api/devices/{id}/attributes",
            get(get_device_attributes).post(set_device_attributes),
        )
        .route("/api/devices/{id}/wifi", post(quick_update_wifi))
        .route("/api/devices/{id}/add-wan", post(add_wan_config))
        .route("/api/devices/{id}/add-port-mapping", post(add_port_mapping))
        .route("/api/devices/{id}/update-port-mapping", post(update_port_mapping))
        .route("/api/devices/{id}/cr-creds", post(save_device_cr_creds))
        .route("/api/devices/{id}/wan-access", post(set_wan_access))
        .route("/api/devices/{id}/wan-access/refresh", post(refresh_wan_access))
        .route("/api/acs/presets", get(acs_list_presets).post(acs_save_preset))
        .route("/api/acs/presets/{id}", delete(acs_delete_preset))
        .route("/api/acs/provisions", get(acs_list_provisions).post(acs_save_provision))
        .route("/api/acs/provisions/{id}", delete(acs_delete_provision))
        .route("/api/acs/virtual_parameters", get(acs_list_vparams).post(acs_save_vparam))
        .route("/api/acs/virtual_parameters/{id}", delete(acs_delete_vparam))
        .route("/api/acs/files", get(acs_list_files))
        .route(
            "/api/acs/files/{id}",
            delete(acs_delete_file).post(acs_upload_file),
        )
        .route("/api/tasks", get(list_tasks))
        .route("/api/tasks/{id}", delete(cancel_task_api))
        .route("/api/faults", get(list_faults).delete(clear_faults))
        .route("/api/settings", get(get_settings).post(save_settings))
        .route("/api/import/genieacs", post(import_genieacs))
        .route("/", get(serve_admin_index))
        .route("/{*path}", get(serve_static))
        .layer(DefaultBodyLimit::max(max_upload_bytes))
        .layer(middleware::from_fn_with_state(state.clone(), require_admin_auth))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

async fn require_admin_auth(
    State(st): State<ApiState>,
    req: Request,
    next: Next,
) -> impl IntoResponse {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let is_protected_api = path.starts_with("/api/")
        && path != "/api/health"
        && path != "/api/logo"
        && path != "/api/branding"
        && !path.starts_with("/api/auth/");

    if is_protected_api {
        let auth_enabled = st
            .db
            .get_setting("auth_enabled")
            .ok()
            .flatten()
            .map(|v| v == "true")
            .unwrap_or(false);
        if auth_enabled {
            let session = extract_auth_cookie(req.headers())
                .and_then(|tok| st.auth_tokens.lock().unwrap().get(&tok).cloned());
            let Some(session) = session else {
                return (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({ "ok": false, "error": "Unauthorized — silakan login terlebih dahulu" })),
                )
                    .into_response();
            };

            let is_admin_only = path == "/api/settings"
                || path.starts_with("/api/users")
                || path.starts_with("/api/import/")
                || path == "/api/upload-logo"
                || (path == "/api/logo" && method != axum::http::Method::GET)
                || (path.starts_with("/api/profiles")
                    && method != axum::http::Method::GET
                    && method != axum::http::Method::HEAD);

            if is_admin_only && session.role != "admin" {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "ok": false,
                        "error": "Akses ditolak — hanya admin yang dapat mengakses fitur ini"
                    })),
                )
                    .into_response();
            }

            let is_read_only_method = matches!(
                method,
                axum::http::Method::GET | axum::http::Method::HEAD | axum::http::Method::OPTIONS
            );
            if session.role != "admin" && session.role != "operator" && !is_read_only_method {
                return (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "ok": false,
                        "error": "Akses ditolak — role viewer hanya dapat melihat data"
                    })),
                )
                    .into_response();
            }
        }
    }
    next.run(req).await
}

async fn run_blocking<T, F>(f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> anyhow::Result<T> + Send + 'static,
{
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(err)) => Err(err.to_string()),
        Err(err) => Err(format!("database worker error: {err}")),
    }
}

async fn health(State(st): State<ApiState>) -> impl IntoResponse {
    let db = st.db.clone();
    let sessions_active = st.sessions.lock().map(|m| m.len()).unwrap_or(0);
    let uptime_seconds = st.started_at.elapsed().as_secs();
    match run_blocking(move || db.ops_metrics()).await {
        Ok(metrics) => {
            let mut tasks = serde_json::Map::new();
            for status in [
                "pending",
                "running",
                "waiting_transfer",
                "done",
                "failed",
                "cancelled",
            ] {
                let value = metrics
                    .get(&format!("tasks_{}", status))
                    .copied()
                    .unwrap_or(0);
                tasks.insert(status.to_string(), serde_json::json!(value));
            }
            let devices = serde_json::json!({
                "total": metrics.get("devices_total").copied().unwrap_or(0),
                "online": metrics.get("devices_online").copied().unwrap_or(0),
                "offline": metrics.get("devices_offline").copied().unwrap_or(0),
                "active": metrics.get("devices_active").copied().unwrap_or(0),
                "stale": metrics.get("devices_stale").copied().unwrap_or(0),
                "pending_tasks": metrics.get("devices_pending_tasks").copied().unwrap_or(0),
            });
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "status": "ok",
                    "app": "rust-acs",
                    "version": env!("CARGO_PKG_VERSION"),
                    "db": "ok",
                    "tasks": tasks,
                    "devices": devices,
                    "sessions_active": sessions_active,
                    "uptime_seconds": uptime_seconds
                })),
            )
        }
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "status": "degraded",
                "app": "rust-acs",
                "version": env!("CARGO_PKG_VERSION"),
                "db": "error",
                "error": e,
                "sessions_active": sessions_active,
                "uptime_seconds": uptime_seconds
            })),
        ),
    }
}

async fn metrics(State(st): State<ApiState>) -> impl IntoResponse {
    let db = st.db.clone();
    match run_blocking(move || db.ops_metrics()).await {
        Ok(metrics) => {
            let sessions_active = st.sessions.lock().map(|m| m.len()).unwrap_or(0);
            let uptime_seconds = st.started_at.elapsed().as_secs();
            let mut keys: Vec<String> = metrics.keys().cloned().collect();
            keys.sort();
            let mut out = String::new();
            out.push_str("# HELP rust_acs_info Rust-ACS build info\n");
            out.push_str("# TYPE rust_acs_info gauge\n");
            out.push_str(&format!(
                "rust_acs_info{{version=\"{}\"}} 1\n",
                env!("CARGO_PKG_VERSION")
            ));
            for key in keys {
                let value = metrics.get(&key).copied().unwrap_or(0);
                out.push_str(&format!(
                    "# TYPE rust_acs_{} gauge\nrust_acs_{} {}\n",
                    key, key, value
                ));
            }
            out.push_str("# TYPE rust_acs_cwmp_sessions_active gauge\n");
            out.push_str(&format!(
                "rust_acs_cwmp_sessions_active {}\n",
                sessions_active
            ));
            out.push_str("# TYPE rust_acs_uptime_seconds gauge\n");
            out.push_str(&format!("rust_acs_uptime_seconds {}\n", uptime_seconds));

            let resources = st.resources.latest_or_sample();
            let resource_gauges: [(&str, &str, f64); 22] = [
                (
                    "system_cpu_percent",
                    "Server-wide CPU usage percentage",
                    resources.server.cpu_percent,
                ),
                (
                    "system_cpu_cores",
                    "Number of CPU cores",
                    resources.server.cpu_cores as f64,
                ),
                (
                    "system_load1",
                    "1-minute load average",
                    resources.server.load_average[0],
                ),
                (
                    "system_load5",
                    "5-minute load average",
                    resources.server.load_average[1],
                ),
                (
                    "system_load15",
                    "15-minute load average",
                    resources.server.load_average[2],
                ),
                (
                    "system_memory_total_bytes",
                    "Total system memory in bytes",
                    resources.server.memory_total_bytes as f64,
                ),
                (
                    "system_memory_used_bytes",
                    "Used system memory in bytes",
                    resources.server.memory_used_bytes as f64,
                ),
                (
                    "system_memory_percent",
                    "System memory usage percentage",
                    resources.server.memory_percent,
                ),
                (
                    "system_swap_used_bytes",
                    "Used swap in bytes",
                    resources.server.swap_used_bytes as f64,
                ),
                (
                    "system_uptime_seconds",
                    "Server uptime in seconds",
                    resources.server.uptime_seconds as f64,
                ),
                (
                    "process_cpu_percent",
                    "Rust-ACS process CPU usage as percentage of total server CPU capacity",
                    resources.app.cpu_percent,
                ),
                (
                    "process_cpu_per_core_percent",
                    "Rust-ACS process CPU usage relative to one CPU core (can exceed 100)",
                    resources.app.cpu_per_core_percent,
                ),
                (
                    "process_resident_memory_bytes",
                    "Rust-ACS process resident memory in bytes",
                    resources.app.memory_rss_bytes as f64,
                ),
                (
                    "process_virtual_memory_bytes",
                    "Rust-ACS process virtual memory in bytes",
                    resources.app.memory_virtual_bytes as f64,
                ),
                (
                    "process_threads",
                    "Rust-ACS process thread count",
                    resources.app.threads as f64,
                ),
                (
                    "process_open_fds",
                    "Rust-ACS process open file descriptors",
                    resources.app.open_fds as f64,
                ),
                (
                    "process_io_read_bytes",
                    "Rust-ACS process bytes read",
                    resources.app.io_read_bytes as f64,
                ),
                (
                    "process_io_write_bytes",
                    "Rust-ACS process bytes written",
                    resources.app.io_write_bytes as f64,
                ),
                (
                    "disk_used_bytes",
                    "Used disk space in bytes on the database filesystem",
                    resources.disk.used_bytes as f64,
                ),
                (
                    "disk_total_bytes",
                    "Total disk space in bytes on the database filesystem",
                    resources.disk.total_bytes as f64,
                ),
                (
                    "database_size_bytes",
                    "SQLite database size including WAL in bytes",
                    resources.database.total_size_bytes as f64,
                ),
                (
                    "network_receive_bytes_total",
                    "Total bytes received on non-loopback interfaces",
                    resources.network.rx_bytes as f64,
                ),
            ];
            for (name, help, value) in resource_gauges {
                out.push_str(&format!("# HELP rust_acs_{} {}\n", name, help));
                out.push_str(&format!("# TYPE rust_acs_{} gauge\n", name));
                out.push_str(&format!("rust_acs_{} {}\n", name, value));
            }
            out.push_str("# HELP rust_acs_network_transmit_bytes_total Total bytes transmitted on non-loopback interfaces\n");
            out.push_str("# TYPE rust_acs_network_transmit_bytes_total gauge\n");
            out.push_str(&format!(
                "rust_acs_network_transmit_bytes_total {}\n",
                resources.network.tx_bytes
            ));
            (
                [(
                    header::CONTENT_TYPE,
                    "text/plain; version=0.0.4; charset=utf-8",
                )],
                out,
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            format!("# error: {}\n", e),
        )
            .into_response(),
    }
}

async fn get_resources(State(st): State<ApiState>) -> impl IntoResponse {
    let monitor = st.resources.clone();
    match tokio::task::spawn_blocking(move || monitor.report()).await {
        Ok(report) => (StatusCode::OK, Json(serde_json::to_value(report).unwrap())),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("resource monitor error: {err}") })),
        ),
    }
}

async fn get_stats(State(st): State<ApiState>) -> impl IntoResponse {
    let db = st.db.clone();
    match run_blocking(move || db.stats()).await {
        Ok(s) => (StatusCode::OK, Json(serde_json::to_value(s).unwrap())),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        ),
    }
}

async fn list_profiles(State(st): State<ApiState>) -> impl IntoResponse {
    Json(st.vendor.list_profiles())
}

async fn create_profile(
    State(st): State<ApiState>,
    Json(profile): Json<VendorProfile>,
) -> (StatusCode, Json<serde_json::Value>) {
    match st.vendor.create_profile(profile) {
        Ok(profile) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "profile": profile })),
        ),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": error })),
        ),
    }
}

async fn update_profile(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    Json(profile): Json<VendorProfile>,
) -> (StatusCode, Json<serde_json::Value>) {
    match st.vendor.update_profile(&id, profile) {
        Ok(profile) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "profile": profile })),
        ),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": error })),
        ),
    }
}

async fn delete_profile(
    State(st): State<ApiState>,
    Path(id): Path<String>,
) -> (StatusCode, Json<serde_json::Value>) {
    match st.vendor.delete_profile(&id) {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true })),
        ),
        Err(error) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": error })),
        ),
    }
}

async fn list_devices(
    State(st): State<ApiState>,
    Query(q): Query<DeviceListQuery>,
) -> impl IntoResponse {
    let db = st.db.clone();
    let result = run_blocking(move || -> anyhow::Result<serde_json::Value> {
        let page = db.list_devices_page(&q)?;
        let ids: Vec<String> = page.page.items.iter().map(|d| d.id.clone()).collect();
        let meta = db.device_runtime_meta(&ids)?;
        let mut value = serde_json::to_value(&page)?;
        if let Some(items) = value.get_mut("items").and_then(|v| v.as_array_mut()) {
            for item in items.iter_mut() {
                let Some(id) = item.get("id").and_then(|v| v.as_str()).map(|s| s.to_string()) else {
                    continue;
                };
                if let Some(m) = meta.get(&id) {
                    if let Some(obj) = item.as_object_mut() {
                        obj.insert("pending_tasks".to_string(), serde_json::json!(m.pending_tasks));
                        obj.insert(
                            "last_cwmp_request".to_string(),
                            serde_json::json!(m.last_cwmp_request),
                        );
                        obj.insert(
                            "periodic_inform_interval".to_string(),
                            serde_json::json!(m.periodic_inform_interval),
                        );
                    }
                }
            }
        }
        Ok(value)
    })
    .await;
    match result {
        Ok(page) => (StatusCode::OK, Json(page)),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        ),
    }
}

async fn get_device_detail(
    State(st): State<ApiState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let db = st.db.clone();
    let vendor = st.vendor.clone();
    let device_id = id.clone();
    let result = run_blocking(move || -> anyhow::Result<Option<serde_json::Value>> {
        let Some(dev) = db.get_device(&device_id)? else {
            return Ok(None);
        };
        let params = db.get_device_params_list(&device_id).unwrap_or_default();
        let param_map: HashMap<String, String> = params
            .iter()
            .map(|p| (p.path.clone(), p.value.clone()))
            .collect();
        let remote_access =
            cwmp::inspect_wan_remote_access(&dev.vendor_profile, &dev.model_name, &param_map);
        let tasks = db.list_tasks(Some(&device_id)).unwrap_or_default();
        let thresholds = db.get_rx_thresholds().unwrap_or_default();
        let profile = vendor.profile_for_device(&dev.oui, &dev.manufacturer, &dev.model_name);
        let attr_key = format!("param_attributes::{}", device_id);
        let rpc_key = format!("rpc_methods::{}", device_id);
        let history_key = format!("inform_event_history::{}", device_id);
        let settings = db
            .get_settings(&[attr_key.as_str(), rpc_key.as_str(), history_key.as_str()])
            .unwrap_or_default();
        let parameter_attributes = settings
            .get(&attr_key)
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            .unwrap_or_else(|| serde_json::json!({}));
        let rpc_methods = settings
            .get(&rpc_key)
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            .unwrap_or_else(|| serde_json::json!([]));
        let inform_event_history = settings
            .get(&history_key)
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            .unwrap_or_else(|| serde_json::json!([]));
        let cwmp_requests = db.list_cwmp_requests(&device_id).unwrap_or_default();
        Ok(Some(serde_json::json!({
            "device": dev,
            "parameters": params,
            "tasks": tasks,
            "thresholds": thresholds,
            "profile": profile,
            "parameter_attributes": parameter_attributes,
            "rpc_methods": rpc_methods,
            "inform_event_history": inform_event_history,
            "cwmp_requests": cwmp_requests,
            "remote_access": remote_access
        })))
    })
    .await;

    match result {
        Ok(Some(value)) => (StatusCode::OK, Json(value)),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Device not found" })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        ),
    }
}

async fn get_device_params_page(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    Query(q): Query<ParamPageQuery>,
) -> impl IntoResponse {
    let db = st.db.clone();
    match run_blocking(move || {
        db.get_device_params_page(&id, q.q.as_deref(), q.page, q.limit)
    })
    .await
    {
        Ok(page) => (StatusCode::OK, Json(serde_json::to_value(page).unwrap())),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        ),
    }
}

async fn delete_device_api(
    State(st): State<ApiState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match st.db.delete_device(&id) {
        Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "ok": true }))),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "ok": false, "error": e.to_string() }))),
    }
}

async fn bulk_delete_devices(
    State(st): State<ApiState>,
    Json(req): Json<BulkDeleteStrReq>,
) -> impl IntoResponse {
    match st.db.delete_devices_bulk(&req.ids) {
        Ok(cnt) => (StatusCode::OK, Json(serde_json::json!({ "ok": true, "deleted": cnt }))),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "ok": false, "error": e.to_string() }))),
    }
}

fn default_true() -> bool {
    true
}

fn queue_full_response(e: anyhow::Error) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
    )
}

#[derive(Deserialize)]
struct BulkSuperUserReq {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    target: String,
    #[serde(default = "default_true")]
    summon: bool,
}

async fn bulk_set_superuser(
    State(st): State<ApiState>,
    Json(req): Json<BulkSuperUserReq>,
) -> impl IntoResponse {
    let settings = st.db.get_all_settings().unwrap_or_default();
    let enabled = settings
        .get("bulk_superuser_enabled")
        .map(|v| v == "true")
        .unwrap_or(false);
    if !enabled {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "Fitur Ganti SuperUser Massal masih Nonaktif. Aktifkan & simpan dulu di form."
            })),
        );
    }

    let username = if !req.username.trim().is_empty() {
        req.username.trim().to_string()
    } else {
        settings
            .get("bulk_superuser_user")
            .cloned()
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let password = if !req.password.trim().is_empty() {
        req.password.trim().to_string()
    } else {
        settings
            .get("bulk_superuser_pass")
            .cloned()
            .unwrap_or_default()
            .trim()
            .to_string()
    };

    if username.is_empty() && password.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "Isi minimal Username atau Password SuperAdmin baru terlebih dahulu."
            })),
        );
    }

    let target = if !req.target.trim().is_empty() {
        req.target.trim().to_string()
    } else {
        settings
            .get("bulk_superuser_target")
            .cloned()
            .unwrap_or_else(|| "online".to_string())
    };

    let all_devs = st.db.list_devices(None).unwrap_or_default();
    let mut queued = 0usize;
    let mut to_summon: Vec<(String, String, String)> = Vec::new();

    for d in &all_devs {
        let is_online = crate::db::is_recent_rfc3339(&d.last_inform, 600);

        let matched = match target.as_str() {
            "all" => true,
            "online" => is_online,
            vendor => d.vendor_profile == vendor,
        };
        if !matched {
            continue;
        }

        let pmap = st.db.get_device_params_map(&d.id).unwrap_or_default();
        let updates = cwmp::resolve_superuser_params(&d.vendor_profile, &pmap, &username, &password);
        if updates.is_empty() {
            continue;
        }

        if st
            .db
            .enqueue_task(&d.id, "set_params", &serde_json::json!({ "params": updates }))
            .is_ok()
        {
            queued += 1;
            if req.summon && !d.connection_request_url.trim().is_empty() {
                to_summon.push((
                    d.connection_request_url.clone(),
                    d.connection_request_user.clone(),
                    d.connection_request_pass.clone(),
                ));
            }
        }
    }

    let summon_dispatched = to_summon.len();
    if !to_summon.is_empty() {
        tokio::spawn(async move {
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
            let mut handles = Vec::new();
            for (url, u, p) in to_summon {
                let permit = sem.clone().acquire_owned().await;
                if let Ok(permit) = permit {
                    handles.push(tokio::spawn(async move {
                        let _p = permit;
                        let _ = cwmp::summon_device(&url, &u, &p).await;
                    }));
                }
            }
            for h in handles {
                let _ = h.await;
            }
        });
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "queued": queued,
            "summon_dispatched": summon_dispatched,
            "total_devices": all_devs.len(),
            "target": target,
            "message": format!("Berhasil antrekan ganti SuperUser ke {} ONT ({} Summon berjalan di background)", queued, summon_dispatched)
        })),
    )
}

#[derive(Deserialize)]
struct BulkRegularUserReq {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    target: String,
    #[serde(default = "default_true")]
    summon: bool,
}

async fn bulk_set_regular_user(
    State(st): State<ApiState>,
    Json(req): Json<BulkRegularUserReq>,
) -> impl IntoResponse {
    let settings = st.db.get_all_settings().unwrap_or_default();
    let enabled = settings
        .get("bulk_user_enabled")
        .map(|v| v == "true")
        .unwrap_or(false);
    if !enabled {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "Fitur Ganti User Biasa Massal masih Nonaktif. Aktifkan & simpan dulu di form."
            })),
        );
    }

    let username = if !req.username.trim().is_empty() {
        req.username.trim().to_string()
    } else {
        settings
            .get("bulk_user_user")
            .cloned()
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let password = if !req.password.trim().is_empty() {
        req.password.trim().to_string()
    } else {
        settings
            .get("bulk_user_pass")
            .cloned()
            .unwrap_or_default()
            .trim()
            .to_string()
    };

    if username.is_empty() && password.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "Isi minimal Username atau Password User Biasa baru terlebih dahulu."
            })),
        );
    }

    let target = if !req.target.trim().is_empty() {
        req.target.trim().to_string()
    } else {
        settings
            .get("bulk_user_target")
            .cloned()
            .unwrap_or_else(|| "online".to_string())
    };

    let all_devs = st.db.list_devices(None).unwrap_or_default();
    let mut queued = 0usize;
    let mut to_summon: Vec<(String, String, String)> = Vec::new();

    for d in &all_devs {
        let is_online = crate::db::is_recent_rfc3339(&d.last_inform, 600);

        let matched = match target.as_str() {
            "all" => true,
            "online" => is_online,
            vendor => d.vendor_profile == vendor,
        };
        if !matched {
            continue;
        }

        let pmap = st.db.get_device_params_map(&d.id).unwrap_or_default();
        let updates = cwmp::resolve_regular_user_params(&d.vendor_profile, &pmap, &username, &password);
        if updates.is_empty() {
            continue;
        }

        if st
            .db
            .enqueue_task(&d.id, "set_params", &serde_json::json!({ "params": updates }))
            .is_ok()
        {
            queued += 1;
            if req.summon && !d.connection_request_url.trim().is_empty() {
                to_summon.push((
                    d.connection_request_url.clone(),
                    d.connection_request_user.clone(),
                    d.connection_request_pass.clone(),
                ));
            }
        }
    }

    let summon_dispatched = to_summon.len();
    if !to_summon.is_empty() {
        tokio::spawn(async move {
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
            let mut handles = Vec::new();
            for (url, u, p) in to_summon {
                let permit = sem.clone().acquire_owned().await;
                if let Ok(permit) = permit {
                    handles.push(tokio::spawn(async move {
                        let _p = permit;
                        let _ = cwmp::summon_device(&url, &u, &p).await;
                    }));
                }
            }
            for h in handles {
                let _ = h.await;
            }
        });
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "queued": queued,
            "summon_dispatched": summon_dispatched,
            "total_devices": all_devs.len(),
            "target": target,
            "message": format!("Berhasil antrekan ganti User Biasa ke {} ONT ({} Summon berjalan di background)", queued, summon_dispatched)
        })),
    )
}

#[derive(Deserialize)]
struct BulkWanUserReq {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    target: String,
    #[serde(default = "default_true")]
    summon: bool,
}

async fn bulk_set_wan_user(
    State(st): State<ApiState>,
    Json(req): Json<BulkWanUserReq>,
) -> impl IntoResponse {
    let settings = st.db.get_all_settings().unwrap_or_default();
    let enabled = settings
        .get("bulk_wan_user_enabled")
        .map(|v| v == "true")
        .unwrap_or(false);
    if !enabled {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "Fitur Ganti WAN Remote User Massal masih Nonaktif. Aktifkan & simpan dulu di form."
            })),
        );
    }

    let username = if !req.username.trim().is_empty() {
        req.username.trim().to_string()
    } else {
        settings
            .get("bulk_wan_user_user")
            .cloned()
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let password = if !req.password.trim().is_empty() {
        req.password.trim().to_string()
    } else {
        settings
            .get("bulk_wan_user_pass")
            .cloned()
            .unwrap_or_default()
            .trim()
            .to_string()
    };

    if username.is_empty() && password.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "Isi minimal Username atau Password WAN Remote User baru terlebih dahulu."
            })),
        );
    }

    let target = if !req.target.trim().is_empty() {
        req.target.trim().to_string()
    } else {
        settings
            .get("bulk_wan_user_target")
            .cloned()
            .unwrap_or_else(|| "online".to_string())
    };

    let all_devs = st.db.list_devices(None).unwrap_or_default();
    let mut queued = 0usize;
    let mut to_summon: Vec<(String, String, String)> = Vec::new();

    for d in &all_devs {
        let is_online = crate::db::is_recent_rfc3339(&d.last_inform, 600);

        let matched = match target.as_str() {
            "all" => true,
            "online" => is_online,
            vendor => d.vendor_profile == vendor,
        };
        if !matched {
            continue;
        }

        let pmap = st.db.get_device_params_map(&d.id).unwrap_or_default();
        let updates = cwmp::resolve_wan_user_params(&d.vendor_profile, &pmap, &username, &password);
        if updates.is_empty() {
            continue;
        }

        if st
            .db
            .enqueue_task(&d.id, "set_params", &serde_json::json!({ "params": updates }))
            .is_ok()
        {
            queued += 1;
            if req.summon && !d.connection_request_url.trim().is_empty() {
                to_summon.push((
                    d.connection_request_url.clone(),
                    d.connection_request_user.clone(),
                    d.connection_request_pass.clone(),
                ));
            }
        }
    }

    let summon_dispatched = to_summon.len();
    if !to_summon.is_empty() {
        tokio::spawn(async move {
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
            let mut handles = Vec::new();
            for (url, u, p) in to_summon {
                let permit = sem.clone().acquire_owned().await;
                if let Ok(permit) = permit {
                    handles.push(tokio::spawn(async move {
                        let _p = permit;
                        let _ = cwmp::summon_device(&url, &u, &p).await;
                    }));
                }
            }
            for h in handles {
                let _ = h.await;
            }
        });
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "queued": queued,
            "summon_dispatched": summon_dispatched,
            "total_devices": all_devs.len(),
            "target": target,
            "message": format!("Berhasil antrekan ganti WAN Remote User ke {} ONT ({} Summon berjalan di background)", queued, summon_dispatched)
        })),
    )
}

#[derive(Deserialize)]
struct WanAccessReq {
    enable: bool,
    #[serde(default = "default_true")]
    summon: bool,
}

async fn set_wan_access(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    Json(req): Json<WanAccessReq>,
) -> impl IntoResponse {
    let Some(dev) = st.db.get_device(&id).ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Device not found" })),
        );
    };
    let pmap = st.db.get_device_params_map(&id).unwrap_or_default();
    let plan = cwmp::plan_wan_remote_access(
        &dev.vendor_profile,
        &dev.model_name,
        &pmap,
        req.enable,
    );
    if !plan.supported {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": plan.message })),
        );
    }

    let mut task_id: Option<String> = None;
    if let Some(obj) = plan.add_object.as_ref() {
        match st.db.enqueue_task(&id, "add_object", obj) {
            Ok(tid) => task_id = Some(tid),
            Err(e) => return queue_full_response(e),
        }
    }
    if !plan.updates.is_empty() {
        let updates = normalize_remote_access_updates(plan.updates.clone(), &pmap);
        let payload = serde_json::json!({
            "params": updates,
            "refresh_paths": plan.refresh_paths.clone(),
        });
        match st.db.enqueue_task(&id, "set_params", &payload) {
            Ok(tid) => task_id = Some(tid),
            Err(e) => return queue_full_response(e),
        }
    }
    if task_id.is_none() {
        for path in &plan.refresh_paths {
            if let Ok(tid) = st.db.enqueue_task(
                &id,
                "get_params",
                &serde_json::json!({ "paths": [path] }),
            ) {
                task_id = Some(tid);
            }
        }
    }

    let summon = if req.summon {
        cwmp::summon_device(
            &dev.connection_request_url,
            &dev.connection_request_user,
            &dev.connection_request_pass,
        )
        .await
        .unwrap_or_else(|e| format!("Queued ({})", e))
    } else {
        "Queued".to_string()
    };

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "task_id": task_id,
            "already_desired": plan.already_desired,
            "message": plan.message,
            "summon": summon
        })),
    )
}

async fn refresh_wan_access(
    State(st): State<ApiState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let Some(dev) = st.db.get_device(&id).ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Device not found" })),
        );
    };
    let pmap = st.db.get_device_params_map(&id).unwrap_or_default();
    let paths = cwmp::wan_remote_access_refresh_paths(
        &dev.vendor_profile,
        &dev.model_name,
        &pmap,
    );
    if paths.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "Vendor ini belum memiliki path remote access WAN yang bisa di-refresh."
            })),
        );
    }
    let mut last_tid = String::new();
    for path in &paths {
        if let Ok(tid) = st.db.enqueue_task(
            &id,
            "get_params",
            &serde_json::json!({ "paths": [path] }),
        ) {
            last_tid = tid;
        }
    }
    let summon = cwmp::summon_device(
        &dev.connection_request_url,
        &dev.connection_request_user,
        &dev.connection_request_pass,
    )
    .await
    .unwrap_or_else(|e| format!("Queued ({})", e));
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "task_id": last_tid,
            "paths": paths,
            "summon": summon
        })),
    )
}

#[derive(Deserialize)]
struct BulkWanAccessReq {
    #[serde(default)]
    enable: Option<bool>,
    #[serde(default)]
    target: String,
    #[serde(default = "default_true")]
    summon: bool,
}

async fn bulk_set_wan_access(
    State(st): State<ApiState>,
    Json(req): Json<BulkWanAccessReq>,
) -> impl IntoResponse {
    let settings = st.db.get_all_settings().unwrap_or_default();
    let enabled = settings
        .get("bulk_wan_access_enabled")
        .map(|v| v == "true")
        .unwrap_or(false);
    if !enabled {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "Fitur Remote Access via WAN Massal masih Nonaktif. Aktifkan & simpan dulu di form."
            })),
        );
    }

    let enable = req.enable.unwrap_or_else(|| {
        settings
            .get("bulk_wan_access_action")
            .map(|v| v.trim() != "disable")
            .unwrap_or(true)
    });
    let target = if !req.target.trim().is_empty() {
        req.target.trim().to_string()
    } else {
        settings
            .get("bulk_wan_access_target")
            .cloned()
            .unwrap_or_else(|| "online".to_string())
    };

    let all_devs = st.db.list_devices(None).unwrap_or_default();
    let mut queued = 0usize;
    let mut already = 0usize;
    let mut skipped = 0usize;
    let mut failed = 0usize;
    let mut to_summon: Vec<(String, String, String)> = Vec::new();

    for d in &all_devs {
        let is_online = crate::db::is_recent_rfc3339(&d.last_inform, 600);
        let matched = match target.as_str() {
            "all" => true,
            "online" => is_online,
            vendor => d.vendor_profile == vendor,
        };
        if !matched {
            continue;
        }

        let pmap = st.db.get_device_params_map(&d.id).unwrap_or_default();
        let plan = cwmp::plan_wan_remote_access(
            &d.vendor_profile,
            &d.model_name,
            &pmap,
            enable,
        );
        if !plan.supported {
            skipped += 1;
            continue;
        }
        if plan.updates.is_empty() && plan.add_object.is_none() {
            if plan.already_desired {
                already += 1;
            } else {
                skipped += 1;
            }
            continue;
        }

        let mut any_task = false;
        if let Some(obj) = plan.add_object.as_ref() {
            if st.db.enqueue_task(&d.id, "add_object", obj).is_ok() {
                any_task = true;
            }
        }
        if !plan.updates.is_empty() {
            let updates = normalize_remote_access_updates(plan.updates.clone(), &pmap);
            let payload = serde_json::json!({
                "params": updates,
                "refresh_paths": plan.refresh_paths.clone(),
            });
            if st.db.enqueue_task(&d.id, "set_params", &payload).is_ok() {
                any_task = true;
            }
        }
        if any_task {
            queued += 1;
            if req.summon && !d.connection_request_url.trim().is_empty() {
                to_summon.push((
                    d.connection_request_url.clone(),
                    d.connection_request_user.clone(),
                    d.connection_request_pass.clone(),
                ));
            }
        } else {
            failed += 1;
        }
    }

    let summon_dispatched = to_summon.len();
    if !to_summon.is_empty() {
        tokio::spawn(async move {
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
            let mut handles = Vec::new();
            for (url, u, p) in to_summon {
                let permit = sem.clone().acquire_owned().await;
                if let Ok(permit) = permit {
                    handles.push(tokio::spawn(async move {
                        let _p = permit;
                        let _ = cwmp::summon_device(&url, &u, &p).await;
                    }));
                }
            }
            for h in handles {
                let _ = h.await;
            }
        });
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "queued": queued,
            "already": already,
            "skipped": skipped,
            "failed": failed,
            "summon_dispatched": summon_dispatched,
            "total_devices": all_devs.len(),
            "target": target,
            "enable": enable,
            "message": format!(
                "Berhasil antrekan {} remote access WAN ke {} ONT ({} sudah sesuai, {} dilewati, {} gagal antre, {} Summon berjalan di background)",
                if enable { "aktivasi" } else { "penonaktifan" },
                queued,
                already,
                skipped,
                failed,
                summon_dispatched
            )
        })),
    )
}

#[derive(Deserialize)]
struct BulkInformReq {
    interval: u32,
    #[serde(default)]
    target: String,
    #[serde(default = "default_true")]
    summon: bool,
}

async fn bulk_set_inform_interval(
    State(st): State<ApiState>,
    Json(req): Json<BulkInformReq>,
) -> impl IntoResponse {
    let sec = req.interval.clamp(30, 86400);
    let target = if req.target.trim().is_empty() {
        "online"
    } else {
        req.target.trim()
    };

    let all_devs = st.db.list_devices(None).unwrap_or_default();
    let mut queued = 0usize;
    let mut to_summon: Vec<(String, String, String)> = Vec::new();

    for d in &all_devs {
        let is_online = crate::db::is_recent_rfc3339(&d.last_inform, 600);
        if target == "online" && !is_online {
            continue;
        }
        let prefix = if d.data_model == "TR-181" {
            "Device.ManagementServer"
        } else {
            "InternetGatewayDevice.ManagementServer"
        };
        let updates = vec![
            serde_json::json!({ "name": format!("{}.PeriodicInformEnable", prefix), "value": "true", "type": "xsd:boolean" }),
            serde_json::json!({ "name": format!("{}.PeriodicInformInterval", prefix), "value": sec.to_string(), "type": "xsd:unsignedInt" }),
        ];
        if st
            .db
            .enqueue_task(&d.id, "set_params", &serde_json::json!({ "params": updates }))
            .is_ok()
        {
            queued += 1;
            if req.summon && !d.connection_request_url.trim().is_empty() {
                to_summon.push((
                    d.connection_request_url.clone(),
                    d.connection_request_user.clone(),
                    d.connection_request_pass.clone(),
                ));
            }
        }
    }

    let summon_dispatched = to_summon.len();
    if !to_summon.is_empty() {
        tokio::spawn(async move {
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
            let mut handles = Vec::new();
            for (url, u, p) in to_summon {
                if let Ok(permit) = sem.clone().acquire_owned().await {
                    handles.push(tokio::spawn(async move {
                        let _p = permit;
                        let _ = cwmp::summon_device(&url, &u, &p).await;
                    }));
                }
            }
            for h in handles {
                let _ = h.await;
            }
        });
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "interval": sec,
            "queued": queued,
            "summon_dispatched": summon_dispatched,
            "message": format!("Interval {} detik diantrekan ke {} ONT ({} Summon di background)", sec, queued, summon_dispatched)
        })),
    )
}

#[derive(Deserialize)]
struct BulkAcsUrlReq {
    #[serde(default)]
    url: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    target: String,
    #[serde(default = "default_true")]
    summon: bool,
}

async fn bulk_set_acs_url(
    State(st): State<ApiState>,
    Json(req): Json<BulkAcsUrlReq>,
) -> impl IntoResponse {
    let settings = st.db.get_all_settings().unwrap_or_default();
    let enabled = settings
        .get("bulk_acs_url_enabled")
        .map(|v| v == "true")
        .unwrap_or(false);
    if !enabled {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "Fitur Ubah URL TR-069 Massal masih Nonaktif. Aktifkan & simpan dulu di form."
            })),
        );
    }

    let url = if !req.url.trim().is_empty() {
        req.url.trim().to_string()
    } else {
        settings
            .get("bulk_acs_url")
            .cloned()
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "URL TR-069 wajib diawali http:// atau https:// (contoh: http://192.168.8.8:7547/)"
            })),
        );
    }

    let acs_user = if !req.username.trim().is_empty() {
        req.username.trim().to_string()
    } else {
        settings.get("bulk_acs_user").cloned().unwrap_or_default().trim().to_string()
    };
    let acs_pass = if !req.password.trim().is_empty() {
        req.password.trim().to_string()
    } else {
        settings.get("bulk_acs_pass").cloned().unwrap_or_default().trim().to_string()
    };
    let target = if !req.target.trim().is_empty() {
        req.target.trim().to_string()
    } else {
        settings
            .get("bulk_acs_url_target")
            .cloned()
            .unwrap_or_else(|| "online".to_string())
    };

    let all_devs = st.db.list_devices(None).unwrap_or_default();
    let mut queued = 0usize;
    let mut to_summon: Vec<(String, String, String)> = Vec::new();

    for d in &all_devs {
        let is_online = crate::db::is_recent_rfc3339(&d.last_inform, 600);
        let matched = match target.as_str() {
            "all" => true,
            "online" => is_online,
            vendor => d.vendor_profile == vendor,
        };
        if !matched {
            continue;
        }
        let prefix = if d.data_model == "TR-181" {
            "Device.ManagementServer"
        } else {
            "InternetGatewayDevice.ManagementServer"
        };
        let mut updates = vec![
            serde_json::json!({ "name": format!("{}.URL", prefix), "value": url, "type": "xsd:string" }),
        ];
        if !acs_user.is_empty() {
            updates.push(serde_json::json!({ "name": format!("{}.Username", prefix), "value": acs_user, "type": "xsd:string" }));
        }
        if !acs_pass.is_empty() {
            updates.push(serde_json::json!({ "name": format!("{}.Password", prefix), "value": acs_pass, "type": "xsd:string" }));
        }
        if st
            .db
            .enqueue_task(&d.id, "set_params", &serde_json::json!({ "params": updates }))
            .is_ok()
        {
            queued += 1;
            if req.summon && !d.connection_request_url.trim().is_empty() {
                to_summon.push((
                    d.connection_request_url.clone(),
                    d.connection_request_user.clone(),
                    d.connection_request_pass.clone(),
                ));
            }
        }
    }

    let summon_dispatched = to_summon.len();
    if !to_summon.is_empty() {
        tokio::spawn(async move {
            let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
            let mut handles = Vec::new();
            for (u_url, u, p) in to_summon {
                if let Ok(permit) = sem.clone().acquire_owned().await {
                    handles.push(tokio::spawn(async move {
                        let _p = permit;
                        let _ = cwmp::summon_device(&u_url, &u, &p).await;
                    }));
                }
            }
            for h in handles {
                let _ = h.await;
            }
        });
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "url": url,
            "queued": queued,
            "summon_dispatched": summon_dispatched,
            "message": format!("URL TR-069 ({}) diantrekan ke {} ONT ({} Summon di background)", url, queued, summon_dispatched)
        })),
    )
}

async fn summon_device(
    State(st): State<ApiState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let Some(dev) = st.db.get_device(&id).ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Device not found" })),
        );
    };
    match cwmp::summon_device(
        &dev.connection_request_url,
        &dev.connection_request_user,
        &dev.connection_request_pass,
    )
    .await
    {
        Ok(msg) => (StatusCode::OK, Json(serde_json::json!({ "ok": true, "message": msg }))),
        Err(err) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "ok": false, "error": err })),
        ),
    }
}

async fn refresh_device(
    State(st): State<ApiState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let Some(dev) = st.db.get_device(&id).ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Device not found" })),
        );
    };
    let mut last_tid = String::new();
    // Manual refresh must re-probe the WLAN subtree even if an old transient
    // 9005 fault previously marked it unsupported; otherwise clients/config
    // would stay frozen indefinitely.
    cwmp::clear_wlan_unsupported_subtrees(&st.db, &id);
    let unsupported = cwmp::get_unsupported_subtrees(&st.db, &id);
    for subtree in st.vendor.refresh_subtrees_for_device(
        &dev.data_model, &dev.model_name, &dev.software_version
    ) {
        if unsupported.contains(&subtree) {
            continue;
        }
        if let Ok(tid) = st
            .db
            .enqueue_task(&id, "get_params", &serde_json::json!({ "paths": [subtree] }))
        {
            last_tid = tid;
        }
    }
    let summon_res = cwmp::summon_device(
        &dev.connection_request_url,
        &dev.connection_request_user,
        &dev.connection_request_pass,
    )
    .await;
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "task_id": last_tid,
            "summon": summon_res.unwrap_or_else(|e| format!("Queued (summon note: {})", e))
        })),
    )
}

async fn reboot_device(
    State(st): State<ApiState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let Some(dev) = st.db.get_device(&id).ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Device not found" })),
        );
    };
    let tid = match st.db.enqueue_task(&id, "reboot", &serde_json::json!({})) {
        Ok(tid) => tid,
        Err(e) => return queue_full_response(e),
    };
    let summon_res = cwmp::summon_device(
        &dev.connection_request_url,
        &dev.connection_request_user,
        &dev.connection_request_pass,
    )
    .await;
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "task_id": tid,
            "summon": summon_res.unwrap_or_else(|e| format!("Queued (summon note: {})", e))
        })),
    )
}

/// Normalize UI/API values to the lexical form declared by the parameter's XSD
/// type. FiberHome (and several other ONTs) reject boolean `Enable` updates when
/// they are sent as plain xsd:string, or when values like `disable/0/false` are
/// not normalized to a valid boolean literal.
///
/// `current_value` is the value the CPE last reported for this parameter. Some
/// firmwares (mostly ZTE/Huawei) only accept `1`/`0` for booleans even though
/// both forms are valid xsd:boolean, so keep the same lexical style the CPE
/// itself uses to avoid regressions on those devices.
fn normalize_param_value_for_type(
    value: &str,
    xsd_type: &str,
    current_value: Option<&str>,
) -> String {
    let ty = xsd_type.trim().to_ascii_lowercase();
    if ty.contains("boolean") {
        let normalized = match value.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" | "enable" | "enabled" | "aktif" => Some(true),
            "0" | "false" | "no" | "off" | "disable" | "disabled" | "nonaktif" | "mati" => {
                Some(false)
            }
            _ => None,
        };
        if let Some(flag) = normalized {
            let numeric_style = matches!(current_value.map(str::trim), Some("1") | Some("0"));
            return if numeric_style {
                if flag { "1" } else { "0" }.to_string()
            } else if flag {
                "true".to_string()
            } else {
                "false".to_string()
            };
        }
    } else if ty.contains("int") || ty.contains("unsigned") || ty.contains("long") {
        return value.trim().to_string();
    }
    value.to_string()
}

fn normalize_remote_access_updates(
    mut updates: Vec<serde_json::Value>,
    current: &HashMap<String, String>,
) -> Vec<serde_json::Value> {
    for item in updates.iter_mut() {
        let Some(name) = item.get("name").and_then(|v| v.as_str()).map(str::to_string) else {
            continue;
        };
        let value = item
            .get("value")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let param_type = item
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("xsd:string");
        let normalized = normalize_param_value_for_type(
            &value,
            param_type,
            current.get(&name).map(String::as_str),
        );
        if let Some(obj) = item.as_object_mut() {
            obj.insert("value".to_string(), serde_json::Value::String(normalized));
        }
    }
    updates
}

async fn set_device_params(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    Json(req): Json<SetParamsReq>,
) -> impl IntoResponse {
    let Some(dev) = st.db.get_device(&id).ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Device not found" })),
        );
    };
    let stored_types = st.db.get_device_param_types(&id).unwrap_or_default();
    let stored_values = st.db.get_device_params_map(&id).unwrap_or_default();
    let items: Vec<serde_json::Value> = req
        .params
        .into_iter()
        .map(|p| {
            let param_type = p
                .param_type
                .filter(|t| !t.trim().is_empty())
                .or_else(|| stored_types.get(&p.name).cloned())
                .unwrap_or_else(|| "xsd:string".to_string());
            let value = normalize_param_value_for_type(
                &p.value,
                &param_type,
                stored_values.get(&p.name).map(String::as_str),
            );
            serde_json::json!({
                "name": p.name,
                "value": value,
                "type": param_type
            })
        })
        .collect();
    let tid = match st.db.enqueue_task(
        &id,
        "set_params",
        &serde_json::json!({ "params": items }),
    ) {
        Ok(tid) => tid,
        Err(e) => return queue_full_response(e),
    };

    let summon_msg = if req.summon.unwrap_or(true) {
        cwmp::summon_device(
            &dev.connection_request_url,
            &dev.connection_request_user,
            &dev.connection_request_pass,
        )
        .await
        .unwrap_or_else(|e| format!("Queued ({})", e))
    } else {
        "Queued".to_string()
    };

    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "task_id": tid, "summon": summon_msg })),
    )
}

async fn quick_update_wifi(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    Json(req): Json<QuickWifiReq>,
) -> impl IntoResponse {
    let Some(dev) = st.db.get_device(&id).ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Device not found" })),
        );
    };
    let idx = req.wlan_index.unwrap_or(1);
    let base = format!("InternetGatewayDevice.LANDevice.1.WLANConfiguration.{}", idx);
    let mut updates = Vec::new();
    if let Some(en) = req.enable {
        updates.push(serde_json::json!({
            "name": format!("{}.Enable", base),
            "value": if en { "true" } else { "false" },
            "type": "xsd:boolean"
        }));
    }
    if let Some(ssid) = req.ssid {
        if !ssid.trim().is_empty() {
            updates.push(serde_json::json!({
                "name": format!("{}.SSID", base),
                "value": ssid.trim(),
                "type": "xsd:string"
            }));
        }
    }
    if let Some(sec) = req.security_mode {
        let s = sec.trim();
        if !s.is_empty() {
            let beacon = if s.eq_ignore_ascii_case("None") { "None" } else { s };
            updates.push(serde_json::json!({
                "name": format!("{}.BeaconType", base),
                "value": beacon,
                "type": "xsd:string"
            }));
        }
    }
    if let Some(pass) = req.password {
        if pass.len() >= 8 {
            let existing = st.db.get_device_params_map(&id).unwrap_or_default();
            let candidates = [
                format!("{}.PreSharedKey.1.KeyPassphrase", base),
                format!("{}.KeyPassphrase", base),
                format!("{}.PreSharedKey.1.PreSharedKey", base),
            ];
            let mut matched: Vec<String> = candidates
                .iter()
                .filter(|p| existing.contains_key(*p))
                .cloned()
                .collect();
            if matched.is_empty() {
                matched.push(candidates[0].clone());
            }
            for path in matched {
                updates.push(serde_json::json!({ "name": path, "value": pass, "type": "xsd:string" }));
            }
        }
    }
    if updates.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "Isi SSID, Security Mode, atau Password (min 8 karakter)" })),
        );
    }
    let tid = match st
        .db
        .enqueue_task(&id, "set_params", &serde_json::json!({ "params": updates }))
    {
        Ok(tid) => tid,
        Err(e) => return queue_full_response(e),
    };
    let summon_msg = cwmp::summon_device(
        &dev.connection_request_url,
        &dev.connection_request_user,
        &dev.connection_request_pass,
    )
    .await
    .unwrap_or_else(|e| format!("Queued ({})", e));
    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "task_id": tid, "summon": summon_msg })),
    )
}

async fn factory_reset_device(
    State(st): State<ApiState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let Some(dev) = st.db.get_device(&id).ok().flatten() else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "ok": false, "error": "Device not found" })));
    };
    let tid = match st.db.enqueue_task(&id, "factory_reset", &serde_json::json!({})) {
        Ok(tid) => tid,
        Err(e) => return queue_full_response(e),
    };
    let summon = cwmp::summon_device(&dev.connection_request_url, &dev.connection_request_user, &dev.connection_request_pass)
        .await
        .unwrap_or_else(|e| format!("Queued ({})", e));
    (StatusCode::OK, Json(serde_json::json!({ "ok": true, "task_id": tid, "summon": summon })))
}

async fn delete_device_object(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    Json(req): Json<DeleteObjReq>,
) -> impl IntoResponse {
    let Some(dev) = st.db.get_device(&id).ok().flatten() else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "ok": false, "error": "Device not found" })));
    };
    let mut obj = req.object_name.trim().to_string();
    if !obj.ends_with('.') {
        obj.push('.');
    }
    let tid = match st
        .db
        .enqueue_task(&id, "delete_object", &serde_json::json!({ "object_name": obj }))
    {
        Ok(tid) => tid,
        Err(e) => return queue_full_response(e),
    };
    let summon = cwmp::summon_device(&dev.connection_request_url, &dev.connection_request_user, &dev.connection_request_pass)
        .await
        .unwrap_or_else(|e| format!("Queued ({})", e));
    (StatusCode::OK, Json(serde_json::json!({ "ok": true, "task_id": tid, "summon": summon })))
}

fn resolve_cwmp_public_base(
    st: &ApiState,
    request_base: Option<&str>,
    headers: &HeaderMap,
) -> String {
    if let Some(base) = request_base.map(str::trim).filter(|s| !s.is_empty()) {
        return base.trim_end_matches('/').to_string();
    }
    if let Ok(base) = std::env::var("ACS_PUBLIC_URL") {
        let trimmed = base.trim().trim_end_matches('/').to_string();
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    if let Some(base) = st
        .db
        .get_setting("acs_public_url")
        .ok()
        .flatten()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
    {
        return base;
    }
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(',').next().unwrap_or("http").trim())
        .filter(|v| *v == "http" || *v == "https")
        .unwrap_or("http");
    let forwarded = headers
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(',').next().unwrap_or("").trim().to_string())
        .filter(|s| !s.is_empty());
    let host_header = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1")
        .trim();
    let host = if let Some(fh) = forwarded {
        fh
    } else if host_header.starts_with('[') {
        host_header
            .find(']')
            .map(|i| host_header[..=i].to_string())
            .unwrap_or_else(|| host_header.to_string())
    } else {
        host_header
            .split(':')
            .next()
            .unwrap_or("127.0.0.1")
            .to_string()
    };
    let cwmp_port: u16 = std::env::var("CWMP_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(7547);
    let has_port = if host.starts_with('[') {
        host.contains("]:")
    } else {
        host.contains(':')
    };
    if has_port {
        format!("{}://{}", proto, host)
    } else {
        format!("{}://{}:{}", proto, host, cwmp_port)
    }
}

async fn push_firmware_device(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<PushFirmwareReq>,
) -> impl IntoResponse {
    let Some(dev) = st.db.get_device(&id).ok().flatten() else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "ok": false, "error": "Device not found" })));
    };
    let mut url = req.url.trim().to_string();
    let mut file_type = req.file_type;
    let mut size = req.size;
    let mut base_url: Option<String> = None;
    let file_id = req
        .file_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    if let Some(ref fid) = file_id {
        let Some(rec) = st.db.get_acs_file(fid).ok().flatten() else {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "ok": false, "error": "File firmware tidak ditemukan" })),
            );
        };
        if !cwmp::files::file_path(fid).is_file() {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "ok": false, "error": "File firmware tidak ada di storage" })),
            );
        }
        let base = resolve_cwmp_public_base(&st, req.acs_url.as_deref(), &headers);
        let token = cwmp::files::make_file_token(&st.db, fid);
        url = format!("{}/acs-files/{}", base.trim_end_matches('/'), token);
        base_url = Some(base);
        if file_type.is_none() {
            file_type = Some(rec.file_type.clone());
        }
        if size.is_none() {
            size = Some(rec.size.max(0) as u64);
        }
    }
    if url.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "URL firmware atau file_id wajib diisi"
            })),
        );
    }
    let payload = serde_json::json!({
        "file_type": file_type.unwrap_or_else(|| "1 Firmware Upgrade Image".to_string()),
        "url": url,
        "size": size.unwrap_or(0),
        "file_id": file_id,
        "base_url": base_url,
        "url_expires_in": if file_id.is_some() { Some(cwmp::files::file_token_ttl_secs()) } else { None }
    });
    let tid = match st.db.enqueue_task(&id, "download", &payload) {
        Ok(tid) => tid,
        Err(e) => return queue_full_response(e),
    };
    let summon = cwmp::summon_device(&dev.connection_request_url, &dev.connection_request_user, &dev.connection_request_pass)
        .await
        .unwrap_or_else(|e| format!("Queued ({})", e));
    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "task_id": tid, "url": url, "summon": summon })),
    )
}

async fn full_scan_device(
    State(st): State<ApiState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let Some(dev) = st.db.get_device(&id).ok().flatten() else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "ok": false, "error": "Device not found" })));
    };
    let root = if dev.data_model == "TR-181" { "Device." } else { "InternetGatewayDevice." };
    let tid = match st
        .db
        .enqueue_task(&id, "get_params", &serde_json::json!({ "paths": [root] }))
    {
        Ok(tid) => tid,
        Err(e) => return queue_full_response(e),
    };
    let summon = cwmp::summon_device(&dev.connection_request_url, &dev.connection_request_user, &dev.connection_request_pass)
        .await
        .unwrap_or_else(|e| format!("Queued ({})", e));
    (StatusCode::OK, Json(serde_json::json!({ "ok": true, "task_id": tid, "root": root, "summon": summon })))
}

async fn ping_diag_device(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    Json(req): Json<PingDiagReq>,
) -> impl IntoResponse {
    let Some(dev) = st.db.get_device(&id).ok().flatten() else {
        return (StatusCode::NOT_FOUND, Json(serde_json::json!({ "ok": false, "error": "Device not found" })));
    };
    let host = req.host.trim();
    if host.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": "Host tujuan ping wajib diisi" })));
    }
    let count = req.count.unwrap_or(4).clamp(1, 100);
    let prefix = if dev.data_model == "TR-181" { "Device.IP.Diagnostics.IPPing" } else { "InternetGatewayDevice.IPPingDiagnostics" };
    let updates = vec![
        serde_json::json!({ "name": format!("{}.Host", prefix), "value": host, "type": "xsd:string" }),
        serde_json::json!({ "name": format!("{}.NumberOfRepetitions", prefix), "value": count.to_string(), "type": "xsd:unsignedInt" }),
        serde_json::json!({ "name": format!("{}.Timeout", prefix), "value": "2000", "type": "xsd:unsignedInt" }),
        serde_json::json!({ "name": format!("{}.DiagnosticsState", prefix), "value": "Requested", "type": "xsd:string" }),
    ];
    let tid = match st
        .db
        .enqueue_task(&id, "set_params", &serde_json::json!({ "params": updates }))
    {
        Ok(tid) => tid,
        Err(e) => return queue_full_response(e),
    };
    let _ = st
        .db
        .enqueue_task(&id, "get_params", &serde_json::json!({ "paths": [format!("{}.", prefix)] }));
    let summon = cwmp::summon_device(&dev.connection_request_url, &dev.connection_request_user, &dev.connection_request_pass)
        .await
        .unwrap_or_else(|e| format!("Queued ({})", e));
    (StatusCode::OK, Json(serde_json::json!({ "ok": true, "task_id": tid, "host": host, "summon": summon })))
}

async fn traceroute_diag_device(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    Json(req): Json<TraceRouteReq>,
) -> impl IntoResponse {
    let Some(dev) = st.db.get_device(&id).ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Device not found" })),
        );
    };
    let host = req.host.trim();
    if host.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "Host tujuan traceroute wajib diisi" })),
        );
    }
    let max_hops = req.max_hops.unwrap_or(30).clamp(1, 64);
    let tries = req.tries.unwrap_or(3).clamp(1, 10);
    let timeout_ms = req.timeout_ms.unwrap_or(5000).clamp(500, 60_000);
    let prefix = if dev.data_model == "TR-181" {
        "Device.IP.Diagnostics.TraceRoute"
    } else {
        "InternetGatewayDevice.TraceRouteDiagnostics"
    };
    let updates = vec![
        serde_json::json!({ "name": format!("{}.Host", prefix), "value": host, "type": "xsd:string" }),
        serde_json::json!({ "name": format!("{}.NumberOfTries", prefix), "value": tries.to_string(), "type": "xsd:unsignedInt" }),
        serde_json::json!({ "name": format!("{}.MaxHopCount", prefix), "value": max_hops.to_string(), "type": "xsd:unsignedInt" }),
        serde_json::json!({ "name": format!("{}.Timeout", prefix), "value": timeout_ms.to_string(), "type": "xsd:unsignedInt" }),
        serde_json::json!({ "name": format!("{}.DiagnosticsState", prefix), "value": "Requested", "type": "xsd:string" }),
    ];
    let tid = match st
        .db
        .enqueue_task(&id, "set_params", &serde_json::json!({ "params": updates }))
    {
        Ok(tid) => tid,
        Err(e) => return queue_full_response(e),
    };
    let _ = st.db.enqueue_task(
        &id,
        "get_params",
        &serde_json::json!({ "paths": [format!("{}.", prefix)] }),
    );
    let summon = cwmp::summon_device(
        &dev.connection_request_url,
        &dev.connection_request_user,
        &dev.connection_request_pass,
    )
    .await
    .unwrap_or_else(|e| format!("Queued ({})", e));
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "task_id": tid,
            "host": host,
            "max_hops": max_hops,
            "tries": tries,
            "timeout_ms": timeout_ms,
            "prefix": prefix,
            "summon": summon
        })),
    )
}

async fn add_device_tag(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    Json(req): Json<TagReq>,
) -> impl IntoResponse {
    let tag = req.tag.trim().to_string();
    if tag.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": "Tag kosong" })));
    }
    if let Ok(Some(mut dev)) = st.db.get_device(&id) {
        if !dev.tags.contains(&tag) {
            dev.tags.push(tag);
            let _ = st.db.update_device_tags(&id, &dev.tags);
        }
        return (StatusCode::OK, Json(serde_json::json!({ "ok": true, "tags": dev.tags })));
    }
    (StatusCode::NOT_FOUND, Json(serde_json::json!({ "ok": false, "error": "Device not found" })))
}

async fn remove_device_tag(
    State(st): State<ApiState>,
    Path((id, tag)): Path<(String, String)>,
) -> impl IntoResponse {
    if let Ok(Some(mut dev)) = st.db.get_device(&id) {
        dev.tags.retain(|t| t != &tag);
        let _ = st.db.update_device_tags(&id, &dev.tags);
        return (StatusCode::OK, Json(serde_json::json!({ "ok": true, "tags": dev.tags })));
    }
    (StatusCode::NOT_FOUND, Json(serde_json::json!({ "ok": false, "error": "Device not found" })))
}

#[derive(Deserialize)]
struct SetDeviceAttributesReq {
    attributes: AttributePayloadInput,
    #[serde(default)]
    summon: Option<bool>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum AttributePayloadInput {
    List(Vec<AttributePayloadItem>),
    Map(HashMap<String, AttributePayloadItem>),
}

#[derive(Deserialize, Default)]
struct AttributePayloadItem {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    notification: Option<i32>,
    #[serde(default, alias = "notificationChange")]
    notification_change: Option<bool>,
    #[serde(default, alias = "accessList")]
    access_list: Option<Vec<String>>,
}

async fn get_device_attributes(
    State(st): State<ApiState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if st.db.get_device(&id).ok().flatten().is_none() {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Device not found" })),
        );
    }
    let attr_key = format!("param_attributes::{}", id);
    let rpc_key = format!("rpc_methods::{}", id);
    let settings = st
        .db
        .get_settings(&[attr_key.as_str(), rpc_key.as_str()])
        .unwrap_or_default();
    let attributes = settings
        .get(&attr_key)
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        .unwrap_or_else(|| serde_json::json!({}));
    let rpc_methods = settings
        .get(&rpc_key)
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
        .unwrap_or_else(|| serde_json::json!([]));
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "attributes": attributes,
            "rpc_methods": rpc_methods
        })),
    )
}

async fn set_device_attributes(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    Json(req): Json<SetDeviceAttributesReq>,
) -> impl IntoResponse {
    let Some(dev) = st.db.get_device(&id).ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Device not found" })),
        );
    };
    let mut updates: Vec<serde_json::Value> = Vec::new();
    let mut push_update = |name: String, item: AttributePayloadItem| {
        let name = name.trim().to_string();
        if name.is_empty() {
            return;
        }
        updates.push(serde_json::json!({
            "name": name,
            "notification": item.notification.unwrap_or(0),
            "notification_change": item.notification_change.unwrap_or(false),
            "access_list": item.access_list.unwrap_or_default()
        }));
    };
    match req.attributes {
        AttributePayloadInput::List(items) => {
            for item in items {
                let Some(name) = item.name.clone() else {
                    continue;
                };
                push_update(name, item);
            }
        }
        AttributePayloadInput::Map(map) => {
            for (name, item) in map {
                push_update(name, item);
            }
        }
    }
    if updates.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "Minimal satu parameter attribute harus diisi"
            })),
        );
    }
    let tid = match st.db.enqueue_task(
        &id,
        "set_attributes",
        &serde_json::json!({ "attributes": updates }),
    ) {
        Ok(tid) => tid,
        Err(e) => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
            );
        }
    };
    let summon_msg = if req.summon.unwrap_or(true) {
        cwmp::summon_device(
            &dev.connection_request_url,
            &dev.connection_request_user,
            &dev.connection_request_pass,
        )
        .await
        .unwrap_or_else(|e| format!("Queued ({})", e))
    } else {
        "Queued".to_string()
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "task_id": tid,
            "summon": summon_msg
        })),
    )
}

async fn list_tasks(
    State(st): State<ApiState>,
    Query(q): Query<PaginationQuery>,
) -> impl IntoResponse {
    let db = st.db.clone();
    let result = run_blocking(move || -> anyhow::Result<serde_json::Value> {
        let page = db.list_tasks_page(
            q.device_id.as_deref(),
            q.status.as_deref(),
            q.page,
            q.limit,
        )?;
        let mut counts = db.task_status_counts()?;
        let all_count: i64 = counts.values().sum();
        counts.insert("all".to_string(), all_count);
        let mut value = serde_json::to_value(page)?;
        if let Some(obj) = value.as_object_mut() {
            obj.insert("counts".to_string(), serde_json::to_value(counts)?);
        }
        Ok(value)
    })
    .await;
    match result {
        Ok(page) => (StatusCode::OK, Json(page)),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        ),
    }
}

async fn cancel_task_api(
    State(st): State<ApiState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let db = st.db.clone();
    match run_blocking(move || db.cancel_task(&id)).await {
        Ok(true) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "status": "cancelled" })),
        ),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "ok": false,
                "error": "Task tidak ditemukan atau sudah selesai"
            })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn clear_pending_tasks_api(
    State(st): State<ApiState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if st.db.get_device(&id).ok().flatten().is_none() {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Device not found" })),
        );
    }
    let db = st.db.clone();
    let device_id = id.clone();
    match run_blocking(move || db.cancel_pending_tasks(&device_id)).await {
        Ok(cancelled) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "cancelled": cancelled })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn list_faults(
    State(st): State<ApiState>,
    Query(q): Query<PaginationQuery>,
) -> impl IntoResponse {
    let db = st.db.clone();
    match run_blocking(move || {
        db.list_faults_page(q.device_id.as_deref(), q.code.as_deref(), q.page, q.limit)
    })
    .await
    {
        Ok(page) => (StatusCode::OK, Json(serde_json::to_value(page).unwrap())),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        ),
    }
}

async fn clear_faults(State(st): State<ApiState>) -> impl IntoResponse {
    match st.db.clear_faults() {
        Ok(deleted) => (StatusCode::OK, Json(serde_json::json!({ "ok": true, "deleted": deleted }))),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "ok": false, "error": e.to_string() }))),
    }
}

async fn get_settings(State(st): State<ApiState>) -> impl IntoResponse {
    Json(st.db.get_all_settings().unwrap_or_default())
}

async fn save_settings(
    State(st): State<ApiState>,
    Json(items): Json<HashMap<String, String>>,
) -> impl IntoResponse {
    let enabled = |key: &str| items.get(key).map(|v| v.as_str() == "true").unwrap_or(false);
    for (enable_key, user_key, pass_key, label) in [
        ("nbi_auth_enabled", "nbi_auth_user", "nbi_auth_pass", "NBI"),
        ("cwmp_auth_enabled", "cwmp_auth_user", "cwmp_auth_pass", "CWMP"),
    ] {
        if enabled(enable_key) {
            let u = items.get(user_key).map(|v| v.trim()).unwrap_or("");
            let p = items.get(pass_key).map(|v| v.trim()).unwrap_or("");
            if u.is_empty() || p.is_empty() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({
                        "ok": false,
                        "error": format!("Autentikasi {label} aktif: username dan password wajib diisi.")
                    })),
                );
            }
        }
    }

    let previous = st.db.get_all_settings().unwrap_or_default();
    match st.db.save_settings(&items) {
        Ok(_) => {
            if let Ok(all) = st.db.get_all_settings() {
                let cu = all.get("cr_username").filter(|v| !v.trim().is_empty()).map(|v| v.as_str()).unwrap_or("acs");
                let cp = all.get("cr_password").filter(|v| !v.trim().is_empty()).map(|v| v.as_str()).unwrap_or("acs123");
                cwmp::set_global_cr_creds(cu, cp);

                let old_user = previous.get("admin_user").map(|v| v.as_str()).unwrap_or("admin");
                let old_pass = previous.get("admin_pass").map(|v| v.as_str()).unwrap_or("admin123");
                let new_user = all.get("admin_user").map(|v| v.as_str()).unwrap_or("admin");
                let new_pass = all.get("admin_pass").map(|v| v.as_str()).unwrap_or("admin123");
                if old_user != new_user || old_pass != new_pass {
                    // Password/username admin berubah: semua sesi lama langsung tidak berlaku.
                    st.auth_tokens.lock().unwrap().clear();
                }
            }
            (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

#[derive(Deserialize)]
struct DeviceCrCredsReq {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    push_to_modem: bool,
}

async fn save_device_cr_creds(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    Json(req): Json<DeviceCrCredsReq>,
) -> impl IntoResponse {
    let Some(dev) = st.db.get_device(&id).ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Device not found" })),
        );
    };
    let u = req.username.trim();
    let p = req.password.trim();
    if let Err(e) = st.db.update_device_cr_creds(&id, u, p) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        );
    }
    if req.push_to_modem {
        let prefix = if dev.data_model == "TR-181" {
            "Device.ManagementServer"
        } else {
            "InternetGatewayDevice.ManagementServer"
        };
        let _ = st.db.enqueue_task(
            &id,
            "set_params",
            &serde_json::json!({
                "cr_sync": true,
                "params": [
                    { "name": format!("{}.ConnectionRequestUsername", prefix), "value": u, "type": "xsd:string" },
                    { "name": format!("{}.ConnectionRequestPassword", prefix), "value": p, "type": "xsd:string" }
                ]
            }),
        );
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "message": if req.push_to_modem {
                "Kredensial Connection Request disimpan & diantrekan ke modem"
            } else {
                "Kredensial Connection Request perangkat berhasil disimpan untuk Summon"
            }
        })),
    )
}

async fn import_genieacs(
    State(st): State<ApiState>,
    Json(req): Json<ImportGenieReq>,
) -> impl IntoResponse {
    match importer::import_from_genieacs_nbi(&req.nbi_url, &st.db, &st.vendor).await {
        Ok(count) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "imported": count })),
        ),
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({ "ok": false, "error": e })),
        ),
    }
}

const WAN_SERVICE_LEAF_CANDIDATES: &[&str] = &[
    "X_CT-COM_ServiceList",
    "X_TDTC_ServiceList",
    "X_ZTE-COM_ServiceList",
    "X_HW_SERVICELIST",
    "X_HW_ServiceList",
    "X_FH_ServiceList",
    "X_CMCC_ServiceList",
    "X_CU_ServiceList",
    "X_D0542D_ServiceList",
    "X_ALU_COM_ServiceList",
    "X_NOKIA_ServiceList",
];

const WAN_BIND_LEAF_CANDIDATES: &[&str] = &[
    "X_CT-COM_LanInterface",
    "X_TDTC_LanInterfaceBind",
    "X_TDTC_LanInterface",
    "X_ZTE-COM_LanInterface",
    "X_HW_LanInterface",
    "X_FH_LanInterface",
    "X_CMCC_LanInterface",
    "X_ALU-COM_LanInterface",
    "X_ALU_COM_LanInterface",
    "X_NOKIA_LanInterface",
    "X_CU_LanInterface",
];

const WAN_VLAN_LEAF_CANDIDATES: &[&str] = &[
    "X_ZTE-COM_VLANID",
    "X_ZTE-COM_VlanID",
    "X_HW_VLAN",
    "X_FH_VLAN",
    "X_CMCC_VLANIDMark",
    "X_CT-COM_VlanID",
    "X_ALU_COM_VlanID",
    "X_TDTC_VLAN",
    "VLANID",
    "VLANIDMark",
];

const WAN_VLAN_ENABLE_LEAF_CANDIDATES: &[&str] = &[
    "X_ZTE-COM_VLANEnable",
    "X_TDTC_VLANEnabled",
    "X_HW_VLANEnable",
    "X_FH_VLANEnable",
    "X_CMCC_VLANEnable",
    "VLANEnable",
    "VLANEnabled",
];

const WAN_DHCP_LEAF_CANDIDATES: &[&str] = &[
    "X_CT-COM_LanInterface-DHCPEnable",
    "X_TDTC_LanInterface-DHCPEnable",
    "X_ZTE-COM_LanInterface-DHCPEnable",
    "X_CMCC_LanInterface-DHCPEnable",
    "X_HW_DHCPEnable",
    "X_FH_DHCPEnable",
];

#[derive(Debug)]
struct ResolvedWanMode {
    conn_mode: String,
    is_routed: bool,
}

fn parse_connection_types(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in raw.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        let token = token.trim();
        if !token.is_empty() && !out.iter().any(|t: &String| t.eq_ignore_ascii_case(token)) {
            out.push(token.to_string());
        }
    }
    out
}

fn collect_possible_types<F>(all_params: &HashMap<String, String>, mut matches: F) -> Vec<String>
where
    F: FnMut(&str) -> bool,
{
    let mut out = Vec::new();
    for (path, value) in all_params {
        if !path.ends_with(".PossibleConnectionTypes") || !matches(path) {
            continue;
        }
        for token in parse_connection_types(value) {
            if !out.iter().any(|t: &String| t.eq_ignore_ascii_case(&token)) {
                out.push(token);
            }
        }
    }
    out
}

fn advertised_connection_types(
    all_params: &HashMap<String, String>,
    wcd: u32,
    slot_type: &str,
    slot: u32,
) -> Vec<String> {
    let exact = format!(
        "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.{}.{}.{}.PossibleConnectionTypes",
        wcd, slot_type, slot
    );
    if let Some(raw) = all_params.get(&exact) {
        let parsed = parse_connection_types(raw);
        if !parsed.is_empty() {
            return parsed;
        }
    }
    let same_slot = collect_possible_types(all_params, |path| {
        path.contains(&format!(".WANConnectionDevice.{}.{}.", wcd, slot_type))
    });
    if !same_slot.is_empty() {
        return same_slot;
    }
    // Jangan meminjam PossibleConnectionTypes milik tipe slot lain (mis. WANPPP
    // capabilities dipakai untuk WANIP). Jika tipe slot target belum punya data,
    // biarkan kosong agar pemetaan standar TR-098 yang dipakai sebagai fallback.
    collect_possible_types(all_params, |path| {
        path.contains(".WANConnectionDevice.") && path.contains(&format!(".{}.", slot_type))
    })
}


// Trust a Nokia PPP bridge that is already working on this device.

// Verified device/firmware capability, independent of existing WANs.
fn verified_nokia_g240w_bridge(
    params: &HashMap<String, String>
) -> bool {
    let model_ok = [
        "InternetGatewayDevice.DeviceInfo.ModelName",
        "InternetGatewayDevice.DeviceInfo.ProductClass",
        "DeviceID.ProductClass",
    ].iter().any(|path| {
        params.get(*path)
            .is_some_and(|v| v.eq_ignore_ascii_case("G-240W-L"))
    });

    model_ok && params.get(
        "InternetGatewayDevice.DeviceInfo.SoftwareVersion"
    ).is_some_and(|v| v == "3FE46606CGBA08")
}

fn observed_nokia_ppp_bridge(
    all_params: &HashMap<String, String>
) -> bool {
    all_params.iter().any(|(path, value)| {

        let Some(base) = path.strip_suffix(".ConnectionType") else {
            return false;
        };

        let Some(rest) = base.strip_prefix(
            "InternetGatewayDevice.WANDevice.1.WANConnectionDevice."
        ) else {
            return false;
        };

        let Some((wcd, tail)) = rest.split_once('.') else {
            return false;
        };

        let Some(slot) = tail.strip_prefix("WANPPPConnection.") else {
            return false;
        };

        if wcd.parse::<u32>().ok().filter(|n| *n > 0).is_none()
            || slot.parse::<u32>().ok().filter(|n| *n > 0).is_none()
        {
            return false;
        }

        value.eq_ignore_ascii_case("PPPoE_Bridged")
            && all_params.get(
                &format!("{}.X_D0542D_ServiceList", base)
            ).is_some_and(|v| v.eq_ignore_ascii_case("OTHER"))
            && all_params.contains_key(
                &format!("{}.X_ALU-COM_LanInterface", base)
            )
            && all_params.get(
                &format!("{}.ConnectionStatus", base)
            ).is_some_and(|v| v.eq_ignore_ascii_case("Connected"))
    })
}

fn resolve_wan_connection_mode(
    raw_mode: &str,
    slot_type: &str,
    wcd: u32,
    slot: u32,
    all_params: &HashMap<String, String>,
) -> Result<ResolvedWanMode, String> {
    let raw = raw_mode.trim();
    if raw.is_empty() {
        return Err("Connection mode wajib diisi".to_string());
    }
    let is_bridged = raw.to_ascii_lowercase().contains("bridged");
    let is_routed = raw.to_ascii_lowercase().contains("routed");
    if !is_bridged && !is_routed {
        return Err(format!(
            "Connection mode '{}' tidak dikenali. Gunakan IP_Routed, PPPoE_Routed, IP_Bridged, atau PPPoE_Bridged",
            raw
        ));
    }


    let advertised = advertised_connection_types(
        all_params, wcd, slot_type, slot
    );

    // ZAIVNET: Nokia firmware may omit a working bridge mode
    // from PossibleConnectionTypes. Only allow this fallback
    // for a new WCD with an observed, connected Nokia bridge.
    let requested_wcd_prefix = format!(
        "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.{}.",
        wcd
    );

    if slot_type == "WANPPPConnection"
        && raw.eq_ignore_ascii_case("PPPoE_Bridged")
        && !all_params.keys().any(|p| {
            p.starts_with(&requested_wcd_prefix)
        })
        && (
            observed_nokia_ppp_bridge(all_params)
            || verified_nokia_g240w_bridge(all_params)
        )
    {
        return Ok(ResolvedWanMode {
            conn_mode: "PPPoE_Bridged".to_string(),
            is_routed: false,
        });
    }

    let find_advertised = |candidate: &str| -> Option<String> {
        advertised
            .iter()
            .find(|t| t.eq_ignore_ascii_case(candidate))
            .cloned()
    };

    if advertised.is_empty() {
        // Data model perangkat belum terbaca: pakai pemetaan standar TR-098
        // (WANIPConnection -> IP_Bridged, WANPPPConnection -> PPPoE_Bridged).
        let conn_mode = if is_bridged {
            if slot_type == "WANIPConnection" {
                "IP_Bridged".to_string()
            } else {
                "PPPoE_Bridged".to_string()
            }
        } else {
            raw.to_string()
        };
        return Ok(ResolvedWanMode {
            conn_mode,
            is_routed: !is_bridged,
        });
    }

    if is_bridged {
        let preferred = if raw.eq_ignore_ascii_case("PPPoE_Bridged") {
            "PPPoE_Bridged"
        } else if raw.eq_ignore_ascii_case("IP_Bridged") {
            "IP_Bridged"
        } else if slot_type == "WANIPConnection" {
            "IP_Bridged"
        } else {
            "PPPoE_Bridged"
        };
        let alternate = if preferred == "IP_Bridged" {
            "PPPoE_Bridged"
        } else {
            "IP_Bridged"
        };
        if let Some(mode) = find_advertised(preferred).or_else(|| find_advertised(alternate)) {
            return Ok(ResolvedWanMode {
                conn_mode: mode,
                is_routed: false,
            });
        }
        return Err(format!(
            "Mode bridge tidak didukung slot {} ini. PossibleConnectionTypes perangkat: {}",
            slot_type,
            advertised.join(",")
        ));
    }

    let mode = if let Some(found) = find_advertised(raw) {
        found
    } else if let Some(found) = find_advertised("IP_Routed") {
        found
    } else if let Some(found) = find_advertised("PPPoE_Routed") {
        found
    } else {
        return Err(format!(
            "Mode routed tidak didukung slot {} ini. PossibleConnectionTypes perangkat: {}",
            slot_type,
            advertised.join(",")
        ));
    };
    Ok(ResolvedWanMode {
        conn_mode: mode,
        is_routed: true,
    })
}

fn normalize_service_list_with_voip_case(raw: &str, voip_token: &str) -> String {
    let mut tokens = Vec::new();
    for token in raw.split(|c: char| c == ',' || c == ';' || c == '|' || c == '_' || c.is_whitespace()) {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let upper = token.to_ascii_uppercase();
        let normalized = match upper.as_str() {
            "INTERNET" => "INTERNET".to_string(),
            "TR069" | "TR-069" => "TR069".to_string(),
            "VOIP" | "VOICE" => voip_token.to_string(),
            "OTHER" => "Other".to_string(),
            _ => token.to_string(),
        };
        if !tokens.iter().any(|t: &String| t.eq_ignore_ascii_case(&normalized)) {
            tokens.push(normalized);
        }
    }
    tokens.join("_")
}

#[cfg(test)]
fn normalize_service_list(raw: &str) -> String {
    normalize_service_list_with_voip_case(raw, "VoIP")
}

fn normalize_service_list_for_device(
    raw: &str,
    all_params: &HashMap<String, String>,
) -> String {
    // F609 memakai token VOIP huruf besar, sedangkan F660/F670/F663/F670L
    // memakai VoIP. Ikuti gaya yang sudah dipakai perangkat agar nilai ServiceList
    // yang dikirim cocok dengan nilai yang sudah diterima CPE.
    let mut upper_voip = 0usize;
    let mut mixed_voip = 0usize;
    for (path, value) in all_params {
        if !path.to_ascii_lowercase().ends_with("servicelist") {
            continue;
        }
        for token in value.split(|c: char| c == ',' || c == ';' || c == '|' || c == '_' || c.is_whitespace()) {
            let token = token.trim();
            if token.is_empty() {
                continue;
            }
            if token.eq_ignore_ascii_case("voip") || token.eq_ignore_ascii_case("voice") {
                if token.eq("VOIP") || token.eq("VOICE") {
                    upper_voip += 1;
                } else if token.eq("VoIP") || token.eq("Voip") {
                    mixed_voip += 1;
                }
            }
        }
    }
    let voip_token = if upper_voip > mixed_voip { "VOIP" } else { "VoIP" };
    normalize_service_list_with_voip_case(raw, voip_token)
}

fn detect_wan_leaf(all_params: &HashMap<String, String>, candidates: &[&str]) -> Option<String> {
    for cand in candidates {
        let suffix = format!(".{}", cand);
        if all_params.keys().any(|k| {
            k.contains(".WANConnectionDevice.")
                && (k.contains(".WANPPPConnection.") || k.contains(".WANIPConnection."))
                && k.ends_with(&suffix)
        }) {
            return Some((*cand).to_string());
        }
    }
    None
}

fn is_wcd_direct_leaf(key: &str, leaf: &str) -> bool {
    let Some(rest) = key.strip_prefix("InternetGatewayDevice.WANDevice.1.WANConnectionDevice.") else {
        return false;
    };
    let Some((wcd, tail)) = rest.split_once('.') else {
        return false;
    };
    !wcd.is_empty()
        && wcd.chars().all(|c| c.is_ascii_digit())
        && tail == leaf
}

fn detect_wcd_leaf(
    all_params: &HashMap<String, String>,
    wcd: u32,
    candidates: &[&str],
) -> Option<String> {
    let prefix = format!(
        "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.{}.",
        wcd
    );
    for cand in candidates {
        let exact = format!("{}{}", prefix, cand);
        if all_params.contains_key(&exact) {
            return Some((*cand).to_string());
        }
    }
    // WCD baru (belum ada di cache): pakai pola leaf WCD yang sama dari WCD lain.
    for cand in candidates {
        if all_params.keys().any(|k| is_wcd_direct_leaf(k, cand)) {
            return Some((*cand).to_string());
        }
    }
    None
}

fn detect_wcd_link_config_in(
    all_params: &HashMap<String, String>,
    only_wcd: Option<u32>,
) -> Option<String> {
    let mut prefixed = std::collections::BTreeSet::new();
    let mut unprefixed = std::collections::BTreeSet::new();
    for key in all_params.keys() {
        let Some(rest) = key.strip_prefix("InternetGatewayDevice.WANDevice.1.WANConnectionDevice.") else {
            continue;
        };
        let Some((wcd_part, tail)) = rest.split_once('.') else {
            continue;
        };
        let Ok(key_wcd) = wcd_part.parse::<u32>() else {
            continue;
        };
        if only_wcd.is_some_and(|w| w != key_wcd) {
            continue;
        }
        let Some((obj, leaf)) = tail.split_once('.') else {
            continue;
        };
        // Hanya objek LinkConfig yang benar-benar punya VLANIDMark yang boleh
        // ditulis VLAN-nya; objek seperti WANGponLinkConfig yang cuma memuat
        // GPONLinkStatus tidak mendukung Set VLANIDMark.
        if leaf != "VLANIDMark" || !obj.ends_with("LinkConfig") {
            continue;
        }
        if obj.starts_with("X_") {
            prefixed.insert(obj.to_string());
        } else {
            unprefixed.insert(obj.to_string());
        }
    }
    prefixed
        .into_iter()
        .next()
        .or_else(|| unprefixed.into_iter().next())
}

fn detect_wcd_link_config(all_params: &HashMap<String, String>, wcd: u32) -> Option<String> {
    detect_wcd_link_config_in(all_params, Some(wcd))
        .or_else(|| detect_wcd_link_config_in(all_params, None))
}

fn has_zte_port_binding(all_params: &HashMap<String, String>) -> bool {
    all_params
        .keys()
        .any(|k| k.starts_with("InternetGatewayDevice.X_ZTE-COM_PortBinding."))
}

fn should_use_zte_port_binding(
    huawei_bind_fields: &[String],
    port_binding_cached: bool,
    bind_leaf: Option<&str>,
    profile_id: &str,
) -> bool {
    // Binding per-port Huawei selalu menang bila ada. Untuk ZTE, PortBinding
    // yang sudah terbaca di cache lebih otoritatif daripada leaf LanInterface
    // slot; fallback ke PortBinding hanya jika leaf tidak ada dan profil ZTE.
    huawei_bind_fields.is_empty()
        && (port_binding_cached || (bind_leaf.is_none() && profile_id == "zte"))
}

fn collect_huawei_lanbind_fields(all_params: &HashMap<String, String>) -> Vec<String> {
    let mut fields: Vec<String> = all_params
        .keys()
        .filter_map(|k| {
            if !k.contains(".WANConnectionDevice.") {
                return None;
            }
            let (_, rest) = k.split_once(".X_HW_LANBIND.")?;
            if rest.contains('.') || !rest.ends_with("Enable") {
                return None;
            }
            Some(rest.to_string())
        })
        .collect();
    fields.sort();
    fields.dedup();
    fields
}

fn interface_index_after(path: &str, marker: &str) -> Option<u32> {
    let idx = path.find(marker)?;
    let rest = &path[idx + marker.len()..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    if end == 0 {
        return None;
    }
    rest[..end].parse::<u32>().ok()
}

fn parse_bind_interfaces(raw: &str) -> (Vec<u32>, Vec<u32>) {
    let mut lans = Vec::new();
    let mut wlans = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some(n) = interface_index_after(part, "LANEthernetInterfaceConfig.") {
            if !lans.contains(&n) {
                lans.push(n);
            }
            continue;
        }
        if let Some(n) = interface_index_after(part, "WLANConfiguration.") {
            if !wlans.contains(&n) {
                wlans.push(n);
            }
            continue;
        }
        if let Some(n) = interface_index_after(part, ".SSID.") {
            if !wlans.contains(&n) {
                wlans.push(n);
            }
        }
    }
    (lans, wlans)
}

fn build_huawei_lanbind_updates(
    base: &str,
    raw_binds: &str,
    fields: &[String],
) -> Vec<(String, bool)> {
    let (lans, wlans) = parse_bind_interfaces(raw_binds);
    fields
        .iter()
        .map(|field| {
            let enabled = if let Some(rest) = field.strip_prefix("Lan") {
                rest.strip_suffix("Enable")
                    .and_then(|n| n.parse::<u32>().ok())
                    .map(|n| lans.contains(&n))
                    .unwrap_or(false)
            } else if let Some(rest) = field.strip_prefix("SSID") {
                rest.strip_suffix("Enable")
                    .and_then(|n| n.parse::<u32>().ok())
                    .map(|n| wlans.contains(&n))
                    .unwrap_or(false)
            } else {
                false
            };
            (format!("{}.X_HW_LANBIND.{}", base, field), enabled)
        })
        .collect()
}

fn fallback_service_leaf(profile_id: &str) -> &'static str {
    match profile_id {
        "huawei" => "X_HW_SERVICELIST",
        "zte" => "X_ZTE-COM_ServiceList",
        "fiberhome" => "X_FH_ServiceList",
        "ciot_xpon" => "X_CT-COM_ServiceList",
        _ => "X_TDTC_ServiceList",
    }
}

fn fallback_bind_leaf(profile_id: &str) -> &'static str {
    match profile_id {
        "huawei" => "X_HW_LanInterface",
        "zte" => "X_ZTE-COM_LanInterface",
        "fiberhome" => "X_FH_LanInterface",
        "ciot_xpon" => "X_CT-COM_LanInterface",
        _ => "X_TDTC_LanInterface",
    }
}

fn fallback_vlan_leaf(profile_id: &str) -> &'static str {
    match profile_id {
        "huawei" => "X_HW_VLAN",
        "zte" => "X_ZTE-COM_VLANID",
        "fiberhome" => "X_FH_VLAN",
        "ciot_xpon" => "X_CT-COM_VlanID",
        _ => "X_TDTC_VLAN",
    }
}

fn find_cached_wan_param(
    all_params: &HashMap<String, String>,
    types: &HashMap<String, String>,
    name: &str,
) -> Option<(String, String)> {
    let parts: Vec<&str> = name.rsplit('.').collect();
    let leaf = *parts.first()?;
    if leaf.is_empty() {
        return None;
    }
    let obj = parts.get(1).copied().unwrap_or("");
    let object_specific = obj.starts_with("X_") || obj.ends_with("LinkConfig");
    let suffix = if object_specific {
        format!(".{}.{}", obj, leaf)
    } else {
        format!(".{}", leaf)
    };
    let mut keys: Vec<&String> = all_params
        .keys()
        .chain(types.keys())
        .filter(|k| k.contains(".WANConnectionDevice.") && k.ends_with(&suffix))
        .collect();
    keys.sort();
    keys.dedup();
    let key = *keys.first()?;
    let typ = types.get(key).cloned().unwrap_or_default();
    let current = all_params.get(key).cloned().unwrap_or_default();
    Some((typ, current))
}

fn device_uses_numeric_booleans(
    all_params: &HashMap<String, String>,
    types: &HashMap<String, String>,
) -> bool {
    let mut numeric = 0usize;
    let mut textual = 0usize;
    for (path, value) in all_params {
        if !path.contains(".WANConnectionDevice.") {
            continue;
        }
        let Some(typ) = types.get(path) else {
            continue;
        };
        if !typ.to_ascii_lowercase().contains("boolean") {
            continue;
        }
        match value.trim() {
            "1" | "0" => numeric += 1,
            "true" | "false" => textual += 1,
            _ => {}
        }
    }
    numeric > textual
}

fn normalize_wan_generated_updates(
    updates: Vec<serde_json::Value>,
    all_params: &HashMap<String, String>,
    types: &HashMap<String, String>,
) -> Vec<serde_json::Value> {
    let numeric_booleans = device_uses_numeric_booleans(all_params, types);
    updates
        .into_iter()
        .map(|item| {
            let name = item["name"].as_str().unwrap_or("");
            let declared_value = item["value"].as_str().unwrap_or("");
            let declared_type = item["type"].as_str().unwrap_or("xsd:string");
            let cached = find_cached_wan_param(all_params, types, name);
            let effective_type = cached
                .as_ref()
                .map(|(t, _)| t.as_str())
                .filter(|t| !t.trim().is_empty())
                .unwrap_or(declared_type);
            let current = cached.as_ref().map(|(_, v)| v.as_str());
            let is_boolean = declared_type.to_ascii_lowercase().contains("boolean")
                || effective_type.to_ascii_lowercase().contains("boolean");
            let parsed_bool = match declared_value.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" | "enable" | "enabled" => Some(true),
                "0" | "false" | "no" | "off" | "disable" | "disabled" => Some(false),
                _ => None,
            };
            let effective_is_numeric = effective_type.to_ascii_lowercase().contains("int")
                || effective_type.to_ascii_lowercase().contains("unsigned")
                || effective_type.to_ascii_lowercase().contains("long");
            let value = if is_boolean && parsed_bool.is_some() {
                let flag = parsed_bool.unwrap();
                if effective_is_numeric {
                    // Beberapa vendor (mis. Huawei X_HW_LANBIND.*Enable)
                    // mengetikkan flag boolean sebagai xsd:unsignedInt 0/1.
                    if flag { "1" } else { "0" }.to_string()
                } else {
                    let numeric_style = current
                        .map(|v| matches!(v.trim(), "1" | "0"))
                        .filter(|_| current.is_some_and(|v| !v.trim().is_empty()))
                        .unwrap_or(numeric_booleans);
                    if numeric_style {
                        if flag { "1" } else { "0" }.to_string()
                    } else if flag {
                        "true".to_string()
                    } else {
                        "false".to_string()
                    }
                }
            } else {
                normalize_param_value_for_type(declared_value, effective_type, current)
            };
            serde_json::json!({
                "name": name,
                "value": value,
                "type": effective_type
            })
        })
        .collect()
}

fn parse_wan_vlan_input(raw: Option<&str>) -> Result<Option<u16>, String> {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let value = text
        .parse::<u16>()
        .map_err(|_| format!("VLAN ID '{}' tidak valid. Gunakan angka 0–4094", text))?;
    if value > 4094 {
        return Err(format!("VLAN ID {} di luar rentang 0–4094", value));
    }
    Ok(Some(value))
}

#[allow(clippy::too_many_arguments)]
fn build_wan_vlan_updates(
    base: &str,
    wcd_base: &str,
    link_cfg: Option<&str>,
    wcd_vlan_leaf: Option<&str>,
    wcd_vlan_enabled: Option<&str>,
    slot_vlan_leaf: Option<&str>,
    slot_vlan_enable: Option<&str>,
    prof_id: &str,
    vlan: Option<u16>,
    new_wcd: bool,
) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let mut push = |name: String, value: String, typ: &str| {
        out.push(serde_json::json!({ "name": name, "value": value, "type": typ }));
    };

    match vlan {
        Some(vlan_id) => {
            let has_vlan = vlan_id > 0;
            let vlan_value = vlan_id.to_string();
            // Untuk Tenda yang mengekspos VLAN di level WCD (X_TDTC_VLAN),
            // field itu yang otoritatif. Jangan kirim WANEponLinkConfig.VLANIDMark
            // bersamaan karena duplikat dan sebagian firmware menolaknya.
            if let Some(wcd_vlan) = wcd_vlan_leaf {
                push(format!("{}.{}", wcd_base, wcd_vlan), vlan_value, "xsd:unsignedInt");
                if let Some(enabled_leaf) = wcd_vlan_enabled {
                    push(
                        format!("{}.{}", wcd_base, enabled_leaf),
                        if has_vlan { "true" } else { "false" }.to_string(),
                        "xsd:boolean",
                    );
                }
            } else if let Some(link_obj) = link_cfg {
                push(format!("{}.{}.Enable", wcd_base, link_obj), "true".into(), "xsd:boolean");
                push(
                    format!("{}.{}.Mode", wcd_base, link_obj),
                    if has_vlan { "2" } else { "0" }.into(),
                    "xsd:unsignedInt",
                );
                push(
                    format!("{}.{}.VLANIDMark", wcd_base, link_obj),
                    vlan_value,
                    "xsd:unsignedInt",
                );
            } else if has_vlan {
                let vlan_param = slot_vlan_leaf
                    .map(str::to_string)
                    .unwrap_or_else(|| fallback_vlan_leaf(prof_id).to_string());
                if vlan_param == "X_CMCC_VLANIDMark" {
                    push(format!("{}.X_CMCC_VLANMode", base), "1".into(), "xsd:unsignedInt");
                }
                push(format!("{}.{}", base, vlan_param), vlan_value, "xsd:unsignedInt");
                if let Some(enabled_leaf) = slot_vlan_enable {
                    push(format!("{}.{}", base, enabled_leaf), "true".into(), "xsd:boolean");
                }
            }
        }
        None => {
            // Tidak ada VLAN yang diminta. Hanya siapkan default untagged untuk
            // WCD yang baru dibuat; jangan ubah VLAN WCD lama yang mungkin
            // dipakai WAN lain di dalamnya.
            if new_wcd {
                if let Some(wcd_vlan) = wcd_vlan_leaf {
                    push(format!("{}.{}", wcd_base, wcd_vlan), "0".into(), "xsd:unsignedInt");
                    if let Some(enabled_leaf) = wcd_vlan_enabled {
                        push(
                            format!("{}.{}", wcd_base, enabled_leaf),
                            "false".into(),
                            "xsd:boolean",
                        );
                    }
                } else if let Some(link_obj) = link_cfg {
                    push(format!("{}.{}.Enable", wcd_base, link_obj), "true".into(), "xsd:boolean");
                    push(format!("{}.{}.Mode", wcd_base, link_obj), "0".into(), "xsd:unsignedInt");
                    push(
                        format!("{}.{}.VLANIDMark", wcd_base, link_obj),
                        "0".into(),
                        "xsd:unsignedInt",
                    );
                }
            }
        }
    }
    out
}


// ZAIVNET: serialize Nokia WAN submissions from both dashboards.
static NOKIA_WAN_BUSY:
    std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashSet<String>>
    > = std::sync::OnceLock::new();

struct NokiaWanGuard(String);

impl NokiaWanGuard {
    fn acquire(id: &str) -> Option<Self> {
        let mut busy = NOKIA_WAN_BUSY
            .get_or_init(|| {
                std::sync::Mutex::new(
                    std::collections::HashSet::new()
                )
            })
            .lock().ok()?;

        if !busy.insert(id.to_string()) {
            return None;
        }

        Some(Self(id.to_string()))
    }
}

impl Drop for NokiaWanGuard {
    fn drop(&mut self) {
        if let Some(lock) = NOKIA_WAN_BUSY.get() {
            if let Ok(mut busy) = lock.lock() {
                busy.remove(&self.0);
            }
        }
    }
}

async fn add_wan_config(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    Json(req): Json<AddWanReq>,
) -> impl IntoResponse {
    enqueue_wan_config(st.db, id, req).await
}

pub(crate) async fn enqueue_wan_config(
    db: Db,
    id: String,
    req: AddWanReq,
) -> (StatusCode, Json<serde_json::Value>) {
    let Some(dev) = db.get_device(&id).ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Device tidak ditemukan" })),
        );
    };

    let _nokia_guard = if dev.model_name.eq_ignore_ascii_case("G-240W-L") {

        let Some(guard) = NokiaWanGuard::acquire(&id) else {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "ok": false,
                    "error": "Another Nokia WAN operation is running"
                })),
            );
        };

        let tasks = match db.list_tasks(Some(&id)) {
            Ok(tasks) => tasks,
            Err(_) => {
                return (
                    StatusCode::BAD_GATEWAY,
                    Json(serde_json::json!({
                        "ok": false,
                        "error": "Unable to verify pending WAN tasks"
                    })),
                );
            }
        };

        let pending = tasks.iter().any(|task| {
            matches!(
                task.task_type.as_str(),
                "add_object" | "delete_object" | "set_params"
            ) && !matches!(
                task.status.as_str(),
                "done" | "failed" | "cancelled" | "canceled"
            )
        });

        if pending {
            return (
                StatusCode::CONFLICT,
                Json(serde_json::json!({
                    "ok": false,
                    "error": "Device already has pending configuration tasks"
                })),
            );
        }

        Some(guard)

    } else {
        None
    };

    let all_params = db.get_device_params_map(&id).unwrap_or_default();

    let stored_types = db.get_device_param_types(&id).unwrap_or_default();
    let wcd = req.wan_conn_dev.unwrap_or(1);
    let slot = req.slot_index.unwrap_or(1);
    let slot_type = if req.slot_type == "WANIPConnection" {
        "WANIPConnection"
    } else {
        "WANPPPConnection"
    };
    let create_new = req.create_new_object.unwrap_or(true);

    // Validasi mode terhadap PossibleConnectionTypes yang benar-benar diiklankan
    // perangkat (mis. F660/F670 hanya mengiklankan PPPoE_Bridged untuk bridge,
    // sedangkan Tenda HG3/HG7 tidak mengiklankan bridge sama sekali).
    let mode = match resolve_wan_connection_mode(&req.conn_mode, slot_type, wcd, slot, &all_params) {
        Ok(m) => m,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": msg })),
            );
        }
    };
    let conn_mode = mode.conn_mode;
    let is_routed = mode.is_routed;

    let wcd_prefix = format!(
        "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.{}.",
        wcd
    );
    let wcd_exists = all_params.keys().any(|k| k.starts_with(&wcd_prefix));

    let wcd_token = if create_new && !wcd_exists {
        "{WCD}".to_string()
    } else {
        wcd.to_string()
    };
    let slot_token = if create_new {
        "{SLOT}".to_string()
    } else {
        slot.to_string()
    };
    let wcd_base = format!(
        "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.{}",
        wcd_token
    );
    let base = format!("{}.{}.{}", wcd_base, slot_type, slot_token);

    let prof_id = dev.vendor_profile.as_str();

    // ZAIVNET: validated Nokia G-240W-L WAN pilot.
    let nokia_g240w =
        dev.model_name.eq_ignore_ascii_case("G-240W-L");

    let mut updates = Vec::new();
    let mut push_s = |name: String, val: &str, t: &str| {
        updates.push(serde_json::json!({ "name": name, "value": val, "type": t }));
    };

    let svc_param = detect_wan_leaf(&all_params, WAN_SERVICE_LEAF_CANDIDATES)
        .unwrap_or_else(|| fallback_service_leaf(prof_id).to_string());
    let bind_leaf = detect_wan_leaf(&all_params, WAN_BIND_LEAF_CANDIDATES);
    let huawei_bind_fields = collect_huawei_lanbind_fields(&all_params);
    let use_huawei_bind = !huawei_bind_fields.is_empty();
    let port_binding_cached = has_zte_port_binding(&all_params);
    let use_zte_port_binding = should_use_zte_port_binding(
        &huawei_bind_fields,
        port_binding_cached,
        bind_leaf.as_deref(),
        prof_id,
    );
    let bind_param = bind_leaf
        .clone()
        .unwrap_or_else(|| fallback_bind_leaf(prof_id).to_string());

    // VLAN dapat berada di link config level WCD (CT-COM/TDTC), WCD X_TDTC_VLAN,
    // atau leaf WAN slot (ZTE/Huawei/FiberHome).
    let requested_vlan = match parse_wan_vlan_input(req.vlan_id.as_deref()) {
        Ok(v) => v,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "ok": false, "error": msg })),
            );
        }
    };
    let link_cfg = detect_wcd_link_config(&all_params, wcd);
    let wcd_vlan_leaf = detect_wcd_leaf(&all_params, wcd, &["X_TDTC_VLAN", "VLANID"]);
    let wcd_vlan_enabled = detect_wcd_leaf(
        &all_params,
        wcd,
        &["X_TDTC_VLANEnabled", "VLANEnabled", "VLANEnable"],
    );
    let slot_vlan_leaf = detect_wan_leaf(&all_params, WAN_VLAN_LEAF_CANDIDATES);
    let slot_vlan_enable = detect_wan_leaf(&all_params, WAN_VLAN_ENABLE_LEAF_CANDIDATES);
    let new_wcd = create_new && !wcd_exists;

    if nokia_g240w {
        let reject = |message: &str| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error": message
                })),
            )
        };

        // Pilot only: never modify or reuse an existing WAN.
        // ZAIV_NOKIA_WCD_CAPACITY
        if new_wcd && dev.software_version == "3FE46606CGBA08" {
            let root = "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.";

            let containers: std::collections::HashSet<u32> =
                all_params.keys().filter_map(|path| {
                    let rest = path.strip_prefix(root)?;
                    let (number, _) = rest.split_once('.')?;
                    number.parse::<u32>().ok()
                }).collect();

            if containers.len() >= 8 {
                return reject(
                    "Nokia WAN container capacity reached (8). Verify and clean up unused containers before creating a new WAN."
                );
            }
        }

        if !new_wcd {
            return reject(
                "Nokia pilot requires a new WANConnectionDevice"
            );
        }


        let valid_mode = slot_type == "WANPPPConnection"
            && (
                (is_routed && conn_mode == "IP_Routed")
                || (!is_routed && conn_mode == "PPPoE_Bridged")
            );

        if !valid_mode {
            return reject(
                "Nokia supports IP_Routed or PPPoE_Bridged on WANPPPConnection"
            );
        }

        let expected_service =
            if is_routed { "INTERNET" } else { "OTHER" };

        if !req.service_list.trim()
            .eq_ignore_ascii_case(expected_service)
        {
            return reject(
                "Nokia requires INTERNET for routed or OTHER for bridge"
            );
        }

        if !is_routed
            && !(
                observed_nokia_ppp_bridge(&all_params)
                || verified_nokia_g240w_bridge(&all_params)
            )
        {
            return reject(
                "Working Nokia bridge capability not verified"
            );
        }

        if is_routed && (
            req.pppoe_user.as_deref()
                .unwrap_or("").trim().is_empty()
            || req.pppoe_pass.as_deref()
                .unwrap_or("").is_empty()
        ) {
            return reject("PPPoE credentials are required");
        }

        if !is_routed && req.dhcp_enable.is_some() {
            return reject(
                "Use default DHCP setting for Nokia bridge"
            );
        }

        if svc_param != "X_D0542D_ServiceList"
            || bind_param != "X_ALU-COM_LanInterface"
            || link_cfg.as_deref()
                != Some("X_CT-COM_WANGponLinkConfig")
            || wcd_vlan_leaf.is_some()
            || use_huawei_bind
            || use_zte_port_binding
        {
            return reject(
                "Nokia WAN parameter mapping is incomplete or ambiguous"
            );
        }

        let Some(vlan) = requested_vlan else {
            return reject("VLAN ID is required");
        };

        if vlan == 0 || vlan == 900 || vlan > 4094 {
            return reject("Invalid or protected Nokia VLAN");
        }

        for (path, value) in &all_params {
            if path.starts_with(
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice."
            )
                && path.ends_with(
                    ".X_CT-COM_WANGponLinkConfig.VLANIDMark"
                )
                && value.trim().parse::<u16>().ok() == Some(vlan)
            {
                return reject(
                    "VLAN already exists in another WAN container"
                );
            }
        }

        let binding = req.bind_interfaces
            .as_deref()
            .unwrap_or("")
            .trim();

        if binding.is_empty() {
            return reject(
                "Select at least one LAN or SSID interface"
            );
        }

        let mut selected =
            std::collections::HashSet::new();

        for path in binding.split(',').map(str::trim) {

            let lan = path.strip_prefix(
                "InternetGatewayDevice.LANDevice.1.LANEthernetInterfaceConfig."
            ).and_then(|n| n.parse::<u32>().ok());

            let wlan = path.strip_prefix(
                "InternetGatewayDevice.LANDevice.1.WLANConfiguration."
            ).and_then(|n| n.parse::<u32>().ok());

            let valid = lan.is_some_and(|n| (1..=4).contains(&n))
                || wlan.is_some_and(|n| (1..=8).contains(&n));

            if !valid || !selected.insert(path) {
                return reject(
                    "Invalid or duplicate interface binding"
                );
            }

            let prefix = format!("{}.", path);

            if !all_params.keys().any(|k| {
                k.starts_with(&prefix)
            }) {
                return reject(
                    "Selected interface does not exist in device cache"
                );
            }

            if all_params.iter().any(|(k, v)| {
                k.starts_with(
                    "InternetGatewayDevice.WANDevice.1.WANConnectionDevice."
                )
                    && k.ends_with(".X_ALU-COM_LanInterface")
                    && v.split(',').any(|used| used.trim() == path)
            }) {
                return reject(
                    "Selected interface is already bound to another WAN"
                );
            }
        }
    }

    for item in build_wan_vlan_updates(
        &base,
        &wcd_base,
        link_cfg.as_deref(),
        wcd_vlan_leaf.as_deref(),
        wcd_vlan_enabled.as_deref(),
        slot_vlan_leaf.as_deref(),
        slot_vlan_enable.as_deref(),
        prof_id,
        requested_vlan,
        new_wcd,
    ) {
        push_s(
            item["name"].as_str().unwrap_or_default().to_string(),
            item["value"].as_str().unwrap_or_default(),
            item["type"].as_str().unwrap_or("xsd:string"),
        );
    }

    push_s(format!("{}.Enable", base), "true", "xsd:boolean");
    push_s(format!("{}.ConnectionType", base), &conn_mode, "xsd:string");

    if is_routed {
        push_s(format!("{}.NATEnabled", base), "true", "xsd:boolean");
    } else if nokia_g240w {
        push_s(format!("{}.NATEnabled", base), "false", "xsd:boolean");
    }


    let service_list = if nokia_g240w
        && !is_routed
        && req.service_list.trim().eq_ignore_ascii_case("OTHER")
    {
        "OTHER".to_string()
    } else {
        normalize_service_list_for_device(
            &req.service_list, &all_params
        )
    };

    if !service_list.is_empty() {
        push_s(format!("{}.{}", base, svc_param), &service_list, "xsd:string");
    }

    // PPPoE credentials when WANPPPConnection + Routed
    if slot_type == "WANPPPConnection" && is_routed {
        if let Some(ref u) = req.pppoe_user {
            if !u.trim().is_empty() {
                push_s(format!("{}.Username", base), u.trim(), "xsd:string");
            }
        }
        if let Some(ref p) = req.pppoe_pass {
            if !p.is_empty() {
                push_s(format!("{}.Password", base), p, "xsd:string");
            }
        }
    }

    // Binding: dari parameter yang benar-benar ada di perangkat.
    // - Huawei: X_HW_LANBIND.LanNEnable/SSIDNEnable (boolean per port)
    // - ZTE tanpa X_ZTE-COM_LanInterface: X_ZTE-COM_PortBinding.{n}
    // - Vendor lain: leaf LanInterface / LanInterfaceBind pada slot WAN
    let mut after_set: Vec<serde_json::Value> = Vec::new();
    if let Some(ref binds) = req.bind_interfaces {
        let b_str = binds.trim();
        if !b_str.is_empty() {
            if use_huawei_bind {
                for (name, enabled) in
                    build_huawei_lanbind_updates(&base, b_str, &huawei_bind_fields)
                {
                    push_s(
                        name,
                        if enabled { "true" } else { "false" },
                        "xsd:boolean",
                    );
                }
            } else if use_zte_port_binding {
                after_set.push(serde_json::json!({
                    "object_name": "InternetGatewayDevice.X_ZTE-COM_PortBinding.",
                    "refresh_path": "InternetGatewayDevice.X_ZTE-COM_PortBinding.",
                    "next_set_params": [
                        {
                            "name": "InternetGatewayDevice.X_ZTE-COM_PortBinding.{NEW_INSTANCE}.WANInterface",
                            "value": base,
                            "type": "xsd:string"
                        },
                        {
                            "name": "InternetGatewayDevice.X_ZTE-COM_PortBinding.{NEW_INSTANCE}.LANInterface",
                            "value": b_str,
                            "type": "xsd:string"
                        }
                    ]
                }));
            } else {
                push_s(format!("{}.{}", base, bind_param), b_str, "xsd:string");
            }
        }
    }

    // Optional DHCP Service Enable/Disable on bound LAN/SSID (auto-detected per vendor to avoid 9005)
    if let Some(dhcp_en) = req.dhcp_enable {
        if let Some(dhcp_leaf) = detect_wan_leaf(&all_params, WAN_DHCP_LEAF_CANDIDATES) {
            push_s(
                format!("{}.{}", base, dhcp_leaf),
                if dhcp_en { "true" } else { "false" },
                "xsd:boolean",
            );
        }
    }

    let mut updates =
        normalize_wan_generated_updates(
            updates, &all_params, &stored_types
        );

    if nokia_g240w {
        let suffix = ".X_CT-COM_WANGponLinkConfig.Enable";

        if !all_params.keys().any(|k| k.ends_with(suffix)) {
            updates.retain(|item| {
                !item["name"].as_str()
                    .unwrap_or("")
                    .ends_with(suffix)
            });
        }
    }

    let after_set_opt = if after_set.is_empty() {
        None
    } else {
        Some(serde_json::Value::Array(after_set))
    };

    let has_after_set = after_set_opt.is_some();
    let tid = if create_new {
        if !wcd_exists {
            // Step 1: Create WANConnectionDevice.{WCD}, then auto-chain child WANIP/PPPConnection.{SLOT}, then SetParameterValues!
            let mut payload = serde_json::json!({
                "object_name": "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.",
                "next_add_child": slot_type,
                "next_set_params": updates
            });
            if let Some(after) = after_set_opt {
                payload["after_set"] = after;
            }
            match db.enqueue_task(&id, "add_object", &payload) {
                Ok(t) => t,
                Err(e) => return queue_full_response(e),
            }
        } else {
            // WANConnectionDevice.{wcd} exists: create child slot, then auto-chain SetParameterValues!
            let obj_parent = format!("{}.{}.", wcd_base, slot_type);
            let mut payload = serde_json::json!({
                "object_name": obj_parent,
                "next_set_params": updates
            });
            if let Some(after) = after_set_opt {
                payload["after_set"] = after;
            }
            match db.enqueue_task(&id, "add_object", &payload) {
                Ok(t) => t,
                Err(e) => return queue_full_response(e),
            }
        }
    } else {
        let mut payload = serde_json::json!({ "params": updates });
        if let Some(after) = after_set_opt {
            payload["after_set"] = after;
        }
        let t = match db.enqueue_task(&id, "set_params", &payload) {
            Ok(t) => t,
            Err(e) => return queue_full_response(e),
        };
        if !has_after_set {
            // Bila ada after_set (mis. AddObject PortBinding), refresh WAN
            // ditunda sampai rangkaian after_set selesai agar binding sudah ada.
            let _ = db.enqueue_task(
                &id,
                "get_params",
                &serde_json::json!({ "paths": ["InternetGatewayDevice.WANDevice.1."] }),
            );
        }
        t
    };

    let summon_msg = cwmp::summon_device(
        &dev.connection_request_url,
        &dev.connection_request_user,
        &dev.connection_request_pass,
    )
    .await
    .unwrap_or_else(|e| format!("Queued ({})", e));

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "task_id": tid,
            "target_path": base,
            "conn_mode": conn_mode,
            "service_list": service_list,
            "params_count": updates.len(),
            "summon": summon_msg
        })),
    )
}

fn validate_port_mapping_input(req: &AddPortMappingReq) -> Result<(), &'static str> {
    if req.internal_client.trim().is_empty() {
        return Err("IP tujuan internal wajib diisi");
    }
    if req.external_port == 0
        || req.external_port > 65535
        || req.internal_port == 0
        || req.internal_port > 65535
    {
        return Err("Port harus di rentang 1–65535");
    }
    Ok(())
}

fn build_port_mapping_updates(
    all_params: &HashMap<String, String>,
    param_prefix: &str,
    req: &AddPortMappingReq,
) -> Vec<serde_json::Value> {
    let protocol = match req.protocol.trim().to_ascii_uppercase().as_str() {
        "UDP" => "UDP",
        "TCP/UDP" | "BOTH" => "TCP/UDP",
        _ => "TCP",
    };
    let description = if req.description.trim().is_empty() {
        format!("Port-{}-{}", req.external_port, protocol)
    } else {
        req.description.trim().to_string()
    };
    let enabled = req.enabled.unwrap_or(true);
    let client_ip = req.internal_client.trim();

    let has_zte_name = all_params
        .keys()
        .any(|k| k.contains(".PortMapping.") && k.ends_with(".X_ZTE-COM_Name"));
    let has_ext_end = all_params
        .keys()
        .any(|k| k.contains(".PortMapping.") && k.ends_with(".ExternalPortEndRange"));
    let has_zte_int_end = all_params
        .keys()
        .any(|k| k.contains(".PortMapping.") && k.ends_with(".X_ZTE-COM_InternalPortEndRange"));
    let has_zte_remote_end = all_params
        .keys()
        .any(|k| k.contains(".PortMapping.") && k.ends_with(".X_ZTE-COM_RemoteHostEndRange"));

    let mut updates = vec![
        serde_json::json!({ "name": format!("{}.PortMappingEnabled", param_prefix), "value": if enabled { "true" } else { "false" }, "type": "xsd:boolean" }),
        serde_json::json!({ "name": format!("{}.PortMappingProtocol", param_prefix), "value": protocol, "type": "xsd:string" }),
        serde_json::json!({ "name": format!("{}.ExternalPort", param_prefix), "value": req.external_port.to_string(), "type": "xsd:unsignedInt" }),
        serde_json::json!({ "name": format!("{}.InternalPort", param_prefix), "value": req.internal_port.to_string(), "type": "xsd:unsignedInt" }),
        serde_json::json!({ "name": format!("{}.InternalClient", param_prefix), "value": client_ip, "type": "xsd:string" }),
        serde_json::json!({ "name": format!("{}.PortMappingDescription", param_prefix), "value": description, "type": "xsd:string" }),
    ];
    let remote_host = if req.remote_host.trim().is_empty() {
        if has_zte_name { "0.0.0.0" } else { "" }
    } else {
        req.remote_host.trim()
    };
    if !remote_host.is_empty() {
        updates.push(serde_json::json!({
            "name": format!("{}.RemoteHost", param_prefix),
            "value": remote_host,
            "type": "xsd:string"
        }));
    }
    if has_zte_remote_end {
        updates.push(serde_json::json!({
            "name": format!("{}.X_ZTE-COM_RemoteHostEndRange", param_prefix),
            "value": if remote_host.is_empty() { "0.0.0.0" } else { remote_host },
            "type": "xsd:string"
        }));
    }
    let ext_end = req.external_port_end.unwrap_or(req.external_port);
    if (has_ext_end || ext_end > req.external_port) && ext_end >= req.external_port && ext_end <= 65535 {
        updates.push(serde_json::json!({
            "name": format!("{}.ExternalPortEndRange", param_prefix),
            "value": ext_end.to_string(),
            "type": "xsd:unsignedInt"
        }));
    }
    let int_end = req.internal_port_end.unwrap_or(req.internal_port);
    if has_zte_int_end && int_end >= req.internal_port && int_end <= 65535 {
        updates.push(serde_json::json!({
            "name": format!("{}.X_ZTE-COM_InternalPortEndRange", param_prefix),
            "value": int_end.to_string(),
            "type": "xsd:unsignedInt"
        }));
    }
    if has_zte_name {
        updates.push(serde_json::json!({
            "name": format!("{}.X_ZTE-COM_Name", param_prefix),
            "value": description,
            "type": "xsd:string"
        }));
    }
    updates
}

async fn add_port_mapping(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    Json(req): Json<AddPortMappingReq>,
) -> impl IntoResponse {
    let Some(dev) = st.db.get_device(&id).ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Device tidak ditemukan" })),
        );
    };
    if let Err(msg) = validate_port_mapping_input(&req) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": msg })),
        );
    }

    let base = req.wan_base.trim().trim_end_matches('.').to_string();
    let valid_base = base.starts_with("InternetGatewayDevice.WANDevice.")
        && (base.contains(".WANPPPConnection.") || base.contains(".WANIPConnection."))
        && base.matches('.').count() >= 5;
    if !valid_base {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "Slot WAN tujuan tidak valid" })),
        );
    }

    let mapping_base = format!("{}.PortMapping.", base);
    // {SLOT} is replaced by the instance number returned by AddObjectResponse.
    let param_prefix = format!("{}.PortMapping.{{SLOT}}", base);
    let all_params = st.db.get_device_params_map(&id).unwrap_or_default();
    let updates = build_port_mapping_updates(&all_params, &param_prefix, &req);

    let refresh_path = {
        let parts: Vec<&str> = base.split('.').collect();
        if parts.len() >= 3 {
            format!("{}.{}.{}.", parts[0], parts[1], parts[2])
        } else {
            "InternetGatewayDevice.WANDevice.1.".to_string()
        }
    };

    let tid = match st
        .db
        .enqueue_task(
            &id,
            "add_object",
            &serde_json::json!({
                "object_name": mapping_base,
                "next_set_params": updates,
                "refresh_path": refresh_path
            }),
        )
    {
        Ok(tid) => tid,
        Err(e) => return queue_full_response(e),
    };

    let summon_msg = cwmp::summon_device(
        &dev.connection_request_url,
        &dev.connection_request_user,
        &dev.connection_request_pass,
    )
    .await
    .unwrap_or_else(|e| format!("Queued ({})", e));

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "task_id": tid,
            "target_path": param_prefix,
            "params_count": updates.len(),
            "summon": summon_msg
        })),
    )
}

async fn update_port_mapping(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    Json(req): Json<AddPortMappingReq>,
) -> impl IntoResponse {
    let Some(dev) = st.db.get_device(&id).ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Device tidak ditemukan" })),
        );
    };
    if let Err(msg) = validate_port_mapping_input(&req) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": msg })),
        );
    }

    let object_path = req
        .object_path
        .as_deref()
        .unwrap_or("")
        .trim()
        .trim_end_matches('.')
        .to_string();
    let parts: Vec<&str> = object_path.split('.').collect();
    let valid_path = object_path.starts_with("InternetGatewayDevice.WANDevice.")
        && object_path.contains(".PortMapping.")
        && parts.last().and_then(|v| v.parse::<u32>().ok()).unwrap_or(0) > 0;
    if !valid_path {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "Path port mapping tidak valid" })),
        );
    }

    let all_params = st.db.get_device_params_map(&id).unwrap_or_default();
    let updates = build_port_mapping_updates(&all_params, &object_path, &req);
    let tid = match st
        .db
        .enqueue_task(&id, "set_params", &serde_json::json!({ "params": updates }))
    {
        Ok(tid) => tid,
        Err(e) => return queue_full_response(e),
    };

    let summon_msg = cwmp::summon_device(
        &dev.connection_request_url,
        &dev.connection_request_user,
        &dev.connection_request_pass,
    )
    .await
    .unwrap_or_else(|e| format!("Queued ({})", e));

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "task_id": tid,
            "target_path": object_path,
            "params_count": updates.len(),
            "summon": summon_msg
        })),
    )
}

async fn serve_admin_index() -> impl IntoResponse {
    serve_asset("index.html")
}

// --- Auth & Custom Logo ---

fn extract_auth_cookie(headers: &HeaderMap) -> Option<String> {
    let cookie = headers.get(header::COOKIE)?.to_str().ok()?;
    for p in cookie.split(';') {
        if let Some(v) = p.trim().strip_prefix("RUST_ACS_AUTH=") {
            return Some(v.to_string());
        }
    }
    None
}

async fn get_branding(State(st): State<ApiState>) -> impl IntoResponse {
    let s = st
        .db
        .get_settings(&["brand_name", "brand_subtitle", "timezone"])
        .unwrap_or_default();
    Json(serde_json::json!({
        "brand_name": s.get("brand_name").cloned().unwrap_or_else(|| "Rust-ACS".into()),
        "brand_subtitle": s.get("brand_subtitle").cloned().unwrap_or_default(),
        "timezone": s.get("timezone").cloned().unwrap_or_default(),
    }))
}

fn current_actor(st: &ApiState, headers: &HeaderMap) -> Option<AuthSession> {
    let enabled = st
        .db
        .get_setting("auth_enabled")
        .ok()
        .flatten()
        .map(|v| v == "true")
        .unwrap_or(false);
    if !enabled {
        return Some(AuthSession {
            username: "admin".to_string(),
            display_name: "Administrator".to_string(),
            role: "admin".to_string(),
        });
    }
    extract_auth_cookie(headers)
        .and_then(|tok| st.auth_tokens.lock().unwrap().get(&tok).cloned())
}

fn revoke_user_sessions(st: &ApiState, username: &str) {
    st.auth_tokens
        .lock()
        .unwrap()
        .retain(|_, session| session.username != username);
}

fn validate_username(raw: &str) -> Result<String, String> {
    let username = raw.trim();
    if username.is_empty() || username.len() > 32 {
        return Err("Username wajib diisi (maksimal 32 karakter)".to_string());
    }
    if !username
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err("Username hanya boleh berisi huruf, angka, titik, '-' atau '_'".to_string());
    }
    Ok(username.to_string())
}

fn validate_role(raw: &str) -> Result<String, String> {
    let role = raw.trim().to_lowercase();
    if !matches!(role.as_str(), "admin" | "operator" | "viewer") {
        return Err("Role tidak valid (admin, operator, viewer)".to_string());
    }
    Ok(role)
}

fn validate_password(raw: &str) -> Result<(), String> {
    let password = raw.trim();
    if password.len() < 4 {
        return Err("Password minimal 4 karakter".to_string());
    }
    if password.len() > 128 {
        return Err("Password maksimal 128 karakter".to_string());
    }
    Ok(())
}

fn normalize_display_name(raw: &str, fallback: &str) -> String {
    let name = raw.trim();
    if name.is_empty() {
        fallback.to_string()
    } else {
        name.chars().take(64).collect()
    }
}

async fn list_users(State(st): State<ApiState>) -> impl IntoResponse {
    match st.db.list_users() {
        Ok(users) => (StatusCode::OK, Json(serde_json::json!(users))),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn create_user(
    State(st): State<ApiState>,
    Json(req): Json<CreateUserReq>,
) -> impl IntoResponse {
    let username = match validate_username(&req.username) {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": e }))),
    };
    let role = match validate_role(&req.role) {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": e }))),
    };
    if let Err(e) = validate_password(&req.password) {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": e })));
    }
    if st.db.get_user_auth(&username).ok().flatten().is_some() {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "ok": false, "error": "Username sudah dipakai" })),
        );
    }
    let display_name = normalize_display_name(&req.display_name, &username);
    let enabled = req.enabled.unwrap_or(true);
    match st
        .db
        .create_user(&username, &display_name, req.password.trim(), &role, enabled)
    {
        Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "ok": true, "username": username }))),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn update_user(
    State(st): State<ApiState>,
    Path(username): Path<String>,
    headers: HeaderMap,
    Json(req): Json<UpdateUserReq>,
) -> impl IntoResponse {
    let username = username.trim().to_string();
    let Some(existing) = st.db.get_user_auth(&username).ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Akun tidak ditemukan" })),
        );
    };
    let role = match validate_role(&req.role) {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": e }))),
    };
    let enabled = req.enabled.unwrap_or(existing.enabled);
    let display_name = normalize_display_name(
        req.display_name.as_deref().unwrap_or(&existing.display_name),
        &username,
    );
    let new_password = req
        .password
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(|p| p.to_string());
    if let Some(pass) = new_password.as_deref() {
        if let Err(e) = validate_password(pass) {
            return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": e })));
        }
    }

    let actor = current_actor(&st, &headers);
    let is_self = actor
        .as_ref()
        .map(|a| a.username == username)
        .unwrap_or(false);
    if is_self && (role != "admin" || !enabled) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "Tidak dapat menonaktifkan atau menurunkan role akun sendiri"
            })),
        );
    }
    if existing.role == "admin" && existing.enabled && (role != "admin" || !enabled) {
        let others = st
            .db
            .count_other_enabled_admins(&username)
            .unwrap_or(0);
        if others == 0 {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error": "Minimal harus ada satu admin aktif"
                })),
            );
        }
    }

    let role_changed = existing.role != role;
    let enabled_changed = existing.enabled != enabled;
    let password_changed = new_password.is_some();
    let update = st
        .db
        .update_user(
            &username,
            &display_name,
            new_password.as_deref(),
            &role,
            enabled,
        )
        .unwrap_or(false);
    if !update {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Akun tidak ditemukan" })),
        );
    }
    if role_changed || enabled_changed || password_changed {
        revoke_user_sessions(&st, &username);
    } else {
        let mut tokens = st.auth_tokens.lock().unwrap();
        for session in tokens.values_mut() {
            if session.username == username {
                session.display_name = display_name.clone();
            }
        }
    }
    (StatusCode::OK, Json(serde_json::json!({ "ok": true, "username": username })))
}

async fn delete_user(
    State(st): State<ApiState>,
    Path(username): Path<String>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let username = username.trim().to_string();
    let actor = current_actor(&st, &headers);
    if actor
        .as_ref()
        .map(|a| a.username == username)
        .unwrap_or(false)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "Tidak dapat menghapus akun sendiri" })),
        );
    }
    let Some(existing) = st.db.get_user_auth(&username).ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Akun tidak ditemukan" })),
        );
    };
    if existing.role == "admin" && existing.enabled {
        let others = st
            .db
            .count_other_enabled_admins(&username)
            .unwrap_or(0);
        if others == 0 {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "ok": false,
                    "error": "Minimal harus ada satu admin aktif"
                })),
            );
        }
    }
    match st.db.delete_user(&username) {
        Ok(true) => {
            revoke_user_sessions(&st, &username);
            (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "ok": false, "error": "Akun tidak ditemukan" })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn auth_me(State(st): State<ApiState>, headers: HeaderMap) -> impl IntoResponse {
    let enabled = st
        .db
        .get_setting("auth_enabled")
        .ok()
        .flatten()
        .map(|v| v == "true")
        .unwrap_or(false);
    if !enabled {
        return Json(serde_json::json!({
            "authenticated": true,
            "auth_enabled": false,
            "user": "admin",
            "display_name": "Administrator",
            "role": "admin"
        }));
    }
    let session = extract_auth_cookie(&headers)
        .and_then(|tok| st.auth_tokens.lock().unwrap().get(&tok).cloned());
    match session {
        Some(session) => Json(serde_json::json!({
            "authenticated": true,
            "auth_enabled": true,
            "user": session.username,
            "display_name": session.display_name,
            "role": session.role
        })),
        None => Json(serde_json::json!({
            "authenticated": false,
            "auth_enabled": true,
            "user": "",
            "display_name": "",
            "role": ""
        })),
    }
}

async fn auth_login(
    State(st): State<ApiState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(req): Json<LoginReq>,
) -> impl IntoResponse {
    let username = req.username.trim().to_string();
    let attempt_key = format!("{}|{}", peer.ip(), username.to_lowercase());
    let now = Instant::now();

    {
        let mut limits = st.login_limits.lock().unwrap();
        let entry = limits.entry(attempt_key.clone()).or_insert(LoginAttempt {
            failures: 0,
            first_failure: now,
            locked_until: None,
        });
        if let Some(until) = entry.locked_until {
            if now < until {
                let secs = until.duration_since(now).as_secs().max(1);
                let minutes = (secs + 59) / 60;
                let mut h = HeaderMap::new();
                h.insert(header::RETRY_AFTER, secs.to_string().parse().unwrap());
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    h,
                    Json(serde_json::json!({
                        "ok": false,
                        "error": format!("Terlalu banyak percobaan login. Coba lagi dalam {} menit.", minutes)
                    })),
                );
            }
            entry.locked_until = None;
            entry.failures = 0;
            entry.first_failure = now;
        }
        if now.duration_since(entry.first_failure) > LOGIN_FAILURE_WINDOW {
            entry.failures = 0;
            entry.first_failure = now;
        }
    }

    let user = st.db.get_user_auth(&username).ok().flatten();
    let login_ok = user
        .as_ref()
        .map(|u| u.enabled && crate::util::verify_password(&req.password, &u.password))
        .unwrap_or(false);
    if login_ok {
        let user = user.expect("verified user exists");
        st.login_limits.lock().unwrap().remove(&attempt_key);
        let tok = uuid::Uuid::new_v4().to_string();
        let display_name = if user.display_name.trim().is_empty() {
            user.username.clone()
        } else {
            user.display_name.clone()
        };
        st.auth_tokens.lock().unwrap().insert(
            tok.clone(),
            AuthSession {
                username: user.username,
                display_name,
                role: user.role,
            },
        );
        let mut h = HeaderMap::new();
        h.insert(
            header::SET_COOKIE,
            format!("RUST_ACS_AUTH={}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400", tok)
                .parse()
                .unwrap(),
        );
        (StatusCode::OK, h, Json(serde_json::json!({ "ok": true })))
    } else {
        let mut locked_now = false;
        {
            let mut limits = st.login_limits.lock().unwrap();
            let entry = limits.entry(attempt_key).or_insert(LoginAttempt {
                failures: 0,
                first_failure: now,
                locked_until: None,
            });
            if now.duration_since(entry.first_failure) > LOGIN_FAILURE_WINDOW {
                entry.failures = 0;
                entry.first_failure = now;
            }
            entry.failures += 1;
            if entry.failures >= LOGIN_MAX_FAILURES {
                entry.locked_until = Some(now + LOGIN_LOCKOUT_DURATION);
                locked_now = true;
            }
        }
        if locked_now {
            let mut h = HeaderMap::new();
            h.insert(
                header::RETRY_AFTER,
                LOGIN_LOCKOUT_DURATION.as_secs().to_string().parse().unwrap(),
            );
            (
                StatusCode::TOO_MANY_REQUESTS,
                h,
                Json(serde_json::json!({
                    "ok": false,
                    "error": "Terlalu banyak percobaan login yang gagal. Login dikunci sementara selama 15 menit."
                })),
            )
        } else {
            (
                StatusCode::UNAUTHORIZED,
                HeaderMap::new(),
                Json(serde_json::json!({ "ok": false, "error": "Username atau password salah" })),
            )
        }
    }
}

async fn auth_logout(State(st): State<ApiState>, headers: HeaderMap) -> impl IntoResponse {
    if let Some(tok) = extract_auth_cookie(&headers) {
        st.auth_tokens.lock().unwrap().remove(&tok);
    }
    let mut h = HeaderMap::new();
    h.insert(
        header::SET_COOKIE,
        "RUST_ACS_AUTH=; Path=/; HttpOnly; Max-Age=0".parse().unwrap(),
    );
    (StatusCode::OK, h, Json(serde_json::json!({ "ok": true })))
}

async fn upload_logo(_headers: HeaderMap, body: Bytes) -> impl IntoResponse {
    if body.is_empty() || body.len() > 2 * 1024 * 1024 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "Ukuran logo maksimal 2MB" })),
        );
    }
    let bytes = body.as_ref();
    let ext = if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]) {
        "png"
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        "jpg"
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        "webp"
    } else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "ok": false,
                "error": "Format logo tidak didukung. Gunakan PNG, JPG, atau WebP (SVG tidak diizinkan)."
            })),
        );
    };
    for old in ["custom-logo.png", "custom-logo.jpg", "custom-logo.svg", "custom-logo.webp"] {
        let _ = std::fs::remove_file(old);
    }
    let fname = format!("custom-logo.{}", ext);
    match std::fs::write(&fname, &body) {
        Ok(_) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "file": fname, "size": body.len() })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        ),
    }
}

async fn get_logo(headers: HeaderMap) -> impl IntoResponse {
    for (fname, mime) in [
        ("custom-logo.png", "image/png"),
        ("custom-logo.jpg", "image/jpeg"),
        ("custom-logo.webp", "image/webp"),
    ] {
        if let Ok(bytes) = tokio::fs::read(fname).await {
            let etag = format!("\"{:x}\"", md5::compute(&bytes));
            let not_modified = headers
                .get(header::IF_NONE_MATCH)
                .and_then(|value| value.to_str().ok())
                .map(|value| value.split(',').any(|part| part.trim() == etag))
                .unwrap_or(false);
            if not_modified {
                return (
                    StatusCode::NOT_MODIFIED,
                    [
                        (header::ETAG, etag),
                        (header::CACHE_CONTROL, "no-cache".to_string()),
                    ],
                )
                    .into_response();
            }
            return (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, mime.to_string()),
                    (header::CACHE_CONTROL, "no-cache".to_string()),
                    (header::ETAG, etag),
                ],
                bytes,
            )
                .into_response();
        }
    }
    (
        StatusCode::NOT_FOUND,
        [(header::CACHE_CONTROL, "no-store".to_string())],
    )
        .into_response()
}

async fn delete_logo() -> impl IntoResponse {
    for old in ["custom-logo.png", "custom-logo.jpg", "custom-logo.svg", "custom-logo.webp"] {
        let _ = std::fs::remove_file(old);
    }
    Json(serde_json::json!({ "ok": true }))
}

// --- Admin UI CRUD for GenieACS Core Objects (Presets, Provisions, Virtual Parameters, Files) ---

async fn acs_list_presets(State(st): State<ApiState>) -> impl IntoResponse {
    Json(st.db.list_presets().unwrap_or_default())
}
async fn acs_save_preset(
    State(st): State<ApiState>,
    Json(p): Json<crate::db::PresetRecord>,
) -> impl IntoResponse {
    if p.id.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": "ID Preset wajib diisi" })));
    }
    match st.db.upsert_preset(&p) {
        Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "ok": true }))),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "ok": false, "error": e.to_string() }))),
    }
}
async fn acs_delete_preset(State(st): State<ApiState>, Path(id): Path<String>) -> impl IntoResponse {
    let _ = st.db.delete_preset(&id);
    Json(serde_json::json!({ "ok": true }))
}

async fn acs_list_provisions(State(st): State<ApiState>) -> impl IntoResponse {
    Json(st.db.list_provisions().unwrap_or_default())
}
async fn acs_save_provision(
    State(st): State<ApiState>,
    Json(r): Json<crate::db::ScriptRecord>,
) -> impl IntoResponse {
    if r.id.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": "Nama Provision wajib diisi" })));
    }
    match st.db.upsert_provision(r.id.trim(), &r.script) {
        Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "ok": true }))),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "ok": false, "error": e.to_string() }))),
    }
}
async fn acs_delete_provision(State(st): State<ApiState>, Path(id): Path<String>) -> impl IntoResponse {
    let _ = st.db.delete_provision(&id);
    Json(serde_json::json!({ "ok": true }))
}

async fn acs_list_vparams(State(st): State<ApiState>) -> impl IntoResponse {
    Json(st.db.list_virtual_parameters().unwrap_or_default())
}
async fn acs_save_vparam(
    State(st): State<ApiState>,
    Json(r): Json<crate::db::ScriptRecord>,
) -> impl IntoResponse {
    if r.id.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "ok": false, "error": "Nama Virtual Parameter wajib diisi" })));
    }
    match st.db.upsert_virtual_parameter(r.id.trim(), &r.script) {
        Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "ok": true }))),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({ "ok": false, "error": e.to_string() }))),
    }
}
async fn acs_delete_vparam(State(st): State<ApiState>, Path(id): Path<String>) -> impl IntoResponse {
    let _ = st.db.delete_virtual_parameter(&id);
    Json(serde_json::json!({ "ok": true }))
}

async fn acs_list_files(State(st): State<ApiState>) -> impl IntoResponse {
    Json(st.db.list_acs_files().unwrap_or_default())
}
async fn acs_upload_file(
    State(st): State<ApiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let file_id = id.trim().to_string();
    if file_id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "Nama file wajib diisi" })),
        );
    }
    let dir = cwmp::files::files_dir();
    if let Err(e) = tokio::fs::create_dir_all(&dir).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        );
    }
    let path = cwmp::files::file_path(&file_id);
    if let Err(e) = tokio::fs::write(&path, &body).await {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        );
    }
    let h = |keys: &[&str]| -> String {
        for key in keys {
            if let Some(v) = headers.get(*key).and_then(|v| v.to_str().ok()) {
                let t = v.trim();
                if !t.is_empty() {
                    return t.to_string();
                }
            }
        }
        String::new()
    };
    let file_type = {
        let ft = h(&["x-file-type", "filetype", "fileType"]);
        if ft.is_empty() { "1 Firmware Upgrade Image".to_string() } else { ft }
    };
    let rec = crate::db::AcsFileRecord {
        id: file_id.clone(),
        file_type,
        oui: h(&["x-oui", "oui"]),
        product_class: h(&["x-product-class", "productclass", "productClass"]),
        version: h(&["x-version", "version"]),
        size: body.len() as i64,
    };
    if let Err(e) = st.db.upsert_acs_file(&rec) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        );
    }
    (
        StatusCode::CREATED,
        Json(serde_json::json!({ "ok": true, "file": rec })),
    )
}
async fn acs_delete_file(State(st): State<ApiState>, Path(id): Path<String>) -> impl IntoResponse {
    let _ = tokio::fs::remove_file(cwmp::files::file_path(&id)).await;
    let _ = st.db.delete_acs_file(&id);
    Json(serde_json::json!({ "ok": true }))
}


// ZAIVNET: content-based frontend asset versioning.
fn frontend_asset_version() -> &'static str {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    use std::sync::OnceLock;

    static VERSION: OnceLock<String> = OnceLock::new();

    VERSION.get_or_init(|| {
        let mut hasher = DefaultHasher::new();

        let mut files: Vec<_> = WebAssets::iter()
            .filter(|p| p.starts_with("js/"))
            .collect();

        files.sort_unstable();

        for path in files {
            path.hash(&mut hasher);

            if let Some(content) = WebAssets::get(path.as_ref()) {
                content.data.as_ref().hash(&mut hasher);
            }
        }

        format!("{:016x}", hasher.finish())
    }).as_str()
}

fn versioned_frontend_html(html: &str) -> String {
    html.replace(
        "src=\"/js/app.js\"",
        &format!(
            "src=\"/_assets/{}/js/app.js\"",
            frontend_asset_version()
        )
    )
}

async fn serve_static(Path(path): Path<String>) -> impl IntoResponse {
    let clean = path.trim_start_matches('/');

    // Versioned assets must never fall back to the SPA shell.
    if clean.starts_with("_assets/") {
        return serve_asset(clean);
    }

    if clean.is_empty() {
        return serve_asset("index.html");
    }

    if WebAssets::get(clean).is_none()
        && !clean.starts_with("api/")
        && (!clean.contains('.') || clean.starts_with("devices/"))
    {
        return serve_asset("index.html");
    }

    serve_asset(clean)
}

fn serve_asset(path: &str) -> impl IntoResponse {
    let mut versioned = false;

    let path = if let Some(rest) = path.strip_prefix("_assets/") {
        match rest.split_once('/') {
            Some((version, asset))
                if version == frontend_asset_version()
                    && asset.starts_with("js/") =>
            {
                versioned = true;
                asset
            }
            _ => {
                return (
                    StatusCode::NOT_FOUND,
                    [(header::CACHE_CONTROL, "no-store")],
                    "404 Not Found",
                ).into_response();
            }
        }
    } else {
        path
    };

    match WebAssets::get(path) {
        Some(content) => {
            let mime = mime_guess::from_path(path)
                .first_or_octet_stream();

            let cache_control = if path == "index.html" {
                "no-store, max-age=0"
            } else if versioned {
                "public, max-age=31536000, immutable"
            } else {
                "no-cache, must-revalidate"
            };

            let body = if path == "index.html" {
                versioned_frontend_html(
                    &String::from_utf8_lossy(content.data.as_ref())
                ).into_bytes()
            } else {
                content.data.into_owned()
            };

            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, mime.as_ref().to_string()),
                    (header::CACHE_CONTROL, cache_control.to_string()),
                ],
                body,
            ).into_response()
        }

        None => (
            StatusCode::NOT_FOUND,
            [(header::CACHE_CONTROL, "no-store")],
            "404 Not Found",
        ).into_response(),
    }
}

#[cfg(test)]
mod frontend_cache_tests {
    use super::*;

    #[test]
    fn frontend_entry_is_versioned() {
        let asset = WebAssets::get("index.html").unwrap();
        let html = versioned_frontend_html(
            &String::from_utf8_lossy(asset.data.as_ref())
        );

        let expected = format!(
            "/_assets/{}/js/app.js",
            frontend_asset_version()
        );

        assert!(html.contains(&expected));
        assert!(!html.contains("src=\"/js/app.js\""));
    }

    #[test]
    fn versioned_modules_are_served() {
        for path in [
            "js/app.js",
            "js/pages/device/derive.js",
            "js/pages/device/tabs/wan.js",
        ] {
            let url = format!(
                "_assets/{}/{}",
                frontend_asset_version(),
                path
            );

            let response = serve_asset(&url).into_response();

            assert_eq!(response.status(), StatusCode::OK);

            assert_eq!(
                response.headers()
                    .get(header::CACHE_CONTROL)
                    .unwrap().to_str().unwrap(),
                "public, max-age=31536000, immutable"
            );
        }
    }

    #[test]
    fn html_is_not_cached() {
        let response = serve_asset("index.html").into_response();

        assert_eq!(
            response.headers()
                .get(header::CACHE_CONTROL)
                .unwrap().to_str().unwrap(),
            "no-store, max-age=0"
        );
    }

    #[test]
    fn stale_asset_version_is_rejected() {
        let response = serve_asset(
            "_assets/invalid-version/js/app.js"
        ).into_response();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_huawei_lanbind_updates, build_wan_vlan_updates, detect_wcd_leaf,
        detect_wcd_link_config, detect_wan_leaf, has_zte_port_binding,
        normalize_param_value_for_type, normalize_service_list,
        normalize_service_list_for_device, normalize_wan_generated_updates,
        parse_bind_interfaces, parse_wan_vlan_input, resolve_wan_connection_mode,
        should_use_zte_port_binding, WAN_BIND_LEAF_CANDIDATES,
    };
    use std::collections::HashMap;

    #[test]
    fn normalizes_boolean_and_numeric_values() {
        assert_eq!(normalize_param_value_for_type("false", "xsd:boolean", None), "false");
        assert_eq!(normalize_param_value_for_type("0", "boolean", None), "false");
        assert_eq!(normalize_param_value_for_type("Disable", "xsd:boolean", None), "false");
        assert_eq!(normalize_param_value_for_type("1", "xsd:boolean", None), "true");
        assert_eq!(normalize_param_value_for_type("true", "xsd:boolean", None), "true");
        assert_eq!(
            normalize_param_value_for_type(" 42 ", "xsd:unsignedInt", None),
            "42"
        );
        assert_eq!(normalize_param_value_for_type(" Pa ss ", "xsd:string", None), " Pa ss ");
        // Keep the CPE's own boolean lexical style (1/0) when it reports that style.
        assert_eq!(
            normalize_param_value_for_type("disable", "xsd:boolean", Some("1")),
            "0"
        );
        assert_eq!(
            normalize_param_value_for_type("enable", "xsd:boolean", Some("0")),
            "1"
        );
        // CPEs that report true/false keep true/false.
        assert_eq!(
            normalize_param_value_for_type("0", "xsd:boolean", Some("true")),
            "false"
        );
    }

    fn wan_map(entries: &[(&str, &str)]) -> HashMap<String, String> {
        entries
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn bridge_mode_follows_advertised_connection_types() {
        let f660 = wan_map(&[(
            "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANIPConnection.1.PossibleConnectionTypes",
            "IP_Routed,PPPoE_Bridged",
        )]);
        let mode = resolve_wan_connection_mode("IP_Bridged", "WANIPConnection", 1, 1, &f660)
            .expect("bridge mode should be adapted");
        assert_eq!(mode.conn_mode, "PPPoE_Bridged");
        assert!(!mode.is_routed);

        let tenda = wan_map(&[(
            "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.PossibleConnectionTypes",
            "IP_Routed,Unconfigured",
        )]);
        let err = resolve_wan_connection_mode("PPPoE_Bridged", "WANPPPConnection", 1, 1, &tenda)
            .unwrap_err();
        assert!(err.contains("IP_Routed,Unconfigured"));

        let f670l = wan_map(&[(
            "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANIPConnection.1.PossibleConnectionTypes",
            "IP_Routed,IP_Bridged,IP_Routed,PPPoE_Bridged",
        )]);
        let mode = resolve_wan_connection_mode("IP_Bridged", "WANIPConnection", 1, 1, &f670l)
            .expect("F670L WANIP bridge");
        assert_eq!(mode.conn_mode, "IP_Bridged");
        let mode = resolve_wan_connection_mode("PPPoE_Bridged", "WANPPPConnection", 1, 1, &f670l)
            .expect("F670L WANPPP bridge");
        assert_eq!(mode.conn_mode, "PPPoE_Bridged");
    }

    #[test]
    fn bridge_mode_falls_back_when_capabilities_not_cached() {
        let empty = HashMap::new();
        let mode = resolve_wan_connection_mode("IP_Bridged", "WANIPConnection", 1, 1, &empty)
            .expect("standard fallback");
        assert_eq!(mode.conn_mode, "IP_Bridged");
        let mode = resolve_wan_connection_mode("PPPoE_Bridged", "WANPPPConnection", 1, 1, &empty)
            .expect("standard fallback");
        assert_eq!(mode.conn_mode, "PPPoE_Bridged");
    }

    #[test]
    fn normalizes_service_list_to_underscore_tokens() {
        assert_eq!(normalize_service_list("TR069,INTERNET"), "TR069_INTERNET");
        assert_eq!(normalize_service_list("VOIP, INTERNET"), "VoIP_INTERNET");
        assert_eq!(normalize_service_list("INTERNET_TR069_VoIP"), "INTERNET_TR069_VoIP");
        assert_eq!(normalize_service_list("INTERNET_TR069_VOIP"), "INTERNET_TR069_VoIP");
        assert_eq!(normalize_service_list("TR069_VoIP"), "TR069_VoIP");
        assert_eq!(normalize_service_list("VoIP_TR069"), "VoIP_TR069");
        assert_eq!(normalize_service_list("Other"), "Other");
        assert_eq!(normalize_service_list(""), "");

        let f609_params = wan_map(&[(
            "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.X_ZTE-COM_ServiceList",
            "INTERNET_TR069_VOIP",
        )]);
        assert_eq!(
            normalize_service_list_for_device("INTERNET_TR069_VoIP", &f609_params),
            "INTERNET_TR069_VOIP"
        );
        let f670_params = wan_map(&[(
            "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.X_ZTE-COM_ServiceList",
            "INTERNET_TR069_VoIP",
        )]);
        assert_eq!(
            normalize_service_list_for_device("INTERNET_TR069_VOIP", &f670_params),
            "INTERNET_TR069_VoIP"
        );
    }



    #[test]
    fn nokia_bridge_remains_available_after_old_wan_deleted() {

        let mut params = wan_map(&[
            (
                "InternetGatewayDevice.DeviceInfo.ModelName",
                "G-240W-L",
            ),
            (
                "InternetGatewayDevice.DeviceInfo.SoftwareVersion",
                "3FE46606CGBA08",
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.8.WANPPPConnection.1.PossibleConnectionTypes",
                "Unconfigured,IP_Routed",
            ),
        ]);

        assert!(!super::observed_nokia_ppp_bridge(&params));
        assert!(super::verified_nokia_g240w_bridge(&params));

        let mode = resolve_wan_connection_mode(
            "PPPoE_Bridged",
            "WANPPPConnection",
            9,
            1,
            &params
        ).expect("verified Nokia bridge capability");

        assert_eq!(mode.conn_mode, "PPPoE_Bridged");
        assert!(!mode.is_routed);

        params.insert(
            "InternetGatewayDevice.DeviceInfo.SoftwareVersion".into(),
            "unknown-firmware".into(),
        );

        assert!(resolve_wan_connection_mode(
            "PPPoE_Bridged",
            "WANPPPConnection",
            9,
            1,
            &params
        ).is_err());
    }

    #[test]
    fn accepts_observed_nokia_ppp_bridge_for_new_container() {
        let params = wan_map(&[
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.PossibleConnectionTypes",
                "IP_Routed",
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.ConnectionType",
                "PPPoE_Bridged",
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.ConnectionStatus",
                "Connected",
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.X_D0542D_ServiceList",
                "OTHER",
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.X_ALU-COM_LanInterface",
                "InternetGatewayDevice.LANDevice.1.WLANConfiguration.2",
            ),
        ]);

        assert!(super::observed_nokia_ppp_bridge(&params));

        let mode = resolve_wan_connection_mode(
            "PPPoE_Bridged",
            "WANPPPConnection",
            9,
            1,
            &params
        ).expect("observed Nokia bridge should be supported");

        assert_eq!(mode.conn_mode, "PPPoE_Bridged");
        assert!(!mode.is_routed);

        // Do not apply the new-container fallback to an existing WCD.
        assert!(resolve_wan_connection_mode(
            "PPPoE_Bridged",
            "WANPPPConnection",
            1,
            1,
            &params
        ).is_err());

        let mut no_proof = params.clone();

        no_proof.remove(
            "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.X_D0542D_ServiceList"
        );

        assert!(resolve_wan_connection_mode(
            "PPPoE_Bridged",
            "WANPPPConnection",
            9,
            1,
            &no_proof
        ).is_err());
    }

    #[test]
    fn resolves_nokia_g240w_wan_mapping() {

        let params = wan_map(&[
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.X_D0542D_ServiceList",
                "OTHER",
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.X_ALU-COM_LanInterface",
                "InternetGatewayDevice.LANDevice.1.WLANConfiguration.2",
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.X_CT-COM_WANGponLinkConfig.VLANIDMark",
                "931",
            ),
        ]);

        assert_eq!(
            detect_wan_leaf(
                &params,
                super::WAN_SERVICE_LEAF_CANDIDATES
            ).as_deref(),
            Some("X_D0542D_ServiceList")
        );

        assert_eq!(
            detect_wan_leaf(
                &params,
                WAN_BIND_LEAF_CANDIDATES
            ).as_deref(),
            Some("X_ALU-COM_LanInterface")
        );

        assert_eq!(
            detect_wcd_link_config(&params, 8).as_deref(),
            Some("X_CT-COM_WANGponLinkConfig")
        );
    }

    #[test]
    fn resolves_vendor_wan_leaves_from_cached_parameters() {
        let f663 = wan_map(&[
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.X_CT-COM_ServiceList",
                "INTERNET",
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.X_CT-COM_WANGponLinkConfig.VLANIDMark",
                "550",
            ),
        ]);
        assert_eq!(
            detect_wan_leaf(&f663, super::WAN_SERVICE_LEAF_CANDIDATES).as_deref(),
            Some("X_CT-COM_ServiceList")
        );
        assert_eq!(
            detect_wcd_link_config(&f663, 1).as_deref(),
            Some("X_CT-COM_WANGponLinkConfig")
        );

        let tenda = wan_map(&[
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.X_TDTC_LanInterface-DHCPEnable",
                "false",
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.X_TDTC_LanInterface",
                "",
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANEponLinkConfig.VLANIDMark",
                "0",
            ),
        ]);
        assert_eq!(
            detect_wan_leaf(&tenda, WAN_BIND_LEAF_CANDIDATES).as_deref(),
            Some("X_TDTC_LanInterface")
        );
        assert_eq!(
            detect_wcd_link_config(&tenda, 1).as_deref(),
            Some("WANEponLinkConfig")
        );
    }

    #[test]
    fn maps_huawei_lanbind_ports_to_booleans() {
        let all_params = wan_map(&[
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.X_HW_LANBIND.Lan1Enable",
                "1",
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.X_HW_LANBIND.Lan2Enable",
                "0",
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.X_HW_LANBIND.SSID1Enable",
                "0",
            ),
        ]);
        let fields = super::collect_huawei_lanbind_fields(&all_params);
        let updates = build_huawei_lanbind_updates(
            "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1",
            "InternetGatewayDevice.LANDevice.1.LANEthernetInterfaceConfig.1,InternetGatewayDevice.LANDevice.1.WLANConfiguration.1",
            &fields,
        );
        assert_eq!(updates.len(), 3);
        assert!(updates.iter().any(|(name, val)| name.ends_with("Lan1Enable") && *val));
        assert!(updates.iter().any(|(name, val)| name.ends_with("Lan2Enable") && !*val));
        assert!(updates.iter().any(|(name, val)| name.ends_with("SSID1Enable") && *val));
        let (lans, wlans) = parse_bind_interfaces(
            "InternetGatewayDevice.LANDevice.1.LANEthernetInterfaceConfig.2,InternetGatewayDevice.LANDevice.1.WLANConfiguration.5",
        );
        assert_eq!(lans, vec![2]);
        assert_eq!(wlans, vec![5]);
    }

    #[test]
    fn advertised_types_are_scoped_to_requested_slot_type() {
        let params = wan_map(&[(
            "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.PossibleConnectionTypes",
            "IP_Routed,Unconfigured",
        )]);
        // WANIP tidak punya data capability sendiri -> fallback standar, bukan
        // ikut menolak karena capability WANPPP tidak punya bridge.
        let mode = resolve_wan_connection_mode("IP_Bridged", "WANIPConnection", 1, 1, &params)
            .expect("WANIP should use standard fallback when its own capability is unknown");
        assert_eq!(mode.conn_mode, "IP_Bridged");
    }

    #[test]
    fn resolves_wcd_leaves_from_other_wcd_when_target_is_new() {
        let params = wan_map(&[
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.X_TDTC_VLAN",
                "100",
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.X_TDTC_VLANEnabled",
                "0",
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.X_TDTC_ServiceList",
                "INTERNET",
            ),
        ]);
        assert_eq!(
            detect_wcd_leaf(&params, 2, &["X_TDTC_VLAN", "VLANID"]).as_deref(),
            Some("X_TDTC_VLAN")
        );
        assert_eq!(
            detect_wcd_leaf(&params, 2, &["X_TDTC_VLANEnabled"]).as_deref(),
            Some("X_TDTC_VLANEnabled")
        );
        assert!(
            detect_wcd_leaf(&params, 2, &["X_TDTC_ServiceList"]).is_none(),
            "slot leaf must not be mistaken for a WCD-level leaf"
        );
        assert!(
            detect_wan_leaf(&params, &["VLANIDMark", "X_TDTC_ServiceList"]).is_some()
        );
        assert!(
            detect_wan_leaf(
                &wan_map(&[(
                    "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANEponLinkConfig.VLANIDMark",
                    "100",
                )]),
                &["VLANIDMark"]
            )
            .is_none(),
            "WCD LinkConfig leaf must not be mistaken for a WAN slot leaf"
        );

        let link = wan_map(&[(
            "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.3.WANEponLinkConfig.VLANIDMark",
            "0",
        )]);
        assert_eq!(
            detect_wcd_link_config(&link, 1).as_deref(),
            Some("WANEponLinkConfig")
        );
    }

    #[test]
    fn normalizes_generated_wan_booleans_to_device_lexical_style() {
        let params = wan_map(&[
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.Enable",
                "1",
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.X_ZTE-COM_VLANEnable",
                "1",
            ),
        ]);
        let types = HashMap::from([
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.Enable".to_string(),
                "xsd:boolean".to_string(),
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.X_ZTE-COM_VLANEnable".to_string(),
                "xsd:unsignedInt".to_string(),
            ),
        ]);
        let updates = normalize_wan_generated_updates(
            vec![
                serde_json::json!({
                    "name": "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.{SLOT}.Enable",
                    "value": "true",
                    "type": "xsd:boolean"
                }),
                serde_json::json!({
                    "name": "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.{SLOT}.X_ZTE-COM_VLANEnable",
                    "value": "true",
                    "type": "xsd:boolean"
                }),
                serde_json::json!({
                    "name": "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.{SLOT}.X_ZTE-COM_ServiceList",
                    "value": "INTERNET_TR069_VoIP",
                    "type": "xsd:string"
                }),
            ],
            &params,
            &types,
        );
        assert_eq!(updates[0]["value"], "1");
        assert_eq!(updates[0]["type"], "xsd:boolean");
        assert_eq!(updates[1]["value"], "1");
        assert_eq!(updates[1]["type"], "xsd:unsignedInt");
        assert_eq!(updates[2]["value"], "INTERNET_TR069_VoIP");

        // unsignedInt flag on Huawei X_HW_LANBIND must become 1/0 even when
        // the rest of the WAN subtree uses textual booleans.
        let hw_params = wan_map(&[(
            "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.Enable",
            "true",
        )]);
        let hw_types = HashMap::from([(
            "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.X_HW_LANBIND.Lan1Enable"
                .to_string(),
            "xsd:unsignedInt".to_string(),
        )]);
        let hw_updates = normalize_wan_generated_updates(
            vec![serde_json::json!({
                "name": "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.{SLOT}.X_HW_LANBIND.Lan1Enable",
                "value": "true",
                "type": "xsd:boolean"
            })],
            &hw_params,
            &hw_types,
        );
        assert_eq!(hw_updates[0]["value"], "1");
        assert_eq!(hw_updates[0]["type"], "xsd:unsignedInt");

        let f663_params = wan_map(&[(
            "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.Enable",
            "true",
        )]);
        let f663_types = HashMap::from([(
            "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.Enable".to_string(),
            "xsd:boolean".to_string(),
        )]);
        let f663_updates = normalize_wan_generated_updates(
            vec![serde_json::json!({
                "name": "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.{SLOT}.Enable",
                "value": "true",
                "type": "xsd:boolean"
            })],
            &f663_params,
            &f663_types,
        );
        assert_eq!(f663_updates[0]["value"], "true");
    }

    #[test]
    fn detects_cached_zte_port_binding_and_link_config_only_with_vlan_leaf() {
        let pb = wan_map(&[(
            "InternetGatewayDevice.X_ZTE-COM_PortBinding.1.WANInterface",
            "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANIPConnection.2",
        )]);
        assert!(has_zte_port_binding(&pb));

        let hg10c_gpon = wan_map(&[(
            "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.4.WANGponLinkConfig.GPONLinkStatus",
            "Up",
        )]);
        assert!(
            detect_wcd_link_config(&hg10c_gpon, 4).is_none(),
            "LinkConfig without VLANIDMark must not be treated as VLAN target"
        );
    }

    #[test]
    fn prefers_cached_zte_port_binding_over_slot_lan_interface() {
        assert!(should_use_zte_port_binding(
            &[],
            true,
            Some("X_ZTE-COM_LanInterface"),
            "zte"
        ));
        assert!(should_use_zte_port_binding(&[], false, None, "zte"));
        assert!(!should_use_zte_port_binding(&[], false, Some("X_ZTE-COM_LanInterface"), "zte"));
        assert!(!should_use_zte_port_binding(&[], false, None, "generic"));
        assert!(!should_use_zte_port_binding(
            &["Lan1Enable".to_string()],
            true,
            None,
            "zte"
        ));
    }

    #[test]
    fn validates_wan_vlan_input_range() {
        assert_eq!(parse_wan_vlan_input(None).unwrap(), None);
        assert_eq!(parse_wan_vlan_input(Some("")).unwrap(), None);
        assert_eq!(parse_wan_vlan_input(Some(" 555 ")).unwrap(), Some(555));
        assert_eq!(parse_wan_vlan_input(Some("0")).unwrap(), Some(0));
        assert!(parse_wan_vlan_input(Some("abc")).is_err());
        assert!(parse_wan_vlan_input(Some("4095")).is_err());
    }

    #[test]
    fn builds_vlan_updates_from_cached_vendor_capabilities() {
        let base = "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.{SLOT}";
        let wcd_base = "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1";

        // F663NV3a: VLAN hanya di X_CT-COM_WANGponLinkConfig.
        let f663 = build_wan_vlan_updates(
            base,
            wcd_base,
            Some("X_CT-COM_WANGponLinkConfig"),
            None,
            None,
            None,
            None,
            "ciot_xpon",
            Some(550),
            false,
        );
        assert!(f663.iter().any(|u| u["name"].as_str().unwrap().ends_with("X_CT-COM_WANGponLinkConfig.Enable")));
        assert!(f663.iter().any(|u| u["name"].as_str().unwrap().ends_with("X_CT-COM_WANGponLinkConfig.VLANIDMark") && u["value"] == "550"));
        assert!(f663.iter().any(|u| u["name"].as_str().unwrap().ends_with("X_CT-COM_WANGponLinkConfig.Mode") && u["value"] == "2"));

        // Tenda HG7/HG3/GH10c: utamakan WCD X_TDTC_VLAN, jangan kirim WANEponLinkConfig ganda.
        let tenda = build_wan_vlan_updates(
            base,
            wcd_base,
            Some("WANEponLinkConfig"),
            Some("X_TDTC_VLAN"),
            Some("X_TDTC_VLANEnabled"),
            None,
            None,
            "generic",
            Some(550),
            false,
        );
        assert_eq!(tenda.len(), 2);
        assert!(tenda.iter().all(|u| !u["name"].as_str().unwrap().contains("LinkConfig")));
        assert!(tenda.iter().any(|u| u["name"].as_str().unwrap().ends_with("X_TDTC_VLAN") && u["value"] == "550"));
        assert!(tenda.iter().any(|u| u["name"].as_str().unwrap().ends_with("X_TDTC_VLANEnabled") && u["value"] == "true"));

        // F670L: VLAN di leaf slot + X_ZTE-COM_VLANEnable.
        let zte = build_wan_vlan_updates(
            base,
            wcd_base,
            None,
            None,
            None,
            Some("X_ZTE-COM_VLANID"),
            Some("X_ZTE-COM_VLANEnable"),
            "zte",
            Some(555),
            true,
        );
        assert_eq!(zte.len(), 2);
        assert!(zte.iter().any(|u| u["name"].as_str().unwrap().ends_with(".X_ZTE-COM_VLANID") && u["value"] == "555"));
        assert!(zte.iter().any(|u| u["name"].as_str().unwrap().ends_with(".X_ZTE-COM_VLANEnable") && u["value"] == "true"));

        // Tanpa VLAN: WCD baru disiapkan untagged, WCD lama tidak diubah.
        let new_tenda = build_wan_vlan_updates(
            base,
            wcd_base,
            Some("WANEponLinkConfig"),
            Some("X_TDTC_VLAN"),
            Some("X_TDTC_VLANEnabled"),
            None,
            None,
            "generic",
            None,
            true,
        );
        assert_eq!(new_tenda.len(), 2);
        assert!(new_tenda.iter().any(|u| u["name"].as_str().unwrap().ends_with("X_TDTC_VLAN") && u["value"] == "0"));
        assert!(new_tenda.iter().any(|u| u["name"].as_str().unwrap().ends_with("X_TDTC_VLANEnabled") && u["value"] == "false"));
        let existing_tenda = build_wan_vlan_updates(
            base,
            wcd_base,
            Some("WANEponLinkConfig"),
            Some("X_TDTC_VLAN"),
            Some("X_TDTC_VLANEnabled"),
            None,
            None,
            "generic",
            None,
            false,
        );
        assert!(existing_tenda.is_empty());
    }
}
