pub mod files;
pub mod paths;
pub mod provision;
pub mod remote_access;
pub mod xml;

pub use remote_access::{
    inspect_wan_remote_access, plan_wan_remote_access, wan_remote_access_refresh_paths,
};

use crate::db::{Db, DeviceRecord};
use crate::vendor::VendorEngine;
use axum::{
    body::{Body, Bytes},
    extract::{ConnectInfo, Path, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
};
use base64::Engine as _;
use reqwest::header::WWW_AUTHENTICATE;
use sha2::{Digest, Sha256};
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};
use tracing::{info, warn};

static GLOBAL_CR_CREDS: OnceLock<RwLock<(String, String)>> = OnceLock::new();
static SUMMON_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();

#[derive(Default)]
struct SummonGate {
    in_flight: bool,
    cooldown_until: Option<Instant>,
}

static SUMMON_GATES: OnceLock<Mutex<HashMap<String, SummonGate>>> = OnceLock::new();

#[derive(Default)]
struct CwmpRateWindow {
    window_start: Option<Instant>,
    count: u32,
}

static CWMP_RATE_WINDOWS: OnceLock<Mutex<HashMap<String, CwmpRateWindow>>> = OnceLock::new();

const CWMP_RATE_LIMIT_SETTING: &str = "cwmp_rate_limit_per_device_per_min";

fn cwmp_rate_limit_per_min(settings: &HashMap<String, String>) -> u32 {
    settings
        .get(CWMP_RATE_LIMIT_SETTING)
        .and_then(|v| v.trim().parse::<u32>().ok())
        .or_else(|| {
            std::env::var("CWMP_RATE_LIMIT_PER_MIN")
                .ok()
                .and_then(|v| v.trim().parse::<u32>().ok())
        })
        .map(|v| v.min(1_000_000))
        .unwrap_or(1200)
}

fn cwmp_rate_key(
    msg: &xml::CwmpMessage,
    state: &CwmpState,
    headers: &HeaderMap,
    existing_sid: Option<&str>,
    peer_ip: IpAddr,
) -> String {
    if let xml::CwmpMessage::Inform(inf) = msg {
        return format!("device:{}", device_id_from_inform(inf));
    }
    if let Some(sid) = existing_sid {
        if let Some(device_id) = state.session_device(sid) {
            return format!("device:{}", device_id);
        }
        return format!("session:{}", sid);
    }
    if let Some(sid) = extract_sid(headers) {
        return format!("session:{}", sid);
    }
    format!("ip:{}", peer_ip)
}

fn replace_json_placeholders(value: &mut serde_json::Value, from: &str, to: &str) {
    match value {
        serde_json::Value::String(text) => {
            if text.contains(from) {
                *text = text.replace(from, to);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                replace_json_placeholders(item, from, to);
            }
        }
        serde_json::Value::Object(map) => {
            for item in map.values_mut() {
                replace_json_placeholders(item, from, to);
            }
        }
        _ => {}
    }
}

fn collect_refresh_paths(payload: &serde_json::Value) -> Vec<String> {
    let mut paths: Vec<String> = Vec::new();
    let mut push = |raw: &str| {
        let path = raw.trim();
        if !path.is_empty() && !paths.iter().any(|p| p == path) {
            paths.push(path.to_string());
        }
    };
    if let Some(arr) = payload.get("refresh_paths").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(path) = item.as_str() {
                push(path);
            }
        }
    }
    if let Some(path) = payload.get("refresh_path").and_then(|v| v.as_str()) {
        push(path);
    }
    paths
}

fn merge_refresh_paths_into_after_set(payload: &mut serde_json::Value, paths: &[String]) {
    if paths.is_empty() {
        return;
    }
    let Some(last) = payload
        .get_mut("after_set")
        .and_then(|v| v.as_array_mut())
        .and_then(|arr| arr.last_mut())
    else {
        return;
    };
    let Some(obj) = last.as_object_mut() else {
        return;
    };
    let entry = obj
        .entry("refresh_paths")
        .or_insert_with(|| serde_json::json!([]));
    let Some(list) = entry.as_array_mut() else {
        return;
    };
    for path in paths {
        if !list.iter().any(|v| v.as_str() == Some(path.as_str())) {
            list.push(serde_json::json!(path));
        }
    }
}

fn cwmp_rate_check(settings: &HashMap<String, String>, key: &str) -> Result<(), u64> {
    let limit = cwmp_rate_limit_per_min(settings);
    if limit == 0 {
        return Ok(());
    }
    let now = Instant::now();
    let mut windows = CWMP_RATE_WINDOWS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if windows.len() > 8192 {
        windows.retain(|_, w| {
            w.window_start
                .map(|t| now.duration_since(t).as_secs() < 60)
                .unwrap_or(false)
        });
    }
    let w = windows.entry(key.to_string()).or_default();
    let expired = w
        .window_start
        .map(|t| now.duration_since(t).as_secs() >= 60)
        .unwrap_or(true);
    if expired {
        w.window_start = Some(now);
        w.count = 0;
    }
    w.count = w.count.saturating_add(1);
    if w.count > limit {
        let retry = w
            .window_start
            .map(|t| 60u64.saturating_sub(now.duration_since(t).as_secs()))
            .unwrap_or(60)
            .max(1);
        return Err(retry);
    }
    Ok(())
}

struct CwmpAuditGuard {
    db: Db,
    device_id: String,
    method: &'static str,
    started: Instant,
    outcome: String,
}

impl CwmpAuditGuard {
    fn new(db: Db, device_id: String, method: &'static str) -> Self {
        Self {
            db,
            device_id,
            method,
            started: Instant::now(),
            outcome: "ok".to_string(),
        }
    }

    fn set_outcome(&mut self, outcome: impl Into<String>) {
        self.outcome = outcome.into();
    }
}

impl Drop for CwmpAuditGuard {
    fn drop(&mut self) {
        let duration_ms = self.started.elapsed().as_millis().min(i64::MAX as u128) as i64;
        let _ = self.db.record_cwmp_request(
            &self.device_id,
            self.method,
            &self.outcome,
            duration_ms,
        );
    }
}

fn cwmp_message_label(msg: &xml::CwmpMessage) -> &'static str {
    match msg {
        xml::CwmpMessage::Empty => "Empty",
        xml::CwmpMessage::Malformed { .. } => "Malformed",
        xml::CwmpMessage::Inform(_) => "Inform",
        xml::CwmpMessage::GetParameterValuesResponse { .. } => "GetParameterValuesResponse",
        xml::CwmpMessage::GetParameterNamesResponse { .. } => "GetParameterNamesResponse",
        xml::CwmpMessage::GetParameterAttributesResponse { .. } => {
            "GetParameterAttributesResponse"
        }
        xml::CwmpMessage::GetRPCMethodsResponse { .. } => "GetRPCMethodsResponse",
        xml::CwmpMessage::ScheduleInformResponse { .. } => "ScheduleInformResponse",
        xml::CwmpMessage::SetParameterValuesResponse { .. } => "SetParameterValuesResponse",
        xml::CwmpMessage::SetParameterAttributesResponse { .. } => {
            "SetParameterAttributesResponse"
        }
        xml::CwmpMessage::TransferComplete { .. } => "TransferComplete",
        xml::CwmpMessage::RebootResponse { .. } => "RebootResponse",
        xml::CwmpMessage::AddObjectResponse { .. } => "AddObjectResponse",
        xml::CwmpMessage::DeleteObjectResponse { .. } => "DeleteObjectResponse",
        xml::CwmpMessage::DownloadResponse { .. } => "DownloadResponse",
        xml::CwmpMessage::ScheduleDownloadResponse { .. } => "ScheduleDownloadResponse",
        xml::CwmpMessage::CancelTransferResponse { .. } => "CancelTransferResponse",
        xml::CwmpMessage::FactoryResetResponse { .. } => "FactoryResetResponse",
        xml::CwmpMessage::Fault { .. } => "Fault",
        xml::CwmpMessage::Unknown { .. } => "Unknown",
    }
}

fn summon_cooldown_secs() -> u64 {
    std::env::var("CWMP_SUMMON_COOLDOWN_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(|v: u64| v.min(600))
        .unwrap_or(30)
}

fn summon_http_client() -> &'static reqwest::Client {
    SUMMON_CLIENT.get_or_init(|| {
        let timeout_secs: u64 = std::env::var("CWMP_SUMMON_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .filter(|v| *v >= 1)
            .unwrap_or(7);
        reqwest::Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .danger_accept_invalid_certs(true)
            .pool_idle_timeout(Duration::from_secs(90))
            .pool_max_idle_per_host(8)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new())
    })
}

pub fn set_global_cr_creds(user: &str, pass: &str) {
    let lock = GLOBAL_CR_CREDS.get_or_init(|| RwLock::new(("acs".into(), "acs123".into())));
    if let Ok(mut g) = lock.write() {
        *g = (user.to_string(), pass.to_string());
    }
}

pub fn get_global_cr_creds() -> (String, String) {
    let lock = GLOBAL_CR_CREDS.get_or_init(|| RwLock::new(("acs".into(), "acs123".into())));
    lock.read()
        .map(|g| g.clone())
        .unwrap_or_else(|_| ("acs".into(), "acs123".into()))
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct CwmpSession {
    pub device_id: String,
    pub active_task_id: Option<String>,
    pub active_task_type: Option<String>,
    pub active_task_paths: Vec<String>,
    pub active_task_payload: Option<serde_json::Value>,
    pub data_model: String,
    pub vendor_profile: String,
    pub last_seen: Instant,
    pub peer_ip: Option<IpAddr>,
}

fn unsupported_key(device_id: &str) -> String {
    format!("unsupported_subtrees::{}", device_id)
}

pub fn get_unsupported_subtrees(db: &Db, device_id: &str) -> std::collections::HashSet<String> {
    let key = unsupported_key(device_id);
    db.get_setting(&key)
        .ok()
        .flatten()
        .unwrap_or_default()
        .split('|')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

const WLAN_TR098_ROOT: &str = "InternetGatewayDevice.LANDevice.1.WLANConfiguration.";

fn zaiv_wlan_pilot(device_id: &str) -> bool {
    std::env::var("ZAIV_WLAN_PILOT_DEVICE")
        .ok().as_deref() == Some(device_id)
}

fn zaiv_queue_wlan_reads(
    db: &Db,
    device_id: &str,
    batches: Vec<Vec<String>>,
) -> std::result::Result<usize, String> {
    let mut queued = 0;
    for batch in batches {
        db.enqueue_task(
            device_id,
            "get_params",
            &serde_json::json!({ "paths": batch }),
        ).map_err(|e| format!("Queued {} batches before error: {}", queued, e))?;
        queued += 1;
    }
    Ok(queued)
}


const FAULT_CONTEXT_OPEN: &str = "<!-- rust-acs-context\n";
const FAULT_CONTEXT_CLOSE: &str = "\n-->";

fn fault_param_name_is_sensitive(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("password")
        || lower.contains("passwd")
        || lower.ends_with(".pass")
        || lower.contains("secret")
        || lower.contains("credential")
        || lower.contains("key")
        || lower.contains("token")
}

fn masked_fault_param_value(name: &str, value: &serde_json::Value) -> serde_json::Value {
    let raw = match value {
        serde_json::Value::Null => return serde_json::Value::Null,
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    if fault_param_name_is_sensitive(name) && !raw.is_empty() {
        serde_json::Value::String("***".to_string())
    } else {
        serde_json::Value::String(raw)
    }
}

/// Build a compact, non-secret snapshot of the active CWMP task so generic
/// faults (for example a SOAP 9003 without a ParameterName) still tell the
/// operator exactly which parameters the ACS sent.
fn task_fault_context(sess: &CwmpSession) -> Option<serde_json::Value> {
    let task_type = sess.active_task_type.as_deref().map(str::trim)?;
    if task_type.is_empty() {
        return None;
    }

    let mut ctx = serde_json::Map::new();
    ctx.insert("task_id".to_string(), serde_json::json!(sess.active_task_id));
    ctx.insert("task_type".to_string(), serde_json::json!(task_type));

    if task_type == "set_params" {
        let attempted: Vec<serde_json::Value> = sess
            .active_task_payload
            .as_ref()
            .and_then(|payload| payload["params"].as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        let name = item["name"].as_str()?.trim();
                        if name.is_empty() {
                            return None;
                        }
                        let mut param = serde_json::Map::new();
                        param.insert("name".to_string(), serde_json::json!(name));
                        if let Some(value) = item.get("value") {
                            param.insert(
                                "value".to_string(),
                                masked_fault_param_value(name, value),
                            );
                        }
                        if let Some(param_type) = item
                            .get("type")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                        {
                            param.insert("type".to_string(), serde_json::json!(param_type));
                        }
                        Some(serde_json::Value::Object(param))
                    })
                    .collect()
            })
            .unwrap_or_default();
        if !attempted.is_empty() {
            ctx.insert("attempted_params".to_string(), serde_json::json!(attempted));
        }
    } else {
        if !sess.active_task_paths.is_empty() {
            ctx.insert(
                "paths".to_string(),
                serde_json::json!(sess.active_task_paths),
            );
        }
        if let Some(payload) = sess.active_task_payload.as_ref() {
            for key in [
                "path",
                "paths",
                "object_name",
                "command_key",
                "delay_seconds",
            ] {
                if let Some(value) = payload.get(key).filter(|v| !v.is_null()) {
                    ctx.entry(key.to_string())
                        .or_insert_with(|| value.clone());
                }
            }
        }
    }

    Some(serde_json::Value::Object(ctx))
}

fn append_fault_context(detail: &str, context: &serde_json::Value) -> String {
    let mut payload = serde_json::to_string(context).unwrap_or_default();
    // Keep the JSON safe inside an XML comment.
    payload = payload.replace("--", "\\u002d\\u002d");
    let trimmed = detail.trim_end();
    if trimmed.is_empty() {
        format!("{FAULT_CONTEXT_OPEN}{payload}{FAULT_CONTEXT_CLOSE}")
    } else {
        format!("{trimmed}\n\n{FAULT_CONTEXT_OPEN}{payload}{FAULT_CONTEXT_CLOSE}")
    }
}

fn fault_detail_with_task_context(detail: &str, sess: &CwmpSession) -> String {
    match task_fault_context(sess) {
        Some(context) => append_fault_context(detail, &context),
        None => detail.to_string(),
    }
}

/// Fallback paths when the full WLANConfiguration subtree is rejected by an
/// ONT. Try WLAN 1 subtree first; if that is also rejected, refresh the
/// important leaves individually so SSID, client list, and TotalAssociations
/// keep updating (and stale clients can be pruned) instead of freezing forever.
fn wlan_fallback_paths(unsupported: &std::collections::HashSet<String>) -> Vec<String> {
    let primary = format!("{WLAN_TR098_ROOT}1.");
    if !unsupported.contains(&primary) {
        return vec![primary];
    }
    [
        format!("{WLAN_TR098_ROOT}1.SSID"),
        format!("{WLAN_TR098_ROOT}1.AssociatedDevice."),
        format!("{WLAN_TR098_ROOT}1.TotalAssociations"),
    ]
    .into_iter()
    .filter(|p| !unsupported.contains(p))
    .collect()
}

/// Forget learned "unsupported" WLAN marks so a manual refresh (or device
/// reboot) can re-probe the full WLAN subtree instead of being skipped forever.
pub fn clear_wlan_unsupported_subtrees(db: &Db, device_id: &str) {
    let mut set = get_unsupported_subtrees(db, device_id);
    let before = set.len();
    set.retain(|p| !p.starts_with(WLAN_TR098_ROOT));
    if set.len() == before {
        return;
    }
    let mut list: Vec<String> = set.into_iter().collect();
    list.sort();
    let mut items = HashMap::new();
    items.insert(unsupported_key(device_id), list.join("|"));
    let _ = db.save_settings(&items);
}

pub fn resolve_superuser_params(
    vendor_profile: &str,
    pmap: &HashMap<String, String>,
    username: &str,
    password: &str,
) -> Vec<serde_json::Value> {
    let pick = |cands: &[&str]| -> Option<String> {
        for &c in cands {
            if pmap.contains_key(c) {
                return Some(c.to_string());
            }
        }
        None
    };

    let (u_cands, p_cands): (&[&str], &[&str]) = match vendor_profile {
        "huawei" => (
            &["InternetGatewayDevice.UserInterface.X_HW_WebUserInfo.2.UserName"],
            &["InternetGatewayDevice.UserInterface.X_HW_WebUserInfo.2.Password"],
        ),
        "fiberhome" => (
            &[
                "InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.WebSuperUsername",
                "InternetGatewayDevice.X_FH_Account.X_FH_WebUserInfo.WebSuperUsername",
            ],
            &[
                "InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.WebSuperPassword",
                "InternetGatewayDevice.X_FH_Account.X_FH_WebUserInfo.WebSuperPassword",
            ],
        ),
        _ => (
            &[
                "InternetGatewayDevice.X_TDTC_UserInterface.X_TDTC_WebUserInfo.AdminName",
                "InternetGatewayDevice.UserInterface.X_HW_WebUserInfo.2.UserName",
                "InternetGatewayDevice.DeviceInfo.X_CT-COM_TeleComAccount.UserName",
                "InternetGatewayDevice.DeviceInfo.X_CT-COM_TeleComAccount.Username",
                "InternetGatewayDevice.DeviceInfo.X_CMCC_TeleComAccount.Username",
                "InternetGatewayDevice.UserInterface.X_ZTE-COM_WebUserInfo.UserName",
                "InternetGatewayDevice.X_CU_Function.Web.AdminName",
                "InternetGatewayDevice.User.1.Username",
            ],
            &[
                "InternetGatewayDevice.X_TDTC_UserInterface.X_TDTC_WebUserInfo.AdminPassword",
                "InternetGatewayDevice.UserInterface.X_HW_WebUserInfo.2.Password",
                "InternetGatewayDevice.DeviceInfo.X_CT-COM_TeleComAccount.Password",
                "InternetGatewayDevice.DeviceInfo.X_CMCC_TeleComAccount.Password",
                "InternetGatewayDevice.UserInterface.X_ZTE-COM_WebUserInfo.UserPassword",
                "InternetGatewayDevice.X_CU_Function.Web.AdminPassword",
                "InternetGatewayDevice.User.1.Password",
            ],
        ),
    };

    let mut updates = Vec::new();
    // FiberHome keeps the full-admin web account disabled unless Enable=true.
    // Always re-enable it when rotating the superadmin credentials so the new
    // username/password can actually be used to log in to the ONT GUI.
    if vendor_profile == "fiberhome" {
        if let Some(path) = pick(&[
            "InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.Enable",
            "InternetGatewayDevice.X_FH_Account.X_FH_WebUserInfo.Enable",
        ]) {
            updates.push(serde_json::json!({
                "name": path,
                "value": "true",
                "type": "xsd:boolean"
            }));
        }
    }
    if !username.is_empty() {
        if let Some(path) = pick(u_cands) {
            updates.push(serde_json::json!({
                "name": path,
                "value": username,
                "type": "xsd:string"
            }));
        }
    }
    if !password.is_empty() {
        if let Some(path) = pick(p_cands) {
            updates.push(serde_json::json!({
                "name": path,
                "value": password,
                "type": "xsd:string"
            }));
        }
    }
    updates
}

pub fn resolve_regular_user_params(
    vendor_profile: &str,
    pmap: &HashMap<String, String>,
    username: &str,
    password: &str,
) -> Vec<serde_json::Value> {
    let pick = |cands: &[&str]| -> Option<String> {
        for &c in cands {
            if pmap.contains_key(c) {
                return Some(c.to_string());
            }
        }
        None
    };

    let (u_cands, p_cands): (&[&str], &[&str]) = match vendor_profile {
        "huawei" => (
            &["InternetGatewayDevice.UserInterface.X_HW_WebUserInfo.1.UserName"],
            &["InternetGatewayDevice.UserInterface.X_HW_WebUserInfo.1.Password"],
        ),
        "fiberhome" => (
            &[
                "InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.WebUsername",
                "InternetGatewayDevice.X_FH_Account.X_FH_WebUserInfo.WebUsername",
            ],
            &[
                "InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.WebPassword",
                "InternetGatewayDevice.X_FH_Account.X_FH_WebUserInfo.WebPassword",
            ],
        ),
        _ => (
            &[
                "InternetGatewayDevice.X_TDTC_UserInterface.X_TDTC_WebUserInfo.UserName",
                "InternetGatewayDevice.UserInterface.X_HW_WebUserInfo.1.UserName",
                "InternetGatewayDevice.X_CT-COM_UserInfo.UserName",
                "InternetGatewayDevice.X_CU_Function.Web.UserName",
                "InternetGatewayDevice.UserInterface.X_ZTE-COM_WebUserInfo.UserName",
                "InternetGatewayDevice.User.2.Username",
            ],
            &[
                "InternetGatewayDevice.X_TDTC_UserInterface.X_TDTC_WebUserInfo.UserPassword",
                "InternetGatewayDevice.UserInterface.X_HW_WebUserInfo.1.Password",
                "InternetGatewayDevice.X_CU_Function.Web.UserPassword",
                "InternetGatewayDevice.UserInterface.X_ZTE-COM_WebUserInfo.UserPassword",
                "InternetGatewayDevice.User.2.Password",
            ],
        ),
    };

    let mut updates = Vec::new();
    if vendor_profile == "fiberhome" {
        if let Some(path) = pick(&[
            "InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.UserEnable",
            "InternetGatewayDevice.X_FH_Account.X_FH_WebUserInfo.UserEnable",
        ]) {
            updates.push(serde_json::json!({
                "name": path,
                "value": "true",
                "type": "xsd:boolean"
            }));
        }
    }
    if !username.is_empty() {
        if let Some(path) = pick(u_cands) {
            updates.push(serde_json::json!({
                "name": path,
                "value": username,
                "type": "xsd:string"
            }));
        }
    }
    if !password.is_empty() {
        if let Some(path) = pick(p_cands) {
            updates.push(serde_json::json!({
                "name": path,
                "value": password,
                "type": "xsd:string"
            }));
        }
    }
    updates
}

/// WAN Remote Access account (Tenda/TDTC). Only queued when the device exposes the TDTC WebUserInfo paths.
pub fn resolve_wan_user_params(
    _vendor_profile: &str,
    pmap: &HashMap<String, String>,
    username: &str,
    password: &str,
) -> Vec<serde_json::Value> {
    let user_path = "InternetGatewayDevice.X_TDTC_UserInterface.X_TDTC_WebUserInfo.WanUserName";
    let pass_path = "InternetGatewayDevice.X_TDTC_UserInterface.X_TDTC_WebUserInfo.WanUserPassword";
    // Tenda/TDTC dikenali dari parameter DeviceInfo.X_TDTC_* walau subtree
    // X_TDTC_UserInterface belum sempat di-refresh pada perangkat baru.
    let is_tenda = pmap
        .keys()
        .any(|k| k.contains("X_TDTC_") || k.contains("X_TDTC-"));
    let supported = pmap.contains_key(user_path) || pmap.contains_key(pass_path) || is_tenda;
    if !supported {
        return Vec::new();
    }

    let mut updates = Vec::new();
    if !username.is_empty() {
        updates.push(serde_json::json!({
            "name": user_path,
            "value": username,
            "type": "xsd:string"
        }));
    }
    if !password.is_empty() {
        updates.push(serde_json::json!({
            "name": pass_path,
            "value": password,
            "type": "xsd:string"
        }));
    }
    updates
}

/// Return true when the CPE's cached value already equals the value the ACS is
/// about to write. Masked/empty cached values (typical for write-only secrets
/// reported as `****` or blank) are never considered equal, so they are still
/// provisioned.
fn provision_value_matches(current: &str, desired: &str, xsd_type: &str) -> bool {
    if is_masked_or_empty(current) {
        return false;
    }
    let current = current.trim();
    let desired = desired.trim();
    if current == desired {
        return true;
    }
    if xsd_type.to_ascii_lowercase().contains("boolean") {
        let parse = |v: &str| match v.to_ascii_lowercase().as_str() {
            "1" | "true" => Some(true),
            "0" | "false" => Some(false),
            _ => None,
        };
        if let (Some(a), Some(b)) = (parse(current), parse(desired)) {
            return a == b;
        }
    }
    false
}

/// Drop auto-provision updates that would rewrite a value the ONT already has.
/// Some CPEs (notably ZICG/ZTE F663NV3a) answer SetParameterValues with
/// `status=1` when asked to rewrite an unchanged web/admin password on every
/// boot, which previously showed up as recurring `SPV_STATUS_1` faults.
fn filter_unchanged_provision_params(
    updates: Vec<serde_json::Value>,
    current: &HashMap<String, String>,
) -> Vec<serde_json::Value> {
    updates
        .into_iter()
        .filter(|item| {
            let Some(name) = item["name"].as_str() else {
                return false;
            };
            let desired = item["value"].as_str().unwrap_or("");
            let typ = item["type"].as_str().unwrap_or("xsd:string");
            match current.get(name) {
                Some(cur) => !provision_value_matches(cur, desired, typ),
                None => true,
            }
        })
        .collect()
}

fn event_is_boot(ev: &str) -> bool {
    let t = ev.trim().to_ascii_uppercase();
    t.starts_with("1 ") || t.contains("REBOOT")
}

fn append_inform_event_history(db: &Db, device_id: &str, events: &[String]) {
    if events.is_empty() {
        return;
    }
    let key = format!("inform_event_history::{}", device_id);
    let mut history: Vec<serde_json::Value> = db
        .get_setting(&key)
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();
    history.push(serde_json::json!({
        "time": crate::db::now_rfc3339(),
        "events": events
    }));
    if history.len() > 50 {
        let drain = history.len() - 50;
        history.drain(0..drain);
    }
    let mut items = HashMap::new();
    items.insert(
        key,
        serde_json::to_string(&history).unwrap_or_else(|_| "[]".to_string()),
    );
    let _ = db.save_settings(&items);
}

fn complete_latest_waiting_transfer(db: &Db, device_id: &str) -> Option<String> {
    let tasks = db.list_tasks(Some(device_id)).ok()?;
    for task in tasks {
        if (task.task_type == "download" || task.task_type == "schedule_download")
            && task.status == "waiting_transfer"
        {
            let result =
                "TransferComplete event (7 TRANSFER COMPLETE) diterima pada Inform";
            db.record_task_result(&task.id, "done", result).ok()?;
            return Some(task.id);
        }
    }
    None
}

fn rpc_methods_key(device_id: &str) -> String {
    format!("rpc_methods::{}", device_id)
}

fn save_rpc_methods(db: &Db, device_id: &str, methods: &[String]) {
    let mut items = HashMap::new();
    items.insert(
        rpc_methods_key(device_id),
        serde_json::to_string(methods).unwrap_or_else(|_| "[]".to_string()),
    );
    let _ = db.save_settings(&items);
}

fn param_attributes_key(device_id: &str) -> String {
    format!("param_attributes::{}", device_id)
}

fn save_parameter_attributes(
    db: &Db,
    device_id: &str,
    attrs: &[xml::ParameterAttribute],
) {
    if attrs.is_empty() {
        return;
    }
    let key = param_attributes_key(device_id);
    let mut existing: serde_json::Map<String, serde_json::Value> = db
        .get_setting(&key)
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    for attr in attrs {
        existing.insert(
            attr.name.clone(),
            serde_json::json!({
                "notification": attr.notification,
                "notification_change": attr.notification_change,
                "access_list": attr.access_list,
            }),
        );
    }
    let mut items = HashMap::new();
    items.insert(
        key,
        serde_json::Value::Object(existing).to_string(),
    );
    let _ = db.save_settings(&items);
}

fn refresh_hosted_file_url(db: &Db, payload: &mut serde_json::Value) {
    let Some(fid) = payload
        .get("file_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
    else {
        return;
    };
    let base = payload
        .get("base_url")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            payload
                .get("url")
                .and_then(|v| v.as_str())
                .and_then(|u| u.rsplit_once("/acs-files/").map(|(b, _)| b.to_string()))
        });
    let Some(base) = base else {
        return;
    };
    let token = files::make_file_token(db, &fid);
    let url = format!("{}/acs-files/{}", base.trim_end_matches('/'), token);
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("url".to_string(), serde_json::Value::String(url));
        obj.insert(
            "url_expires_in".to_string(),
            serde_json::Value::from(files::file_token_ttl_secs()),
        );
    }
}

fn find_download_task_by_command_key(
    db: &Db,
    device_id: &str,
    command_key: &str,
) -> Option<String> {
    let tasks = db.list_tasks(Some(device_id)).ok()?;
    let mut fallback = None;
    for task in tasks {
        if task.task_type != "download" && task.task_type != "schedule_download" {
            continue;
        }
        let payload: serde_json::Value =
            serde_json::from_str(&task.payload).unwrap_or_default();
        let key = payload["command_key"].as_str().unwrap_or("");
        if !command_key.trim().is_empty() && key == command_key.trim() {
            return Some(task.id);
        }
        if fallback.is_none() && command_key.trim().is_empty() {
            fallback = Some(task.id);
        }
    }
    fallback
}

const ZAIV_MAX_GET_9005_FALLBACK_PATHS: usize = 32;

fn zaiv_get_9005_isolation_paths(paths: &[String]) -> Option<Vec<String>> {
    let mut seen = std::collections::HashSet::new();

    let paths: Vec<String> = paths.iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty() && seen.insert(p.clone()))
        .collect();

    if paths.is_empty() || paths.len() > ZAIV_MAX_GET_9005_FALLBACK_PATHS {
        None
    } else {
        Some(paths)
    }
}

#[cfg(test)]
mod zaiv_get_9005_tests {
    use super::*;

    #[test]
    fn isolates_multiple_paths() {
        let paths = vec![
            "InternetGatewayDevice.DeviceInfo.".to_string(),
            "InternetGatewayDevice.ManagementServer.".to_string(),
            "InternetGatewayDevice.UserInterface.".to_string(),
        ];

        assert_eq!(
            zaiv_get_9005_isolation_paths(&paths),
            Some(paths.clone())
        );
    }

    #[test]
    fn removes_duplicate_and_empty_paths() {
        let paths = vec![
            "Device.Info.".to_string(),
            "Device.Info.".to_string(),
            " ".to_string(),
            " Device.WiFi. ".to_string(),
        ];

        assert_eq!(
            zaiv_get_9005_isolation_paths(&paths),
            Some(vec![
                "Device.Info.".to_string(),
                "Device.WiFi.".to_string(),
            ])
        );
    }

    #[test]
    fn enforces_safe_batch_limit() {
        let paths: Vec<String> =
            (0..33).map(|n| format!("Device.Test.{}.", n)).collect();

        assert!(zaiv_get_9005_isolation_paths(&paths).is_none());
        assert!(zaiv_get_9005_isolation_paths(&paths[..32]).is_some());
        assert!(zaiv_get_9005_isolation_paths(&[]).is_none());
    }
}

fn mark_unsupported_subtrees(db: &Db, device_id: &str, paths: &[String]) {
    if paths.is_empty() {
        return;
    }
    let mut set = get_unsupported_subtrees(db, device_id);
    for p in paths {
        if !p.trim().is_empty() {
            set.insert(p.trim().to_string());
        }
    }
    let mut list: Vec<String> = set.into_iter().collect();
    list.sort();
    let mut items = HashMap::new();
    items.insert(unsupported_key(device_id), list.join("|"));
    let _ = db.save_settings(&items);
}

fn unsupported_params_key(device_id: &str) -> String {
    format!("unsupported_set_params::{}", device_id)
}

/// Parameter names that a specific ONT has permanently rejected with
/// 9005 "Invalid parameter name" or 9008 "Attempt to set a non-writable
/// parameter". Future set_params tasks skip them for this device.
pub fn get_unsupported_set_params(
    db: &Db,
    device_id: &str,
) -> std::collections::HashSet<String> {
    let key = unsupported_params_key(device_id);
    db.get_setting(&key)
        .ok()
        .flatten()
        .unwrap_or_default()
        .split('|')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Match a parameter name against learned unsupported names. CPE faults often
/// report a parent object path (trailing dot) such as `...WebUserInfo.` while
/// the task sets its children (`...WebUserInfo.UserName`), so treat those
/// learned parent paths as covering every descendant.
fn set_param_is_unsupported(
    unsupported: &std::collections::HashSet<String>,
    name: &str,
) -> bool {
    unsupported.contains(name)
        || unsupported
            .iter()
            .any(|bad| bad.ends_with('.') && name.starts_with(bad.as_str()))
}

fn mark_unsupported_set_params(db: &Db, device_id: &str, names: &[String]) {
    if names.is_empty() {
        return;
    }
    let mut set = get_unsupported_set_params(db, device_id);
    for name in names {
        if !name.trim().is_empty() {
            set.insert(name.trim().to_string());
        }
    }
    let mut list: Vec<String> = set.into_iter().collect();
    list.sort();
    let mut items = HashMap::new();
    items.insert(unsupported_params_key(device_id), list.join("|"));
    let _ = db.save_settings(&items);
}

#[derive(Clone)]
pub struct CwmpState {
    pub db: Db,
    pub vendor: VendorEngine,
    pub sessions: Arc<Mutex<HashMap<String, CwmpSession>>>,
    pub session_timeout: Duration,
    pub device_locks: Arc<Vec<tokio::sync::Mutex<()>>>,
}

impl CwmpState {
    pub fn cleanup_sessions(&self) {
        let timeout = self.session_timeout;
        let mut expired_tasks: Vec<String> = Vec::new();
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.retain(|_, s| {
                let keep = s.last_seen.elapsed() < timeout;
                if !keep {
                    if let Some(tid) = s.active_task_id.clone() {
                        expired_tasks.push(tid);
                    }
                }
                keep
            });
        }
        for tid in expired_tasks {
            let _ = self.db.retry_task(
                &tid,
                "Session CWMP kedaluwarsa: CPE tidak melanjutkan sesi",
            );
        }
    }

    fn touch_session(&self, sid: &str) {
        if let Ok(mut sessions) = self.sessions.lock() {
            if let Some(s) = sessions.get_mut(sid) {
                s.last_seen = Instant::now();
            }
        }
    }

    fn session_device(&self, sid: &str) -> Option<String> {
        self.sessions
            .lock()
            .ok()
            .and_then(|m| m.get(sid).map(|s| s.device_id.clone()))
    }

    fn find_sid_by_peer(&self, ip: IpAddr) -> Option<String> {
        let sessions = self.sessions.lock().ok()?;
        let mut matches = sessions
            .iter()
            .filter(|(_, s)| s.peer_ip == Some(ip));
        let (sid, _) = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        Some(sid.clone())
    }

    async fn lock_device(&self, device_id: &str) -> tokio::sync::MutexGuard<'_, ()> {
        let mut hasher = DefaultHasher::new();
        device_id.hash(&mut hasher);
        let idx = (hasher.finish() as usize) % self.device_locks.len();
        self.device_locks[idx].lock().await
    }
}

fn device_id_from_inform(inf: &xml::CwmpInform) -> String {
    let oui = if inf.oui.is_empty() { "000000".to_string() } else { inf.oui.clone() };
    let pc = if inf.product_class.is_empty() { "ONU".to_string() } else { inf.product_class.clone() };
    let sn = if inf.serial_number.is_empty() { "UNKNOWN".to_string() } else { inf.serial_number.clone() };
    format!("{}-{}-{}", oui, pc, sn)
}

fn resolve_session_sid(
    state: &CwmpState,
    headers: &HeaderMap,
    peer_ip: IpAddr,
    allow_peer_fallback: bool,
) -> Option<String> {
    if let Some(sid) = extract_sid(headers) {
        if state.sessions.lock().ok().map(|m| m.contains_key(&sid)).unwrap_or(false) {
            return Some(sid);
        }
    }
    if allow_peer_fallback {
        state.find_sid_by_peer(peer_ip)
    } else {
        None
    }
}

fn is_transient_fault(code: &str) -> bool {
    matches!(code.trim(), "9002" | "9004")
}

fn extract_sid(headers: &HeaderMap) -> Option<String> {
    let cookie = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookie.split(';') {
        let trimmed = part.trim();
        if let Some(v) = trimmed.strip_prefix("RUST_ACS_SID=") {
            return Some(v.to_string());
        }
    }
    None
}

// NOTE: Keep the CWMP session cookie minimal (`Path=/` only). Some CPEs such as
// FiberHome HG6243C abort the CWMP session right after InformResponse when the
// Set-Cookie header contains extra attributes like `HttpOnly; SameSite=Lax`.
fn soap_response_opt(xml_body: String, sid: Option<&str>) -> axum::response::Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, "text/xml; charset=utf-8".parse().unwrap());
    if let Some(sid) = sid.filter(|s| !s.is_empty()) {
        headers.insert(
            header::SET_COOKIE,
            format!("RUST_ACS_SID={}; Path=/", sid)
                .parse()
                .unwrap(),
        );
    }
    (StatusCode::OK, headers, xml_body).into_response()
}

fn soap_response(xml_body: String, sid: &str) -> impl IntoResponse {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, "text/xml; charset=utf-8".parse().unwrap());
    headers.insert(
        header::SET_COOKIE,
        format!("RUST_ACS_SID={}; Path=/", sid)
            .parse()
            .unwrap(),
    );
    (StatusCode::OK, headers, xml_body)
}

// TR-069 ParameterKey maximum length: 32 characters.
fn zaiv_cwmp_parameter_key() -> String {
    let id = uuid::Uuid::new_v4().simple().to_string();
    format!("rustacs-{}", &id[..24])
}

#[cfg(test)]
#[test]
fn parameter_key_respects_cwmp_max_length() {
    let key = zaiv_cwmp_parameter_key();
    assert_eq!(key.len(), 32);
    assert!(key.starts_with("rustacs-"));
}

fn dispatch_next_or_close(state: &CwmpState, sid: &str) -> axum::response::Response {
    let session = state.sessions.lock().unwrap().get(sid).cloned();
    let Some(sess) = session else {
        return StatusCode::NO_CONTENT.into_response();
    };

    while let Ok(Some(task)) = state.db.pop_next_pending_task(&sess.device_id) {
        let cwmp_id = format!("task-{}", &task.id[..8]);
        let parameter_key = zaiv_cwmp_parameter_key();
        let mut payload: serde_json::Value =
            serde_json::from_str(&task.payload).unwrap_or_default();

        let mut task_paths: Vec<String> = Vec::new();
        let data_model = sess.data_model.clone();
        let xml_req = match task.task_type.as_str() {
            "get_params" => {
                let paths: Vec<String> = payload["paths"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| {
                                v.as_str().map(|s| {
                                    paths::resolve_path_for_model(&data_model, s)
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if paths.is_empty() {
                    let _ = state.db.finish_task(
                        &task.id,
                        "done",
                        "Skipped: daftar path GetParameterValues kosong",
                    );
                    continue;
                }
                if let Some(obj) = payload.as_object_mut() {
                    obj.insert(
                        "paths".to_string(),
                        serde_json::Value::Array(
                            paths
                                .iter()
                                .map(|p| serde_json::Value::String(p.clone()))
                                .collect(),
                        ),
                    );
                }
                if zaiv_wlan_pilot(&sess.device_id)
                    && paths.len() == 1
                    && paths[0].as_str() == WLAN_TR098_ROOT
                {
                    let unsupported =
                        get_unsupported_subtrees(&state.db, &sess.device_id);
                    let mut batches = Vec::new();

                    for slot in 1..=4 {
                        let mut leaves: Vec<String> =
                            ["SSID", "Enable", "BeaconType", "TotalAssociations"]
                                .iter()
                                .map(|leaf| format!("{WLAN_TR098_ROOT}{slot}.{leaf}"))
                                .filter(|p| !unsupported.contains(p))
                                .collect();

                        if slot == 1 {
                            let channel = format!("{WLAN_TR098_ROOT}1.Channel");
                            if !unsupported.contains(&channel) {
                                leaves.push(channel);
                            }
                        }

                        if !leaves.is_empty() {
                            batches.push(leaves);
                        }
                    }

                    match zaiv_queue_wlan_reads(
                        &state.db, &sess.device_id, batches
                    ) {
                        Ok(n) => {
                            let _ = state.db.finish_task(
                                &task.id, "done",
                                &format!("WLAN refresh expanded into {} read batches", n),
                            );
                        }
                        Err(e) => {
                            let _ = state.db.finish_task(&task.id, "failed", &e);
                        }
                    }
                    continue;
                }

                task_paths = paths.clone();
                xml::build_get_parameter_values(&cwmp_id, &paths)
            }
            "set_params" => {
                if let Some(arr) = payload.get_mut("params").and_then(|v| v.as_array_mut()) {
                    for item in arr.iter_mut() {
                        if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                            let resolved = paths::resolve_path_for_model(&data_model, name);
                            if let Some(obj) = item.as_object_mut() {
                                obj.insert(
                                    "name".to_string(),
                                    serde_json::Value::String(resolved),
                                );
                            }
                        }
                    }
                }
                let unsupported = get_unsupported_set_params(&state.db, &sess.device_id);
                let mut skipped: Vec<String> = Vec::new();
                let updates: Vec<(String, String, String)> = payload["params"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|item| {
                                let name = item["name"].as_str()?.to_string();
                                let val = item["value"].as_str().unwrap_or("").to_string();
                                let t = item["type"].as_str().unwrap_or("xsd:string").to_string();
                                let trimmed = name.trim();
                                if trimmed.is_empty() || trimmed.ends_with('.') {
                                    skipped.push(name);
                                    return None;
                                }
                                if set_param_is_unsupported(&unsupported, &name) {
                                    skipped.push(name);
                                    return None;
                                }
                                Some((name, val, t))
                            })
                            .collect()
                    })
                    .unwrap_or_default();

                if updates.is_empty() {
                    let result = if skipped.is_empty() {
                        "Skipped: tidak ada parameter yang bisa dikirim".to_string()
                    } else {
                        format!(
                            "Skipped: parameter tidak valid/tidak didukung model ONT ini ({})",
                            skipped.join(", ")
                        )
                    };
                    let _ = state.db.finish_task(&task.id, "done", &result);
                    continue;
                }

                if !skipped.is_empty() {
                    // Keep only the params actually sent so response handling does not
                    // persist rejected parameters as if they were applied.
                    let filtered: Vec<serde_json::Value> = updates
                        .iter()
                        .map(|(name, value, typ)| {
                            serde_json::json!({
                                "name": name,
                                "value": value,
                                "type": typ
                            })
                        })
                        .collect();
                    if let Some(obj) = payload.as_object_mut() {
                        obj.insert("params".to_string(), serde_json::Value::Array(filtered));
                        obj.insert(
                            "skipped_params".to_string(),
                            serde_json::Value::Array(
                                skipped
                                    .iter()
                                    .map(|name| serde_json::Value::String(name.clone()))
                                    .collect(),
                            ),
                        );
                    }
                    info!(
                        "CWMP skip learned unsupported set params on {}: {:?}",
                        sess.device_id, skipped
                    );
                }

                xml::build_set_parameter_values(&cwmp_id, &updates, &parameter_key)
            }
            "add_object" => {
                let raw = payload["object_name"].as_str().unwrap_or("");
                let obj = paths::resolve_path_for_model(&data_model, raw);
                if obj.trim_end_matches('.').trim().is_empty() {
                    let _ = state.db.finish_task(
                        &task.id,
                        "done",
                        "Skipped: object_name AddObject kosong",
                    );
                    continue;
                }
                // Normalize AddObject collection path.
                let obj = format!("{}.", obj.trim().trim_end_matches('.'));
                if let Some(o) = payload.as_object_mut() {
                    o.insert(
                        "object_name".to_string(),
                        serde_json::Value::String(obj.clone()),
                    );
                }
                xml::build_add_object(&cwmp_id, &obj, &parameter_key)
            }
            "delete_object" => {
                let raw = payload["object_name"].as_str().unwrap_or("");
                let obj = paths::resolve_path_for_model(&data_model, raw);
                if obj.trim_end_matches('.').trim().is_empty() {
                    let _ = state.db.finish_task(
                        &task.id,
                        "done",
                        "Skipped: object_name DeleteObject kosong",
                    );
                    continue;
                }
                if let Some(o) = payload.as_object_mut() {
                    o.insert(
                        "object_name".to_string(),
                        serde_json::Value::String(obj.clone()),
                    );
                }
                xml::build_delete_object(&cwmp_id, &obj, &parameter_key)
            }
            "download" => {
                refresh_hosted_file_url(&state.db, &mut payload);
                let ft = payload["file_type"]
                    .as_str()
                    .unwrap_or("1 Firmware Upgrade Image")
                    .to_string();
                let url = payload["url"].as_str().unwrap_or("").to_string();
                if url.trim().is_empty() {
                    let _ = state
                        .db
                        .finish_task(&task.id, "done", "Skipped: URL Download kosong");
                    continue;
                }
                let sz = payload["size"].as_u64().unwrap_or(0);
                if let Some(o) = payload.as_object_mut() {
                    o.insert(
                        "command_key".to_string(),
                        serde_json::Value::String(parameter_key.clone()),
                    );
                }
                xml::build_download(&cwmp_id, &ft, &url, sz, &parameter_key)
            }
            "reboot" => xml::build_reboot(&cwmp_id, &parameter_key),
            "factory_reset" => xml::build_factory_reset(&cwmp_id),
            "get_names" => {
                let raw = payload["path"].as_str().unwrap_or("InternetGatewayDevice.");
                let path = paths::resolve_path_for_model(&data_model, raw);
                if let Some(o) = payload.as_object_mut() {
                    o.insert(
                        "path".to_string(),
                        serde_json::Value::String(path.clone()),
                    );
                }
                task_paths = vec![path.clone()];
                let next_level = payload["next_level"].as_bool().unwrap_or(true);
                xml::build_get_parameter_names(&cwmp_id, &path, next_level)
            }
            "get_attributes" => {
                let names: Vec<String> = payload["names"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| {
                                v.as_str().map(|s| {
                                    paths::resolve_path_for_model(&data_model, s)
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if names.is_empty() {
                    let _ = state
                        .db
                        .finish_task(&task.id, "done", "Skipped: tidak ada parameter attribute yang diminta");
                    continue;
                }
                if let Some(o) = payload.as_object_mut() {
                    o.insert(
                        "names".to_string(),
                        serde_json::Value::Array(
                            names
                                .iter()
                                .map(|p| serde_json::Value::String(p.clone()))
                                .collect(),
                        ),
                    );
                }
                task_paths = names.clone();
                xml::build_get_parameter_attributes(&cwmp_id, &names)
            }
            "set_attributes" => {
                if let Some(arr) = payload
                    .get_mut("attributes")
                    .and_then(|v| v.as_array_mut())
                {
                    for item in arr.iter_mut() {
                        if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                            let resolved = paths::resolve_path_for_model(&data_model, name);
                            if let Some(obj) = item.as_object_mut() {
                                obj.insert(
                                    "name".to_string(),
                                    serde_json::Value::String(resolved),
                                );
                            }
                        }
                    }
                }
                let updates: Vec<xml::ParameterAttributeUpdate> = payload["attributes"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|item| {
                                let name = item["name"].as_str()?.trim().to_string();
                                if name.is_empty() {
                                    return None;
                                }
                                let notification_change = item["notification_change"]
                                    .as_bool()
                                    .or_else(|| {
                                        item["notification_change"]
                                            .as_str()
                                            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                                    })
                                    .unwrap_or(false);
                                let notification = item["notification"]
                                    .as_i64()
                                    .or_else(|| {
                                        item["notification"]
                                            .as_str()
                                            .and_then(|v| v.parse::<i64>().ok())
                                    })
                                    .unwrap_or(0) as i32;
                                let access_list: Vec<String> = item["access_list"]
                                    .as_array()
                                    .map(|a| {
                                        a.iter()
                                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                Some(xml::ParameterAttributeUpdate {
                                    name,
                                    notification_change,
                                    notification,
                                    access_list,
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if updates.is_empty() {
                    let _ = state.db.finish_task(
                        &task.id,
                        "done",
                        "Skipped: tidak ada perubahan attribute yang valid",
                    );
                    continue;
                }
                task_paths = updates.iter().map(|u| u.name.clone()).collect();
                xml::build_set_parameter_attributes(&cwmp_id, &updates, &parameter_key)
            }
            "get_rpc_methods" => xml::build_get_rpc_methods(&cwmp_id),
            "schedule_inform" => {
                let delay = payload["delay_seconds"]
                    .as_u64()
                    .unwrap_or(60)
                    .clamp(1, 86400) as u32;
                if let Some(o) = payload.as_object_mut() {
                    o.insert(
                        "delay_seconds".to_string(),
                        serde_json::Value::from(delay),
                    );
                    o.insert(
                        "command_key".to_string(),
                        serde_json::Value::String(parameter_key.clone()),
                    );
                }
                xml::build_schedule_inform(&cwmp_id, delay, &parameter_key)
            }
            "schedule_download" => {
                refresh_hosted_file_url(&state.db, &mut payload);
                let ft = payload["file_type"]
                    .as_str()
                    .unwrap_or("1 Firmware Upgrade Image")
                    .to_string();
                let url = payload["url"].as_str().unwrap_or("").to_string();
                if url.trim().is_empty() {
                    let _ = state.db.finish_task(
                        &task.id,
                        "done",
                        "Skipped: URL ScheduleDownload kosong",
                    );
                    continue;
                }
                let sz = payload["size"].as_u64().unwrap_or(0);
                let delay = payload["delay_seconds"]
                    .as_u64()
                    .unwrap_or(0)
                    .min(86400) as u32;
                if let Some(o) = payload.as_object_mut() {
                    o.insert(
                        "command_key".to_string(),
                        serde_json::Value::String(parameter_key.clone()),
                    );
                }
                xml::build_schedule_download(&cwmp_id, &ft, &url, sz, delay, &parameter_key)
            }
            "cancel_transfer" => {
                let key = payload["command_key"]
                    .as_str()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if key.is_empty() {
                    let _ = state.db.finish_task(
                        &task.id,
                        "done",
                        "Skipped: CommandKey CancelTransfer kosong",
                    );
                    continue;
                }
                xml::build_cancel_transfer(&cwmp_id, &key)
            }
            _ => {
                let _ = state.db.finish_task(&task.id, "failed", "Unsupported task type");
                continue;
            }
        };

        let _ = state.db.update_task_payload(&task.id, &payload);
        if let Some(s) = state.sessions.lock().unwrap().get_mut(sid) {
            s.active_task_id = Some(task.id.clone());
            s.active_task_type = Some(task.task_type.clone());
            s.active_task_paths = task_paths;
            s.active_task_payload = Some(payload);
        }
        info!("CWMP Dispatch {} -> {}", task.task_type, sess.device_id);
        return soap_response(xml_req, sid).into_response();
    }

    state.sessions.lock().unwrap().remove(sid);
    StatusCode::NO_CONTENT.into_response()
}

fn cwmp_basic_auth_matches(headers: &HeaderMap, expected_user: &str, expected_pass: &str) -> bool {
    if expected_user.is_empty() && expected_pass.is_empty() {
        return false;
    }
    let Some(auth_header) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim())
    else {
        return false;
    };
    let Some(encoded) = auth_header
        .strip_prefix("Basic ")
        .or_else(|| auth_header.strip_prefix("basic "))
    else {
        return false;
    };
    let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded.trim()) else {
        return false;
    };
    let Ok(text) = String::from_utf8(decoded) else {
        return false;
    };
    let Some((user, pass)) = text.split_once(':') else {
        return false;
    };
    crate::util::constant_time_eq(user, expected_user)
        & crate::util::constant_time_eq(pass, expected_pass)
}


fn zaivnet_cr_url_valid(value: &str) -> bool {
    if value.chars().any(|c|
        c.is_control() || c.is_whitespace() || c == '\u{fffd}'
    ) {
        return false;
    }

    reqwest::Url::parse(value).map(|u| {
        matches!(u.scheme(), "http" | "https")
            && u.host_str().is_some()
    }).unwrap_or(false)
}

fn zaivnet_cr_url_target(peer: IpAddr, device_id: &str) -> bool {
    std::env::var("ZAIVNET_CWMP_UTF8_IP")
        .ok()
        .and_then(|v| v.parse::<IpAddr>().ok())
        == Some(peer)
    && std::env::var("ZAIVNET_CWMP_UTF8_DEVICE_ID")
        .ok().as_deref() == Some(device_id)
}

fn zaivnet_guard_cr_url(
    params: &mut HashMap<String, (String, String)>,
    previous: &str,
) {
    for path in [
        "InternetGatewayDevice.ManagementServer.ConnectionRequestURL",
        "Device.ManagementServer.ConnectionRequestURL",
    ] {
        let invalid = params.get(path)
            .map(|(v, _)| !zaivnet_cr_url_valid(v))
            .unwrap_or(false);

        if !invalid {
            continue;
        }

        if zaivnet_cr_url_valid(previous) {
            if let Some((value, _)) = params.get_mut(path) {
                *value = previous.to_owned();
            }
        } else {
            params.remove(path);
        }

        warn!("ZAIVNET F670: ignored invalid ConnectionRequestURL");
    }
}

pub async fn cwmp_handler(
    State(state): State<CwmpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let mut response = cwmp_handler_inner(
        State(state),
        ConnectInfo(peer),
        headers,
        body,
    ).await.into_response();

    let target_ip = std::env::var("ZAIVNET_CWMP_UTF8_IP")
        .ok()
        .and_then(|ip| ip.parse::<IpAddr>().ok());

    if target_ip == Some(peer.ip()) {
        if response.status() == StatusCode::NO_CONTENT {
            response.headers_mut().insert(
                header::CONNECTION,
                axum::http::HeaderValue::from_static("close"),
            );
            info!("ZAIVNET F670: closing terminal CWMP HTTP session");
        } else if response.status() == StatusCode::BAD_REQUEST {
            warn!("ZAIVNET F670: CWMP request rejected with HTTP 400");
        }
    }

    response
}

async fn cwmp_handler_inner(
    State(state): State<CwmpState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    state.cleanup_sessions();
    let peer_ip = peer.ip();
    const HOT_SETTING_KEYS: &[&str] = &[
        "cwmp_auth_enabled",
        "cwmp_auth_user",
        "cwmp_auth_pass",
        "cwmp_rate_limit_per_device_per_min",
        "auto_cr_sync_enabled",
        "cr_username",
        "cr_password",
        "periodic_inform_interval",
        "bulk_acs_url_enabled",
        "bulk_acs_url_auto",
        "bulk_acs_url",
        "bulk_acs_user",
        "bulk_acs_pass",
        "bulk_superuser_enabled",
        "bulk_superuser_auto",
        "bulk_superuser_user",
        "bulk_superuser_pass",
        "bulk_user_enabled",
        "bulk_user_auto",
        "bulk_user_user",
        "bulk_user_pass",
        "bulk_wan_user_enabled",
        "bulk_wan_user_auto",
        "bulk_wan_user_user",
        "bulk_wan_user_pass",
        "auto_ntp_enabled",
        "auto_ntp_server",
        "auto_refresh_enabled",
        "auto_refresh_modules",
        "provision_cooldown_seconds",
        "provision_dns_servers",
    ];
    let settings = state
        .db
        .get_settings(HOT_SETTING_KEYS)
        .unwrap_or_default();
    let cwmp_auth_enabled = settings
        .get("cwmp_auth_enabled")
        .map(|v| v == "true")
        .unwrap_or(false);
    if cwmp_auth_enabled {
        let user = settings.get("cwmp_auth_user").cloned().unwrap_or_default();
        let pass = settings.get("cwmp_auth_pass").cloned().unwrap_or_default();
        if !cwmp_basic_auth_matches(&headers, &user, &pass) {
            return (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Basic realm=\"TR-069 ACS\"")],
                "Unauthorized — CWMP authentication required",
            )
                .into_response();
        }
    }

    // ZAIVNET: F670 pre-parser XML sanitization v3.
    let target_ip = std::env::var("ZAIVNET_CWMP_UTF8_IP")
        .ok()
        .and_then(|ip| ip.parse::<IpAddr>().ok());

    let (body, recovered) = if target_ip == Some(peer_ip)
        && xml::f670_inform_candidate(body.as_ref())
    {
        match xml::recover_f670_inform_utf8(body.as_ref()) {
            Ok((clean, count)) => (
                clean,
                if count > 0 { Some(count) } else { None }
            ),
            Err(reason) => {
                warn!("ZAIVNET F670: XML sanitization rejected: {}", reason);
                return StatusCode::BAD_REQUEST.into_response();
            }
        }
    } else {
        match String::from_utf8(body.to_vec()) {
            Ok(text) => (text, None),
            Err(_) => {
                return (StatusCode::BAD_REQUEST, "Invalid CWMP UTF-8")
                    .into_response();
            }
        }
    };

    let msg = xml::parse_cwmp_xml(&body);

    if let Some(count) = recovered {
        let xml::CwmpMessage::Inform(ref inf) = msg else {
            warn!("ZAIVNET F670: sanitized XML is not a valid Inform");
            return StatusCode::BAD_REQUEST.into_response();
        };

        if !zaivnet_cr_url_target(peer_ip, &device_id_from_inform(inf)) {
            warn!("ZAIVNET F670: sanitized Inform identity mismatch");
            return StatusCode::BAD_REQUEST.into_response();
        }

        warn!(
            "ZAIVNET F670: recovered Inform XML v4; ignored {} corrupted parameters",
            count
        );
    }

    let allow_peer_fallback = !matches!(msg, xml::CwmpMessage::Inform(_));
    let mut existing_sid = resolve_session_sid(&state, &headers, peer_ip, allow_peer_fallback);
    let rate_key = cwmp_rate_key(
        &msg,
        &state,
        &headers,
        existing_sid.as_deref(),
        peer_ip,
    );
    if let Err(retry_after) = cwmp_rate_check(&settings, &rate_key) {
        let mut h = HeaderMap::new();
        if let Ok(v) = retry_after.to_string().parse() {
            h.insert(header::RETRY_AFTER, v);
        }
        return (
            StatusCode::TOO_MANY_REQUESTS,
            h,
            "Too many CWMP requests for this device/session — rate limit exceeded",
        )
            .into_response();
    }

    // Serialize requests for the same device. The device id is available from
    // Inform directly, or from the session for responses/polls.
    let lock_device_id = match &msg {
        xml::CwmpMessage::Inform(inf) => Some(device_id_from_inform(inf)),
        _ => existing_sid.as_ref().and_then(|sid| state.session_device(sid)),
    };
    let _device_guard = match lock_device_id {
        Some(id) => Some(state.lock_device(&id).await),
        None => None,
    };

    // Re-check after waiting on the per-device lock: another request may have
    // expired or replaced the session while we were waiting.
    existing_sid = existing_sid.filter(|sid| {
        state
            .sessions
            .lock()
            .ok()
            .map(|m| m.contains_key(sid))
            .unwrap_or(false)
    });
    if let Some(sid) = existing_sid.as_deref() {
        state.touch_session(sid);
    }

    let audit_device = match &msg {
        xml::CwmpMessage::Inform(inf) => Some(device_id_from_inform(inf)),
        _ => existing_sid
            .as_ref()
            .and_then(|sid| state.session_device(sid)),
    };
    let mut audit = audit_device
        .map(|did| CwmpAuditGuard::new(state.db.clone(), did, cwmp_message_label(&msg)));

    match msg {
        xml::CwmpMessage::Inform(mut inf) => {
            let oui = if inf.oui.is_empty() { "000000".to_string() } else { inf.oui.clone() };
            let pc = if inf.product_class.is_empty() { "ONU".to_string() } else { inf.product_class.clone() };
            let sn = if inf.serial_number.is_empty() { "UNKNOWN".to_string() } else { inf.serial_number.clone() };
            let device_id = device_id_from_inform(&inf);
            let existing_device = state.db.get_device(&device_id).ok().flatten();

            if zaivnet_cr_url_target(peer_ip, &device_id) {
                let previous = existing_device.as_ref()
                    .map(|d| d.connection_request_url.as_str())
                    .unwrap_or("");
                zaivnet_guard_cr_url(&mut inf.params, previous);
            }


            let has_tr181 = inf.params.keys().any(|k| k.starts_with("Device."))
                && !inf.params.keys().any(|k| k.starts_with("InternetGatewayDevice."));
            let has_tr098 = inf.params.keys().any(|k| k.starts_with("InternetGatewayDevice."));
            let data_model = if has_tr181 {
                "TR-181".to_string()
            } else if has_tr098 {
                "TR-098".to_string()
            } else {
                existing_device
                    .as_ref()
                    .map(|d| d.data_model.clone())
                    .filter(|m| !m.is_empty())
                    .unwrap_or_else(|| "TR-098".to_string())
            };

            let get_p = |suffixes: &[&str]| -> String {
                for s in suffixes {
                    if let Some((v, _)) = inf.params.get(*s) {
                        if !v.trim().is_empty() {
                            return v.trim().to_string();
                        }
                    }
                }
                String::new()
            };

            let model_name = {
                let m = get_p(&[
                    "InternetGatewayDevice.DeviceInfo.ModelName",
                    "Device.DeviceInfo.ModelName",
                ]);
                if m.is_empty() { pc.clone() } else { m }
            };
            let sw_ver = get_p(&[
                "InternetGatewayDevice.DeviceInfo.SoftwareVersion",
                "Device.DeviceInfo.SoftwareVersion",
            ]);
            let hw_ver = get_p(&[
                "InternetGatewayDevice.DeviceInfo.HardwareVersion",
                "Device.DeviceInfo.HardwareVersion",
            ]);
            let conn_url = get_p(&[
                "InternetGatewayDevice.ManagementServer.ConnectionRequestURL",
                "Device.ManagementServer.ConnectionRequestURL",
            ]);
            let conn_user = get_p(&[
                "InternetGatewayDevice.ManagementServer.ConnectionRequestUsername",
                "Device.ManagementServer.ConnectionRequestUsername",
            ]);
            let conn_pass_raw = get_p(&[
                "InternetGatewayDevice.ManagementServer.ConnectionRequestPassword",
                "Device.ManagementServer.ConnectionRequestPassword",
            ]);
            let conn_pass = if is_masked_or_empty(&conn_pass_raw) {
                String::new()
            } else {
                conn_pass_raw
            };

            // Merge existing params + inform params to compute normalized telemetry
            let mut merged: HashMap<String, String> = state
                .db
                .get_device_params_map(&device_id)
                .unwrap_or_default();
            for (k, (v, _)) in &inf.params {
                merged.insert(k.clone(), v.clone());
            }
            let tel = state
                .vendor
                .extract_telemetry(&oui, &inf.manufacturer, &model_name, &merged);
            let prev_active_devices = existing_device
                .as_ref()
                .map(|d| d.active_devices)
                .unwrap_or(0);
            let has_client_telemetry = merged.keys().any(|k| {
                k.contains("TotalAssociations")
                    || k.contains(".AssociatedDevice.")
                    || k.contains(".Hosts.Host.")
                    || k.contains("HostNumberOfEntries")
            });

            let ip_addr = conn_url
                .strip_prefix("http://")
                .or_else(|| conn_url.strip_prefix("https://"))
                .and_then(|s| s.split(':').next())
                .and_then(|s| s.split('/').next())
                .unwrap_or("")
                .to_string();

            let record = DeviceRecord {
                id: device_id.clone(),
                oui: oui.clone(),
                manufacturer: inf.manufacturer.clone(),
                product_class: pc.clone(),
                model_name: model_name.clone(),
                serial_number: sn.clone(),
                software_version: sw_ver,
                hardware_version: hw_ver,
                data_model: data_model.clone(),
                vendor_profile: tel.vendor_profile.clone(),
                connection_request_url: conn_url,
                connection_request_user: conn_user,
                connection_request_pass: conn_pass,
                ip_address: ip_addr,
                last_inform: String::new(),
                inform_events: inf.events.join(", "),
                tags: vec![],
                rx_power: tel.rx_power,
                tx_power: tel.tx_power,
                temperature: tel.temperature,
                pon_mode: tel.pon_mode,
                wlan_ssid: tel.wlan_ssid,
                wlan_password: tel.wlan_password,
                pppoe_username: tel.pppoe_username,
                pppoe_ip: tel.pppoe_ip,
                wan_mac: tel.wan_mac,
                vlan_id: tel.vlan_id,
                active_devices: if has_client_telemetry {
                    tel.active_devices
                } else {
                    prev_active_devices
                },
                uptime_seconds: tel.uptime_seconds,
            };

            let is_new = existing_device.is_none();
            if let Err(e) = state.db.upsert_device_inform(&record, &inf.params) {
                warn!("DB upsert_device_inform error: {}", e);
            }

            append_inform_event_history(&state.db, &device_id, &inf.events);
            let transfer_complete_event = inf
                .events
                .iter()
                .any(|ev| ev.to_ascii_uppercase().contains("TRANSFER COMPLETE"));
            if transfer_complete_event {
                if let Some(tid) = complete_latest_waiting_transfer(&state.db, &device_id) {
                    info!(
                        "CWMP Inform event 7 TRANSFER COMPLETE menyelesaikan task {} pada {}",
                        tid, device_id
                    );
                }
            } else if inf.events.iter().any(|ev| event_is_boot(ev)) {
                clear_wlan_unsupported_subtrees(&state.db, &device_id);
                if let Ok(n) = state
                    .db
                    .fail_waiting_transfers(&device_id, "CPE reboot sebelum TransferComplete diterima")
                {
                    if n > 0 {
                        info!(
                            "CWMP Inform reboot menandai {} transfer task gagal pada {}",
                            n, device_id
                        );
                    }
                }
            }

            // Evaluate matching Presets & native Provisions on Inform.
            let provision_outcome = provision::run_inform_presets(
                &state,
                &device_id,
                &record,
                &data_model,
                &inf,
                &merged,
                &settings,
            );

            // Auto-provision ConnectionRequest credentials & PeriodicInformInterval (configurable without scripts)
            let auto_cr_sync = settings.get("auto_cr_sync_enabled").map(|v| v != "false").unwrap_or(true);
            let cr_user = settings.get("cr_username").filter(|s| !s.is_empty()).cloned().unwrap_or_else(|| "acs".into());
            let cr_pass = settings.get("cr_password").filter(|s| !s.is_empty()).cloned().unwrap_or_else(|| "acs123".into());
            let inform_int = settings.get("periodic_inform_interval").filter(|s| !s.is_empty()).cloned().unwrap_or_else(|| "60".into());
            let prefix = if data_model == "TR-181" { "Device.ManagementServer" } else { "InternetGatewayDevice.ManagementServer" };

            let existing_dev = state.db.get_device(&device_id).ok().flatten();
            let cr_synced = existing_dev
                .as_ref()
                .map(|d| d.connection_request_user == cr_user && d.connection_request_pass == cr_pass)
                .unwrap_or(false);

            if !provision_outcome.inform_provision_handled && auto_cr_sync && !cr_synced {
                let _ = state.db.enqueue_task(
                    &device_id,
                    "set_params",
                    &serde_json::json!({
                        "cr_sync": true,
                        "params": [
                            { "name": format!("{}.ConnectionRequestUsername", prefix), "value": cr_user, "type": "xsd:string" },
                            { "name": format!("{}.ConnectionRequestPassword", prefix), "value": cr_pass, "type": "xsd:string" },
                            { "name": format!("{}.PeriodicInformEnable", prefix), "value": "true", "type": "xsd:boolean" },
                            { "name": format!("{}.PeriodicInformInterval", prefix), "value": inform_int, "type": "xsd:unsignedInt" }
                        ]
                    }),
                );
            }

            // Optional No-Script Auto-Provision: Migrate ACS URL on Inform
            let all_params = state.db.get_device_params_map(&device_id).unwrap_or_default();
            let is_boot = is_new || inf.events.iter().any(|ev| ev.contains("0 BOOTSTRAP") || ev.contains("1 BOOT"));
            if settings.get("bulk_acs_url_enabled").map(|v| v == "true").unwrap_or(false)
                && settings.get("bulk_acs_url_auto").map(|v| v == "true").unwrap_or(false)
            {
                let new_url = settings.get("bulk_acs_url").map(|s| s.trim()).unwrap_or("");
                if new_url.starts_with("http://") || new_url.starts_with("https://") {
                    let cur_url = all_params.get(&format!("{}.URL", prefix)).map(|s| s.trim()).unwrap_or("");
                    if cur_url != new_url {
                        let mut url_updates = vec![
                            serde_json::json!({ "name": format!("{}.URL", prefix), "value": new_url, "type": "xsd:string" }),
                        ];
                        if let Some(u) = settings.get("bulk_acs_user").map(|s| s.trim()).filter(|s| !s.is_empty()) {
                            url_updates.push(serde_json::json!({ "name": format!("{}.Username", prefix), "value": u, "type": "xsd:string" }));
                        }
                        if let Some(p) = settings.get("bulk_acs_pass").map(|s| s.trim()).filter(|s| !s.is_empty()) {
                            url_updates.push(serde_json::json!({ "name": format!("{}.Password", prefix), "value": p, "type": "xsd:string" }));
                        }
                        let _ = state.db.enqueue_task(&device_id, "set_params", &serde_json::json!({ "params": url_updates }));
                    }
                }
            }

            // Optional No-Script Auto-Provision: SuperUser Web GUI on new device / BOOTSTRAP / BOOT
            if is_boot
                && settings.get("bulk_superuser_enabled").map(|v| v == "true").unwrap_or(false)
                && settings.get("bulk_superuser_auto").map(|v| v == "true").unwrap_or(false)
            {
                let su_u = settings.get("bulk_superuser_user").map(|s| s.trim()).unwrap_or("");
                let su_p = settings.get("bulk_superuser_pass").map(|s| s.trim()).unwrap_or("");
                if !su_u.is_empty() || !su_p.is_empty() {
                    let su_updates = resolve_superuser_params(&tel.vendor_profile, &all_params, su_u, su_p);
                    let su_updates = filter_unchanged_provision_params(su_updates, &all_params);
                    if !su_updates.is_empty() {
                        let _ = state.db.enqueue_task(&device_id, "set_params", &serde_json::json!({ "params": su_updates }));
                    }
                }
            }

            // Optional No-Script Auto-Provision: Regular User Web GUI on new device / BOOTSTRAP / BOOT
            if is_boot
                && settings.get("bulk_user_enabled").map(|v| v == "true").unwrap_or(false)
                && settings.get("bulk_user_auto").map(|v| v == "true").unwrap_or(false)
            {
                let ru_u = settings.get("bulk_user_user").map(|s| s.trim()).unwrap_or("");
                let ru_p = settings.get("bulk_user_pass").map(|s| s.trim()).unwrap_or("");
                if !ru_u.is_empty() || !ru_p.is_empty() {
                    let ru_updates = resolve_regular_user_params(&tel.vendor_profile, &all_params, ru_u, ru_p);
                    let ru_updates = filter_unchanged_provision_params(ru_updates, &all_params);
                    if !ru_updates.is_empty() {
                        let _ = state.db.enqueue_task(&device_id, "set_params", &serde_json::json!({ "params": ru_updates }));
                    }
                }
            }

            // Optional No-Script Auto-Provision: WAN Remote User (Tenda) on new device / BOOTSTRAP / BOOT
            if is_boot
                && settings.get("bulk_wan_user_enabled").map(|v| v == "true").unwrap_or(false)
                && settings.get("bulk_wan_user_auto").map(|v| v == "true").unwrap_or(false)
            {
                let wu_u = settings.get("bulk_wan_user_user").map(|s| s.trim()).unwrap_or("");
                let wu_p = settings.get("bulk_wan_user_pass").map(|s| s.trim()).unwrap_or("");
                if !wu_u.is_empty() || !wu_p.is_empty() {
                    let wu_updates = resolve_wan_user_params(&tel.vendor_profile, &all_params, wu_u, wu_p);
                    let wu_updates = filter_unchanged_provision_params(wu_updates, &all_params);
                    if !wu_updates.is_empty() {
                        let _ = state.db.enqueue_task(&device_id, "set_params", &serde_json::json!({ "params": wu_updates }));
                    }
                }
            }

            // Optional No-Script Auto-Provision: NTP Server on new device / BOOTSTRAP / BOOT
            if is_boot && settings.get("auto_ntp_enabled").map(|v| v == "true").unwrap_or(false) {
                let ntp1 = settings.get("auto_ntp_server").map(|s| s.trim()).filter(|s| !s.is_empty()).unwrap_or("id.pool.ntp.org");
                let tp = if data_model == "TR-181" { "Device.Time" } else { "InternetGatewayDevice.Time" };
                let _ = state.db.enqueue_task(
                    &device_id,
                    "set_params",
                    &serde_json::json!({
                        "params": [
                            { "name": format!("{}.Enable", tp), "value": "true", "type": "xsd:boolean" },
                            { "name": format!("{}.NTPServer1", tp), "value": ntp1, "type": "xsd:string" }
                        ]
                    }),
                );
            }

            // TR-069 diagnostics complete: fetch the final diagnostics result right away.
            // Without this, the UI keeps the pre-completion GetParameterValues snapshot
            // (DiagnosticsState=Requested, counters still 0).
            let diagnostics_complete = inf
                .events
                .iter()
                .any(|ev| ev.to_ascii_uppercase().contains("DIAGNOSTICS COMPLETE"));
            if diagnostics_complete {
                let mut diag_path: Option<String> = None;
                if let Ok(tasks) = state.db.list_tasks(Some(&device_id)) {
                    for task in tasks {
                        if task.task_type != "set_params" {
                            continue;
                        }
                        let Ok(pl) = serde_json::from_str::<serde_json::Value>(&task.payload) else {
                            continue;
                        };
                        let Some(arr) = pl["params"].as_array() else {
                            continue;
                        };
                        for item in arr {
                            let Some(name) = item["name"].as_str() else { continue; };
                            let Some(value) = item["value"].as_str() else { continue; };
                            if name.ends_with(".DiagnosticsState")
                                && value.eq_ignore_ascii_case("Requested")
                            {
                                let prefix = name.trim_end_matches(".DiagnosticsState");
                                if !prefix.is_empty() {
                                    diag_path = Some(format!("{}.", prefix));
                                }
                                break;
                            }
                        }
                        if diag_path.is_some() {
                            break;
                        }
                    }
                }
                let path = diag_path.unwrap_or_else(|| {
                    if data_model == "TR-181" {
                        "Device.IP.Diagnostics.IPPing.".to_string()
                    } else {
                        "InternetGatewayDevice.IPPingDiagnostics.".to_string()
                    }
                });
                let pending = state.db.list_tasks(Some(&device_id)).unwrap_or_default();
                let already_pending = pending.iter().any(|t| {
                    t.status == "pending"
                        && t.task_type == "get_params"
                        && t.payload.contains(&path)
                });
                if !already_pending {
                    let _ = state.db.enqueue_task(
                        &device_id,
                        "get_params",
                        &serde_json::json!({ "paths": [path] }),
                    );
                }
            }

            // Auto-enqueue telemetry refresh based on user-configured modules:
            // - Full subtrees on new device / BOOTSTRAP / BOOT / missing RXPower
            // - Configurable telemetry modules (default: wan,wlan) on every Periodic Inform
            let auto_refresh_on = settings
                .get("auto_refresh_enabled")
                .map(|v| v != "false")
                .unwrap_or(true);
            let pending = state.db.list_tasks(Some(&device_id)).unwrap_or_default();
            let has_pending_get = pending.iter().any(|t| t.status == "pending" && t.task_type == "get_params");
            if !has_pending_get && auto_refresh_on {
                let full_refresh = is_new
                    || record.rx_power.is_none()
                    || inf.events.iter().any(|ev| ev.contains("0 BOOTSTRAP") || ev.contains("1 BOOT"));
                let subtrees = if full_refresh {
                    state.vendor.refresh_subtrees_for_device(
                        &data_model,
                        &record.model_name,
                        &record.software_version,
                    )
                } else {
                    let mods_csv = settings
                        .get("auto_refresh_modules")
                        .map(|s| s.as_str())
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or("wan,wlan");
                    let mods: Vec<&str> = mods_csv.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
                    let mut list = Vec::new();
                    if data_model == "TR-181" {
                        if mods.contains(&"wan") {
                            list.push("Device.Optical.".into());
                            list.push("Device.PPP.".into());
                            list.push("Device.IP.".into());
                        }
                        if mods.contains(&"wlan") { list.push("Device.WiFi.".into()); }
                        if mods.contains(&"lan") { list.push("Device.Ethernet.".into()); list.push("Device.DHCPv4.".into()); }
                        if mods.contains(&"hosts") { list.push("Device.Hosts.".into()); }
                        if mods.contains(&"device_info") { list.push("Device.DeviceInfo.".into()); }
                    } else {
                        if mods.contains(&"wan") {
                            list.push("InternetGatewayDevice.WANDevice.1.".into());

                            if let Some(path) = state.vendor.optical_subtree_for_device(
                                &data_model,
                                &record.model_name,
                                &record.software_version,
                            ) {
                                list.push(path.to_string());
                            }
                        }
                        if mods.contains(&"wlan") { list.push("InternetGatewayDevice.LANDevice.1.WLANConfiguration.".into()); }
                        if mods.contains(&"lan") {
                            list.push("InternetGatewayDevice.LANDevice.1.LANHostConfigManagement.".into());
                            list.push("InternetGatewayDevice.LANDevice.1.LANEthernetInterfaceConfig.".into());
                        }
                        if mods.contains(&"hosts") { list.push("InternetGatewayDevice.LANDevice.1.Hosts.".into()); }
                        if mods.contains(&"device_info") { list.push("InternetGatewayDevice.DeviceInfo.".into()); }
                        if mods.contains(&"user") {
                            list.push("InternetGatewayDevice.UserInterface.".into());
                            list.push("InternetGatewayDevice.X_TDTC_UserInterface.".into());
                        }
                    }
                    list
                };
                let unsupported = get_unsupported_subtrees(&state.db, &device_id);
                for subtree in subtrees {
                    let effective_paths: Vec<String> = if zaiv_wlan_pilot(&device_id)
                        && subtree.as_str() == WLAN_TR098_ROOT
                    {
                        vec![subtree]
                    } else if unsupported.contains(&subtree) {
                        // Fallback untuk ONT yang menolak parent WLANConfiguration.
                        if subtree == format!("{WLAN_TR098_ROOT}") {
                            wlan_fallback_paths(&unsupported)
                        } else {
                            Vec::new()
                        }
                    } else {
                        vec![subtree]
                    };
                    for effective in effective_paths {
                        let _ = state.db.enqueue_task(
                            &device_id,
                            "get_params",
                            &serde_json::json!({ "paths": [effective] }),
                        );
                    }
                }
            }

            let (sid, replaced_tasks) = {
                let mut sessions = state.sessions.lock().unwrap();
                let sid = existing_sid
                    .filter(|s| sessions.contains_key(s))
                    .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
                // Collect still-running tasks from the previous session for this
                // device. A fresh Inform (e.g. after CPE reboot/link flap) means
                // the old session is gone, so requeue its pending work immediately
                // instead of waiting for the timeout sweeper.
                let replaced_tasks: Vec<String> = sessions
                    .iter()
                    .filter(|(_, s)| s.device_id == device_id)
                    .filter_map(|(_, s)| s.active_task_id.clone())
                    .collect();
                // Enforce a single active CWMP session per device. A fresh
                // Inform without the previous cookie replaces the old session
                // instead of leaking it in the map.
                sessions.retain(|k, s| s.device_id != device_id || k == &sid);
                sessions.insert(
                    sid.clone(),
                    CwmpSession {
                        device_id: device_id.clone(),
                        active_task_id: None,
                        active_task_type: None,
                        active_task_paths: Vec::new(),
                        active_task_payload: None,
                        data_model,
                        vendor_profile: tel.vendor_profile,
                        last_seen: Instant::now(),
                        peer_ip: Some(peer_ip),
                    },
                );
                (sid, replaced_tasks)
            };
            for tid in replaced_tasks {
                let _ = state.db.retry_task(
                    &tid,
                    "CPE memulai sesi CWMP baru saat task masih aktif",
                );
            }

            info!("CWMP Inform from {} [{}] events={:?}", device_id, model_name, inf.events);
            if let Some(a) = audit.as_mut() {
                a.set_outcome(format!("events={}", inf.events.join(", ")));
            }
            soap_response(xml::build_inform_response(&inf.cwmp_id), &sid).into_response()
        }

        xml::CwmpMessage::Empty => {
            let Some(sid) = existing_sid else {
                return StatusCode::NO_CONTENT.into_response();
            };
            dispatch_next_or_close(&state, &sid)
        }

        xml::CwmpMessage::GetParameterValuesResponse { mut params, .. } => {
            if let Some(sid) = existing_sid.clone() {
                let sess_opt = state.sessions.lock().unwrap().get(&sid).cloned();
                if let Some(sess) = sess_opt {
                    if let Some(ref tid) = sess.active_task_id {
                        let _ = state.db.finish_task(
                            &tid,
                            "done",
                            &format!("Updated {} parameters", params.len()),
                        );
                    }
                    if let Ok(Some(mut dev)) = state.db.get_device(&sess.device_id) {
                        if zaivnet_cr_url_target(peer_ip, &sess.device_id) {
                            zaivnet_guard_cr_url(
                                &mut params,
                                &dev.connection_request_url,
                            );
                        }

                        let prune_prefixes: Vec<String> = sess
                            .active_task_paths
                            .iter()
                            .map(|p| p.trim().to_string())
                            .filter(|p| !p.is_empty() && p.ends_with('.'))
                            .collect();
                        let mut merged = state
                            .db
                            .get_device_params_map(&sess.device_id)
                            .unwrap_or_default();
                        if !prune_prefixes.is_empty() {
                            merged.retain(|k, _| {
                                !prune_prefixes.iter().any(|p| k.starts_with(p.as_str()))
                            });
                        }
                        for (k, (v, _)) in &params {
                            merged.insert(k.clone(), v.clone());
                        }
                        if let Some(sw) = merged
                            .get("InternetGatewayDevice.DeviceInfo.SoftwareVersion")
                            .or_else(|| merged.get("Device.DeviceInfo.SoftwareVersion"))
                        {
                            if !sw.is_empty() { dev.software_version = sw.clone(); }
                        }
                        if let Some(hw) = merged
                            .get("InternetGatewayDevice.DeviceInfo.HardwareVersion")
                            .or_else(|| merged.get("Device.DeviceInfo.HardwareVersion"))
                        {
                            if !hw.is_empty() { dev.hardware_version = hw.clone(); }
                        }
                        if let Some(u) = merged
                            .get("InternetGatewayDevice.ManagementServer.ConnectionRequestUsername")
                            .or_else(|| merged.get("Device.ManagementServer.ConnectionRequestUsername"))
                        {
                            if !u.is_empty() { dev.connection_request_user = u.clone(); }
                        }
                        if let Some(p) = merged
                            .get("InternetGatewayDevice.ManagementServer.ConnectionRequestPassword")
                            .or_else(|| merged.get("Device.ManagementServer.ConnectionRequestPassword"))
                        {
                            if !is_masked_or_empty(p) { dev.connection_request_pass = p.clone(); }
                        }
                        let tel = state.vendor.extract_telemetry(
                            &dev.oui,
                            &dev.manufacturer,
                            &dev.model_name,
                            &merged,
                        );
                        dev.rx_power = tel.rx_power.or(dev.rx_power);
                        dev.tx_power = tel.tx_power.or(dev.tx_power);
                        dev.temperature = tel.temperature.or(dev.temperature);
                        if !tel.pon_mode.is_empty() { dev.pon_mode = tel.pon_mode; }
                        if !tel.wlan_ssid.is_empty() { dev.wlan_ssid = tel.wlan_ssid; }
                        if !tel.wlan_password.is_empty() { dev.wlan_password = tel.wlan_password; }
                        if !tel.pppoe_username.is_empty() { dev.pppoe_username = tel.pppoe_username; }
                        if !tel.pppoe_ip.is_empty() { dev.pppoe_ip = tel.pppoe_ip; }
                        if !tel.wan_mac.is_empty() { dev.wan_mac = tel.wan_mac; }
                        if !tel.vlan_id.is_empty() { dev.vlan_id = tel.vlan_id; }
                        let refreshes_clients = sess.active_task_paths.iter().any(|p| {
                            p.contains("WLANConfiguration")
                                || p.contains(".Hosts.")
                                || p.starts_with("Device.WiFi.")
                                || p.starts_with("Device.Hosts.")
                        }) || params.keys().any(|k| {
                            k.contains("TotalAssociations")
                                || k.contains(".AssociatedDevice.")
                                || k.contains(".Hosts.Host.")
                                || k.contains("HostNumberOfEntries")
                        });
                        if refreshes_clients {
                            dev.active_devices = tel.active_devices;
                        }
                        if tel.uptime_seconds > 0 { dev.uptime_seconds = tel.uptime_seconds; }
                        if let Err(e) = state
                            .db
                            .upsert_device_inform_with_prune(&dev, &params, &prune_prefixes)
                        {
                            warn!(
                                "DB upsert after GetParameterValues error on {}: {}",
                                sess.device_id, e
                            );
                        }
                    }
                }
                return dispatch_next_or_close(&state, &sid);
            }
            StatusCode::NO_CONTENT.into_response()
        }

        xml::CwmpMessage::GetParameterNamesResponse { params, .. } => {
            if let Some(sid) = existing_sid {
                let sess_opt = state.sessions.lock().unwrap().get(&sid).cloned();
                if let Some(sess) = sess_opt {
                    let metadata: Vec<(String, bool)> = params
                        .iter()
                        .map(|p| (p.name.clone(), p.writable))
                        .collect();
                    let _ = state.db.upsert_device_param_metadata(&sess.device_id, &metadata);
                    if let Some(ref tid) = sess.active_task_id {
                        let writable = params.iter().filter(|p| p.writable).count();
                        let result = format!(
                            "{} parameter ditemukan ({} writable)",
                            params.len(),
                            writable
                        );
                        let _ = state.db.finish_task(&tid, "done", &result);
                    }
                }
                return dispatch_next_or_close(&state, &sid);
            }
            StatusCode::NO_CONTENT.into_response()
        }

        xml::CwmpMessage::GetParameterAttributesResponse { params, .. } => {
            if let Some(sid) = existing_sid {
                let sess_opt = state.sessions.lock().unwrap().get(&sid).cloned();
                if let Some(sess) = sess_opt {
                    save_parameter_attributes(&state.db, &sess.device_id, &params);
                    if let Some(ref tid) = sess.active_task_id {
                        let result = format!(
                            "Parameter attributes updated ({} parameter)",
                            params.len()
                        );
                        let _ = state.db.finish_task(&tid, "done", &result);
                    }
                }
                return dispatch_next_or_close(&state, &sid);
            }
            StatusCode::NO_CONTENT.into_response()
        }

        xml::CwmpMessage::SetParameterAttributesResponse { status, .. } => {
            if let Some(sid) = existing_sid {
                let sess_opt = state.sessions.lock().unwrap().get(&sid).cloned();
                if let Some(sess) = sess_opt {
                    if let Some(ref tid) = sess.active_task_id {
                        if status == 0 {
                            if let Some(arr) = sess
                                .active_task_payload
                                .as_ref()
                                .and_then(|pl| pl["attributes"].as_array())
                            {
                                let attrs: Vec<xml::ParameterAttribute> = arr
                                    .iter()
                                    .filter_map(|item| {
                                        let name =
                                            item["name"].as_str()?.trim().to_string();
                                        if name.is_empty() {
                                            return None;
                                        }
                                        Some(xml::ParameterAttribute {
                                            name,
                                            notification: item["notification"]
                                                .as_i64()
                                                .unwrap_or(0)
                                                as i32,
                                            notification_change: item["notification_change"]
                                                .as_bool()
                                                .unwrap_or(false),
                                            access_list: item["access_list"]
                                                .as_array()
                                                .map(|a| {
                                                    a.iter()
                                                        .filter_map(|v| {
                                                            v.as_str().map(|s| s.to_string())
                                                        })
                                                        .collect()
                                                })
                                                .unwrap_or_default(),
                                        })
                                    })
                                    .collect();
                                save_parameter_attributes(&state.db, &sess.device_id, &attrs);
                            }
                            let _ = state.db.finish_task(
                                &tid,
                                "done",
                                &format!("SetParameterAttributes applied (status={})", status),
                            );
                        } else {
                            let result =
                                format!("SetParameterAttributes gagal (status={})", status);
                            let _ = state.db.finish_task(&tid, "failed", &result);
                            let _ = state.db.record_fault(
                                &sess.device_id,
                                "cwmp",
                                &format!("SET_ATTRIBUTES_STATUS_{}", status),
                                &result,
                                &fault_detail_with_task_context("", &sess),
                            );
                        }
                    }
                }
                return dispatch_next_or_close(&state, &sid);
            }
            StatusCode::NO_CONTENT.into_response()
        }

        xml::CwmpMessage::GetRPCMethodsResponse { methods, .. } => {
            if let Some(sid) = existing_sid {
                let sess_opt = state.sessions.lock().unwrap().get(&sid).cloned();
                if let Some(sess) = sess_opt {
                    save_rpc_methods(&state.db, &sess.device_id, &methods);
                    if let Some(ref tid) = sess.active_task_id {
                        let _ = state.db.finish_task(
                            &tid,
                            "done",
                            &format!("{} RPC method didukung", methods.len()),
                        );
                    }
                }
                return dispatch_next_or_close(&state, &sid);
            }
            StatusCode::NO_CONTENT.into_response()
        }

        xml::CwmpMessage::ScheduleInformResponse { .. } => {
            if let Some(sid) = existing_sid {
                let sess_opt = state.sessions.lock().unwrap().get(&sid).cloned();
                if let Some(sess) = sess_opt {
                    if let Some(ref tid) = sess.active_task_id {
                        let delay = sess
                            .active_task_payload
                            .as_ref()
                            .and_then(|pl| pl["delay_seconds"].as_u64())
                            .unwrap_or(0);
                        let result = format!("ScheduleInform diterima (delay={}s)", delay);
                        let _ = state.db.finish_task(&tid, "done", &result);
                    }
                }
                return dispatch_next_or_close(&state, &sid);
            }
            StatusCode::NO_CONTENT.into_response()
        }

        xml::CwmpMessage::TransferComplete {
            cwmp_id,
            command_key,
            fault_code,
            fault_string,
        } => {
            let sid = existing_sid;
            if let Some(device_id) = sid.as_deref().and_then(|s| state.session_device(s)) {
                let failed = !fault_code.trim().is_empty() && fault_code.trim() != "0";
                if let Some(tid) =
                    find_download_task_by_command_key(&state.db, &device_id, &command_key)
                {
                    if failed {
                        let result = format!(
                            "TransferComplete gagal ({}): {}",
                            fault_code.trim(),
                            fault_string.trim()
                        );
                        let _ = state.db.record_task_result(&tid, "failed", &result);
                        let _ = state.db.record_fault(
                            &device_id,
                            "cwmp",
                            fault_code.trim(),
                            fault_string.trim(),
                            &format!("CommandKey={}", command_key),
                        );
                    } else {
                        let result = if command_key.trim().is_empty() {
                            "TransferComplete: transfer selesai".to_string()
                        } else {
                            format!(
                                "TransferComplete: transfer selesai (CommandKey={})",
                                command_key.trim()
                            )
                        };
                        let _ = state.db.record_task_result(&tid, "done", &result);
                    }
                } else {
                    warn!(
                        "TransferComplete dari {} tidak menemukan task download (CommandKey={})",
                        device_id,
                        command_key
                    );
                }
                if let Some(sid) = sid.as_deref() {
                    if let Ok(mut sessions) = state.sessions.lock() {
                        if let Some(sess) = sessions.get_mut(sid) {
                            if sess.active_task_type.as_deref() == Some("download") {
                                sess.active_task_id = None;
                                sess.active_task_type = None;
                                sess.active_task_paths.clear();
                                sess.active_task_payload = None;
                            }
                            sess.last_seen = Instant::now();
                        }
                    }
                }
            }
            let resp = xml::build_transfer_complete_response(&cwmp_id);
            soap_response_opt(resp, sid.as_deref())
        }

        xml::CwmpMessage::SetParameterValuesResponse { status, .. } => {
            if let Some(sid) = existing_sid {
                let sess_opt = state.sessions.lock().unwrap().get(&sid).cloned();
                if let Some(sess) = sess_opt {
                    if status != 0 {
                        if let Some(ref tid) = sess.active_task_id {
                            let result = format!("SetParameterValues gagal (status={})", status);
                            let _ = state.db.finish_task(&tid, "failed", &result);
                            let _ = state.db.record_fault(
                                &sess.device_id,
                                "cwmp",
                                &format!("SPV_STATUS_{}", status),
                                &result,
                                &fault_detail_with_task_context("", &sess),
                            );
                        }
                        return dispatch_next_or_close(&state, &sid);
                    }
                    if let Some(ref tid) = sess.active_task_id {
                        let skipped: Vec<String> = sess
                            .active_task_payload
                            .as_ref()
                            .and_then(|pl| pl["skipped_params"].as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let result = if skipped.is_empty() {
                            format!("Applied (status={})", status)
                        } else {
                            format!(
                                "Applied (status={}) — {} parameter dilewati karena tidak didukung: {}",
                                status,
                                skipped.len(),
                                skipped.join(", ")
                            )
                        };
                        let _ = state.db.finish_task(&tid, "done", &result);
                        // If this task was a CR auth sync, persist applied CR username/password on device.
                        // Use the filtered session payload so parameters skipped due to learned
                        // unsupported names are never persisted as if the ONT accepted them.
                        if let Some(pl) = sess.active_task_payload.as_ref() {
                            if pl["cr_sync"].as_bool().unwrap_or(false) {
                                let mut applied_u = None;
                                let mut applied_p = None;
                                if let Some(arr) = pl["params"].as_array() {
                                    for item in arr {
                                        let n = item["name"].as_str().unwrap_or("");
                                        let v = item["value"].as_str().unwrap_or("");
                                        if n.ends_with(".ConnectionRequestUsername") {
                                            applied_u = Some(v.to_string());
                                        } else if n.ends_with(".ConnectionRequestPassword") {
                                            applied_p = Some(v.to_string());
                                        }
                                    }
                                }
                                match (applied_u, applied_p) {
                                    (Some(cr_u), Some(cr_p)) => {
                                        if let Ok(Some(mut dev)) = state.db.get_device(&sess.device_id) {
                                            dev.connection_request_user = cr_u;
                                            dev.connection_request_pass = cr_p;
                                            let _ = state.db.upsert_device_inform(&dev, &HashMap::new());
                                        }
                                    }
                                    _ => warn!(
                                        "CWMP skip CR credential persist on {}: username/password tidak lengkap",
                                        sess.device_id
                                    ),
                                }
                            }
                        }
                    }
                    // Immediately persist successfully applied params to DB & detect touched WLAN slots
                    let mut touched_wlan_prefixes: Vec<String> = Vec::new();
                    if let Some(ref pl) = sess.active_task_payload {
                        if let Some(arr) = pl["params"].as_array() {
                            let mut applied_map: HashMap<String, (String, String)> = HashMap::new();
                            for item in arr {
                                if let (Some(n), Some(v)) = (item["name"].as_str(), item["value"].as_str()) {
                                    let t = item["type"].as_str().unwrap_or("xsd:string").to_string();
                                    applied_map.insert(n.to_string(), (v.to_string(), t));
                                    if let Some(idx_pos) = n.find("WLANConfiguration.") {
                                        let rest = &n[idx_pos + "WLANConfiguration.".len()..];
                                        if let Some(dot) = rest.find('.') {
                                            let slot_num = &rest[..dot];
                                            if slot_num.chars().all(|c| c.is_ascii_digit()) && !slot_num.is_empty() {
                                                let pref = format!("InternetGatewayDevice.LANDevice.1.WLANConfiguration.{}.", slot_num);
                                                if !touched_wlan_prefixes.contains(&pref) {
                                                    touched_wlan_prefixes.push(pref);
                                                }
                                            }
                                        }
                                    } else if sess.data_model == "TR-181" && n.starts_with("Device.WiFi.") {
                                        let pref = "Device.WiFi.".to_string();
                                        if !touched_wlan_prefixes.contains(&pref) {
                                            touched_wlan_prefixes.push(pref);
                                        }
                                    }
                                }
                            }
                            if !applied_map.is_empty() {
                                if let Ok(Some(dev)) = state.db.get_device(&sess.device_id) {
                                    let _ = state.db.upsert_device_inform(&dev, &applied_map);
                                }
                            }
                        }
                    }
                    // after_set tasks (mis. X_ZTE-COM_PortBinding AddObject) harus
                    // selesai lebih dulu, baru refresh WAN/WLAN dijalankan supaya
                    // hasil binding sudah terlihat pada refresh pertama.
                    let mut after_items: Vec<serde_json::Value> = sess
                        .active_task_payload
                        .as_ref()
                        .and_then(|pl| pl.get("after_set"))
                        .and_then(|v| v.as_array())
                        .cloned()
                        .unwrap_or_default();
                    let task_refresh_paths = sess
                        .active_task_payload
                        .as_ref()
                        .map(collect_refresh_paths)
                        .unwrap_or_default();
                    if !after_items.is_empty() {
                        if let Some(last) = after_items.last_mut() {
                            let mut holder = serde_json::json!({ "after_set": [last.clone()] });
                            merge_refresh_paths_into_after_set(&mut holder, &task_refresh_paths);
                            if let Some(merged) = holder["after_set"].as_array().and_then(|a| a.first()) {
                                *last = merged.clone();
                            }
                        }
                        for obj in &after_items {
                            let _ = state.db.enqueue_task(&sess.device_id, "add_object", obj);
                        }
                    } else {
                        // Immediately refresh touched WLAN slot(s) & WAN in the SAME session so UI updates right away!
                        let pending = state.db.list_tasks(Some(&sess.device_id)).unwrap_or_default();
                        let has_get = pending.iter().any(|t| t.status == "pending" && t.task_type == "get_params");
                        let mut refresh_paths: Vec<String> = Vec::new();
                        if !has_get {
                            let default_wifi = if sess.data_model == "TR-181" {
                                "Device.WiFi.".to_string()
                            } else {
                                "InternetGatewayDevice.LANDevice.1.WLANConfiguration.1.".to_string()
                            };
                            if touched_wlan_prefixes.is_empty() {
                                touched_wlan_prefixes.push(default_wifi);
                            }
                            for wp in touched_wlan_prefixes {
                                if !refresh_paths.contains(&wp) {
                                    refresh_paths.push(wp);
                                }
                            }
                            let wan_refresh = if sess.data_model == "TR-181" {
                                vec!["Device.PPP.".to_string(), "Device.IP.".to_string()]
                            } else {
                                vec!["InternetGatewayDevice.WANDevice.1.".to_string()]
                            };
                            for rp in wan_refresh {
                                if !refresh_paths.contains(&rp) {
                                    refresh_paths.push(rp);
                                }
                            }
                        }
                        for rp in task_refresh_paths {
                            if !refresh_paths.contains(&rp) {
                                refresh_paths.push(rp);
                            }
                        }
                        for rp in refresh_paths {
                            let _ = state.db.enqueue_task(
                                &sess.device_id,
                                "get_params",
                                &serde_json::json!({ "paths": [rp] }),
                            );
                        }
                    }
                }
                return dispatch_next_or_close(&state, &sid);
            }
            StatusCode::NO_CONTENT.into_response()
        }

        xml::CwmpMessage::DeleteObjectResponse { status, .. } => {
            if let Some(sid) = existing_sid {
                let sess_opt = state.sessions.lock().unwrap().get(&sid).cloned();
                if let Some(sess) = sess_opt {
                    if let Some(ref tid) = sess.active_task_id {
                        if status == 0 {
                            let _ = state.db.finish_task(&tid, "done", &format!("Object deleted (status={})", status));
                        } else {
                            let result = format!("DeleteObject gagal (status={})", status);
                            let _ = state.db.finish_task(&tid, "failed", &result);
                            let _ = state.db.record_fault(
                                &sess.device_id,
                                "cwmp",
                                &format!("SPV_STATUS_{}", status),
                                &result,
                                &fault_detail_with_task_context("", &sess),
                            );
                        }
                    }
                    if status == 0 {
                        if let Some(ref payload) = sess.active_task_payload {
                            if let Some(raw_obj) = payload["object_name"].as_str() {
                                let mut obj = raw_obj.trim().to_string();
                                if !obj.ends_with('.') {
                                    obj.push('.');
                                }
                                // Remove stale cached parameters under the deleted object immediately.
                                let _ = state.db.delete_device_params_prefix(&sess.device_id, &obj);
                                // Refresh the parent object so the UI reflects current instances right away.
                                let trimmed = obj.trim_end_matches('.');
                                let refresh_path = match trimmed.rfind('.') {
                                    Some(pos) => format!("{}.", &trimmed[..pos]),
                                    None => "InternetGatewayDevice.WANDevice.1.".to_string(),
                                };
                                let refresh_path = if refresh_path.is_empty() {
                                    "InternetGatewayDevice.WANDevice.1.".to_string()
                                } else {
                                    refresh_path
                                };
                                let _ = state.db.enqueue_task(
                                    &sess.device_id,
                                    "get_params",
                                    &serde_json::json!({ "paths": [refresh_path] }),
                                );
                            }
                        }
                    }
                }
                return dispatch_next_or_close(&state, &sid);
            }
            StatusCode::NO_CONTENT.into_response()
        }

        xml::CwmpMessage::DownloadResponse { status, .. } => {
            if let Some(sid) = existing_sid {
                let sess_opt = state.sessions.lock().unwrap().get(&sid).cloned();
                if let Some(sess) = sess_opt {
                    if let Some(ref tid) = sess.active_task_id {
                        if status == 0 {
                            let cmd = sess
                                .active_task_payload
                                .as_ref()
                                .and_then(|pl| pl["command_key"].as_str())
                                .unwrap_or("");
                            let result = if cmd.is_empty() {
                                "Download accepted (status=0) — menunggu TransferComplete".to_string()
                            } else {
                                format!(
                                    "Download accepted (status=0, CommandKey={}) — menunggu TransferComplete",
                                    cmd
                                )
                            };
                            let _ = state.db.record_task_result(
                                &tid,
                                "waiting_transfer",
                                &result,
                            );
                        } else {
                            let result = format!("Download ditolak CPE (status={})", status);
                            let _ = state.db.finish_task(&tid, "failed", &result);
                            let _ = state.db.record_fault(
                                &sess.device_id,
                                "cwmp",
                                &format!("DOWNLOAD_STATUS_{}", status),
                                &result,
                                &fault_detail_with_task_context("", &sess),
                            );
                        }
                    }
                }
                return dispatch_next_or_close(&state, &sid);
            }
            StatusCode::NO_CONTENT.into_response()
        }

        xml::CwmpMessage::ScheduleDownloadResponse { .. } => {
            if let Some(sid) = existing_sid {
                let sess_opt = state.sessions.lock().unwrap().get(&sid).cloned();
                if let Some(sess) = sess_opt {
                    if let Some(ref tid) = sess.active_task_id {
                        let pl = sess.active_task_payload.as_ref();
                        let cmd = pl.and_then(|p| p["command_key"].as_str()).unwrap_or("");
                        let delay = pl.and_then(|p| p["delay_seconds"].as_u64()).unwrap_or(0);
                        let result = if cmd.is_empty() {
                            format!(
                                "ScheduleDownload accepted (delay={}s) — menunggu TransferComplete",
                                delay
                            )
                        } else {
                            format!(
                                "ScheduleDownload accepted (delay={}s, CommandKey={}) — menunggu TransferComplete",
                                delay, cmd
                            )
                        };
                        let _ = state.db.record_task_result(
                            &tid,
                            "waiting_transfer",
                            &result,
                        );
                    }
                }
                return dispatch_next_or_close(&state, &sid);
            }
            StatusCode::NO_CONTENT.into_response()
        }

        xml::CwmpMessage::CancelTransferResponse { status, .. } => {
            if let Some(sid) = existing_sid {
                let sess_opt = state.sessions.lock().unwrap().get(&sid).cloned();
                if let Some(sess) = sess_opt {
                    if let Some(ref tid) = sess.active_task_id {
                        if status == 0 {
                            let _ = state.db.finish_task(
                                &tid,
                                "done",
                                "CancelTransfer accepted (status=0)",
                            );
                            if let Some(cmd) = sess
                                .active_task_payload
                                .as_ref()
                                .and_then(|p| p["command_key"].as_str())
                                .map(|s| s.to_string())
                                .filter(|s| !s.trim().is_empty())
                            {
                                if let Some(dl_tid) = find_download_task_by_command_key(
                                    &state.db,
                                    &sess.device_id,
                                    &cmd,
                                ) {
                                    let _ = state.db.record_task_result(
                                        &dl_tid,
                                        "failed",
                                        &format!(
                                            "CancelTransfer: transfer dibatalkan oleh ACS (CommandKey={})",
                                            cmd
                                        ),
                                    );
                                }
                            }
                        } else {
                            let result =
                                format!("CancelTransfer gagal (status={})", status);
                            let _ = state.db.finish_task(&tid, "failed", &result);
                            let _ = state.db.record_fault(
                                &sess.device_id,
                                "cwmp",
                                &format!("CANCEL_TRANSFER_STATUS_{}", status),
                                &result,
                                &fault_detail_with_task_context("", &sess),
                            );
                        }
                    }
                }
                return dispatch_next_or_close(&state, &sid);
            }
            StatusCode::NO_CONTENT.into_response()
        }

        xml::CwmpMessage::AddObjectResponse { instance_number, status, .. } => {
            if let Some(sid) = existing_sid {
                let sess_opt = state.sessions.lock().unwrap().get(&sid).cloned();
                if let Some(sess) = sess_opt {
                    let succeeded = status == 0 && instance_number > 0;
                    if let Some(ref tid) = sess.active_task_id {
                        if succeeded {
                            let _ = state.db.finish_task(
                                &tid,
                                "done",
                                &format!("Object created: instance={} (status={})", instance_number, status),
                            );
                        } else {
                            let result = format!(
                                "AddObject gagal: instance={} (status={})",
                                instance_number, status
                            );
                            let _ = state.db.finish_task(&tid, "failed", &result);
                            let _ = state.db.record_fault(
                                &sess.device_id,
                                "cwmp",
                                &format!("ADD_OBJECT_STATUS_{}", status),
                                &result,
                                &fault_detail_with_task_context("", &sess),
                            );
                        }
                    }
                    if !succeeded {
                        // Jika after_set/add_object gagal, tetap refresh path yang
                        // diminta agar UI tidak menampilkan data basi selamanya.
                        if let Some(ref pl) = sess.active_task_payload {
                            for rp in collect_refresh_paths(pl) {
                                let _ = state.db.enqueue_task(
                                    &sess.device_id,
                                    "get_params",
                                    &serde_json::json!({ "paths": [rp] }),
                                );
                            }
                        }
                    }
                    // Chained WAN creation: WANConnectionDevice.{WCD} -> WANIP/PPPConnection.{SLOT} -> SetParameterValues -> Refresh
                    if succeeded {
                    if let Some(payload) = sess.active_task_payload {
                        let inst_str = instance_number.to_string();
                        if let Some(child_type) = payload["next_add_child"].as_str() {
                            let parent = payload["object_name"]
                                .as_str()
                                .unwrap_or("InternetGatewayDevice.WANDevice.1.WANConnectionDevice.")
                                .trim_end_matches('.');
                            let child_raw = format!(
                                "{}.{}.{}.",
                                parent, instance_number, child_type
                            );
                            let child_obj =
                                paths::resolve_path_for_model(&sess.data_model, &child_raw);
                            let mut next_pl = serde_json::json!({ "object_name": child_obj });
                            if let Some(arr) = payload["next_set_params"].as_array() {
                                let resolved: Vec<serde_json::Value> = arr
                                    .iter()
                                    .map(|item| {
                                        let raw = item["name"]
                                            .as_str()
                                            .unwrap_or("")
                                            .replace("{WCD}", &inst_str);
                                        let n = paths::resolve_path_for_model(
                                            &sess.data_model,
                                            &raw,
                                        );
                                        let v = item["value"].as_str().unwrap_or("").replace("{WCD}", &inst_str);
                                        let t = item["type"].as_str().unwrap_or("xsd:string");
                                        serde_json::json!({ "name": n, "value": v, "type": t })
                                    })
                                    .collect();
                                next_pl["next_set_params"] = serde_json::Value::Array(resolved);
                            }
                            if let Some(mut after) = payload.get("after_set").cloned() {
                                replace_json_placeholders(&mut after, "{WCD}", &inst_str);
                                next_pl["after_set"] = after;
                            }
                            let _ = state.db.enqueue_task(&sess.device_id, "add_object", &next_pl);
                        } else if let Some(arr) = payload["next_set_params"].as_array() {
                            let resolved: Vec<serde_json::Value> = arr
                                .iter()
                                .map(|item| {
                                    let raw = item["name"]
                                        .as_str()
                                        .unwrap_or("")
                                        .replace("{SLOT}", &inst_str)
                                        .replace("{NEW_INSTANCE}", &inst_str);
                                    let n = paths::resolve_path_for_model(
                                        &sess.data_model,
                                        &raw,
                                    );
                                    let v = item["value"].as_str().unwrap_or("")
                                        .replace("{SLOT}", &inst_str)
                                        .replace("{NEW_INSTANCE}", &inst_str);
                                    let t = item["type"].as_str().unwrap_or("xsd:string");
                                    serde_json::json!({ "name": n, "value": v, "type": t })
                                })
                                .collect();
                            let raw_refresh = payload["refresh_path"]
                                .as_str()
                                .unwrap_or("InternetGatewayDevice.WANDevice.1.");
                            let mut refresh_paths: Vec<String> = collect_refresh_paths(&payload)
                                .into_iter()
                                .map(|p| paths::resolve_path_for_model(&sess.data_model, &p))
                                .collect();
                            if refresh_paths.is_empty() {
                                refresh_paths.push(paths::resolve_path_for_model(
                                    &sess.data_model,
                                    raw_refresh,
                                ));
                            }
                            if !resolved.is_empty() {
                                let mut set_payload = serde_json::json!({ "params": resolved });
                                if let Some(mut after) = payload.get("after_set").cloned() {
                                    replace_json_placeholders(&mut after, "{SLOT}", &inst_str);
                                    set_payload["after_set"] = after;
                                    merge_refresh_paths_into_after_set(&mut set_payload, &refresh_paths);
                                } else {
                                    set_payload["refresh_paths"] =
                                        serde_json::Value::Array(
                                            refresh_paths.iter().cloned().map(serde_json::Value::String).collect()
                                        );
                                }
                                let _ = state.db.enqueue_task(
                                    &sess.device_id,
                                    "set_params",
                                    &set_payload,
                                );
                            } else {
                                for refresh_path in refresh_paths {
                                    let _ = state.db.enqueue_task(
                                        &sess.device_id,
                                        "get_params",
                                        &serde_json::json!({ "paths": [refresh_path] }),
                                    );
                                }
                            }
                        }
                    }
                    }
                }
                return dispatch_next_or_close(&state, &sid);
            }
            StatusCode::NO_CONTENT.into_response()
        }

        xml::CwmpMessage::RebootResponse { .. } | xml::CwmpMessage::FactoryResetResponse { .. } => {
            if let Some(sid) = existing_sid {
                let sess_opt = state.sessions.lock().unwrap().get(&sid).cloned();
                if let Some(sess) = sess_opt {
                    if let Some(ref tid) = sess.active_task_id {
                        let _ = state.db.finish_task(&tid, "done", "Command accepted by CPE");
                    }
                }
                return dispatch_next_or_close(&state, &sid);
            }
            StatusCode::NO_CONTENT.into_response()
        }

        xml::CwmpMessage::Fault { code, message, .. } => {
            if let Some(a) = audit.as_mut() {
                a.set_outcome(format!("fault {}: {}", code.trim(), message.trim()));
            }
            if let Some(sid) = existing_sid {
                let sess_opt = state.sessions.lock().unwrap().get(&sid).cloned();
                if let Some(sess) = sess_opt {
                    let is_optional_get_9005 = code.trim() == "9005"
                        && sess.active_task_type.as_deref() == Some("get_params");
                    if is_optional_get_9005 {
                        if zaiv_wlan_pilot(&sess.device_id)
                            && sess.active_task_paths.len() > 1
                            && sess.active_task_paths.iter().all(|p|
                                p.starts_with(WLAN_TR098_ROOT) && !p.ends_with('.')
                            )
                        {
                            let batches = sess.active_task_paths.iter()
                                .map(|p| vec![p.clone()])
                                .collect();

                            let result = zaiv_queue_wlan_reads(
                                &state.db, &sess.device_id, batches
                            );

                            if let Some(ref tid) = sess.active_task_id {
                                match result {
                                    Ok(n) => {
                                        let _ = state.db.finish_task(
                                            tid, "done",
                                            &format!("WLAN fallback: {} individual reads queued", n),
                                        );
                                    }
                                    Err(e) => {
                                        let _ = state.db.finish_task(tid, "failed", &e);
                                    }
                                }
                            }
                            return dispatch_next_or_close(&state, &sid);
                        }

                        // ZaivNET V3: isolate ambiguous multi-path GPV faults
                        // before learning unsupported parameter paths.
                        if sess.active_task_paths.len() > 1 {
                            let mut queued = 0usize;
                            let mut errors = 0usize;

                            let Some(paths) =
                                zaiv_get_9005_isolation_paths(&sess.active_task_paths)
                            else {
                                if let Some(ref tid) = sess.active_task_id {
                                    let _ = state.db.finish_task(
                                        tid,
                                        "failed",
                                        "Fault 9005: batch exceeds safe isolation limit",
                                    );
                                }
                                return dispatch_next_or_close(&state, &sid);
                            };

                            for path in &paths {
                                match state.db.enqueue_task(
                                    &sess.device_id,
                                    "get_params",
                                    &serde_json::json!({
                                        "paths": [path]
                                    }),
                                ) {
                                    Ok(_) => queued += 1,
                                    Err(_) => errors += 1,
                                }
                            }

                            let result = format!(
                                "Fault 9005 isolation: {} individual reads queued, {} errors",
                                queued, errors
                            );

                            info!(
                                "CWMP {} on {}",
                                result, sess.device_id
                            );

                            if let Some(ref tid) = sess.active_task_id {
                                let _ = state.db.finish_task(
                                    tid,
                                    if errors == 0 { "done" } else { "failed" },
                                    &result,
                                );
                            }

                            // Never learn unsupported paths from an ambiguous
                            // multi-path fault. Individual reads will do that.
                            return dispatch_next_or_close(&state, &sid);
                        }

                        mark_unsupported_subtrees(&state.db, &sess.device_id, &sess.active_task_paths);
                        if let Some(ref tid) = sess.active_task_id {
                            let _ = state.db.finish_task(
                                &tid,
                                "done",
                                "Skipped: subtree opsional tidak didukung model ONT ini",
                            );
                        }
                        // Instant fallback dalam sesi CWMP yang sama jika parent WLANConfiguration. ditolak
                        let unsupported = get_unsupported_subtrees(&state.db, &sess.device_id);
                        let active_paths = &sess.active_task_paths;
                        if active_paths.iter().any(|p| p.as_str() == WLAN_TR098_ROOT) {
                            for fb in wlan_fallback_paths(&unsupported) {
                                let _ = state.db.enqueue_task(
                                    &sess.device_id,
                                    "get_params",
                                    &serde_json::json!({ "paths": [fb] }),
                                );
                            }
                        } else if active_paths.iter().any(|p| *p == format!("{WLAN_TR098_ROOT}1.")) {
                            let leaf_fallbacks = [
                                format!("{WLAN_TR098_ROOT}1.SSID"),
                                format!("{WLAN_TR098_ROOT}1.AssociatedDevice."),
                                format!("{WLAN_TR098_ROOT}1.TotalAssociations"),
                            ];
                            for fb in leaf_fallbacks {
                                if !unsupported.contains(&fb) {
                                    let _ = state.db.enqueue_task(
                                        &sess.device_id,
                                        "get_params",
                                        &serde_json::json!({ "paths": [fb] }),
                                    );
                                }
                            }
                        }
                        info!(
                            "CWMP skip unsupported subtree (9005) on {}: {:?}",
                            sess.device_id, sess.active_task_paths
                        );
                    } else {
                        // SetParameterValues can reject individual parameters with
                        // 9005 "Invalid parameter name" (sometimes without a parameter
                        // name), or report other per-parameter faults. Learn invalid
                        // names and isolate nameless 9005 by splitting tasks per parameter.
                        let param_faults = xml::parse_set_parameter_faults(&body);
                        let mut invalid_names: Vec<String> = param_faults
                            .iter()
                            .filter(|pf| {
                                let name = pf.name.trim();
                                !name.is_empty()
                                    && (pf.code.trim() == "9005" || name.ends_with('.'))
                            })
                            .map(|pf| pf.name.trim().to_string())
                            .collect();
                        invalid_names.sort();
                        invalid_names.dedup();
                        let mut non_writable_names: Vec<String> = param_faults
                            .iter()
                            .filter(|pf| {
                                let name = pf.name.trim();
                                !name.is_empty()
                                    && !name.ends_with('.')
                                    && pf.code.trim() == "9008"
                            })
                            .map(|pf| pf.name.trim().to_string())
                            .collect();
                        non_writable_names.sort();
                        non_writable_names.dedup();
                        let previously_unsupported =
                            get_unsupported_set_params(&state.db, &sess.device_id);
                        let non_writable_all_known = !non_writable_names.is_empty()
                            && non_writable_names
                                .iter()
                                .all(|name| set_param_is_unsupported(&previously_unsupported, name));
                        let other_faults: Vec<String> = param_faults
                            .iter()
                            .filter(|pf| {
                                let name = pf.name.trim();
                                !name.is_empty()
                                    && pf.code.trim() != "9005"
                                    && pf.code.trim() != "9008"
                                    && !name.ends_with('.')
                            })
                            .map(|pf| format!("{} ({})", pf.name.trim(), pf.code.trim()))
                            .collect();
                        // Any per-parameter fault (9005 invalid name, 9007 invalid value,
                        // 9008 non-writable, etc.) must not block the remaining parameters.
                        // Example: FiberHome may reject WebSuperUsername but still accept
                        // WebSuperPassword/Enable in a follow-up task.
                        let mut failed_names: Vec<String> = param_faults
                            .iter()
                            .map(|pf| pf.name.trim().to_string())
                            .filter(|name| !name.is_empty())
                            .collect();
                        failed_names.sort();
                        failed_names.dedup();
                        let active_is_set =
                            sess.active_task_type.as_deref() == Some("set_params");
                        let active_params: Vec<serde_json::Value> = if active_is_set {
                            sess.active_task_payload
                                .as_ref()
                                .and_then(|pl| pl["params"].as_array())
                                .cloned()
                                .unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        let has_nameless_9005 = param_faults.iter().any(|pf| {
                            pf.code.trim() == "9005" && pf.name.trim().is_empty()
                        }) || (code.trim() == "9005" && param_faults.is_empty());
                        let mut isolation_enqueued = 0usize;
                        let mut learned_single: Option<String> = None;

                        if !invalid_names.is_empty() {
                            mark_unsupported_set_params(
                                &state.db,
                                &sess.device_id,
                                &invalid_names,
                            );
                            info!(
                                "CWMP learn unsupported set params on {}: {:?}",
                                sess.device_id, invalid_names
                            );
                        } else if active_is_set && has_nameless_9005 && !active_params.is_empty()
                        {
                            if active_params.len() > 1 {
                                for item in &active_params {
                                    let payload = serde_json::json!({
                                        "params": [item],
                                        "max_attempts": 1,
                                        "isolated_from": sess.active_task_id,
                                    });
                                    if state
                                        .db
                                        .enqueue_task(&sess.device_id, "set_params", &payload)
                                        .is_ok()
                                    {
                                        isolation_enqueued += 1;
                                    }
                                }
                                info!(
                                    "CWMP isolate nameless 9005 on {} into {} set_params task(s)",
                                    sess.device_id, isolation_enqueued
                                );
                            } else if let Some(name) = active_params[0]["name"]
                                .as_str()
                                .map(str::trim)
                                .filter(|n| !n.is_empty())
                            {
                                mark_unsupported_set_params(
                                    &state.db,
                                    &sess.device_id,
                                    &[name.to_string()],
                                );
                                invalid_names.push(name.to_string());
                                learned_single = Some(name.to_string());
                                info!(
                                    "CWMP learn unsupported set param (isolated 9005) on {}: {}",
                                    sess.device_id, name
                                );
                            }
                        }

                        if !non_writable_names.is_empty() && !non_writable_all_known {
                            let new_names: Vec<String> = non_writable_names
                                .iter()
                                .filter(|name| {
                                    !set_param_is_unsupported(&previously_unsupported, name)
                                })
                                .cloned()
                                .collect();
                            mark_unsupported_set_params(
                                &state.db,
                                &sess.device_id,
                                &new_names,
                            );
                            info!(
                                "CWMP learn non-writable set params on {}: {:?}",
                                sess.device_id, new_names
                            );
                        }

                        let mut remaining: Vec<serde_json::Value> = Vec::new();
                        if active_is_set && !failed_names.is_empty() {
                            if let Some(ref pl) = sess.active_task_payload {
                                if let Some(arr) = pl["params"].as_array() {
                                    remaining = arr
                                        .iter()
                                        .filter(|item| {
                                            let name = item["name"].as_str().unwrap_or("");
                                            !failed_names.iter().any(|bad| {
                                                bad == name
                                                    || (bad.ends_with('.')
                                                        && name.starts_with(bad.as_str()))
                                            })
                                        })
                                        .cloned()
                                        .collect();
                                }
                            }
                        }
                        let retry_scheduled = !remaining.is_empty()
                            && remaining.len() < active_params.len()
                            && isolation_enqueued == 0;

                        let mut result = format!("{}: {}", code, message);
                        if !invalid_names.is_empty() {
                            result.push_str(&format!(
                                " (parameter tidak didukung: {})",
                                invalid_names.join(", ")
                            ));
                        }
                        if !non_writable_names.is_empty() {
                            result.push_str(&format!(
                                " (parameter non-writable: {})",
                                non_writable_names.join(", ")
                            ));
                        }
                        if !other_faults.is_empty() {
                            result.push_str(&format!(
                                " (parameter fault: {})",
                                other_faults.join(", ")
                            ));
                        }
                        if isolation_enqueued > 0 {
                            result.push_str(&format!(
                                " (diisolasi menjadi {} task per parameter)",
                                isolation_enqueued
                            ));
                        }
                        // Per-parameter 9005 / trailing-parent faults (and the nameless
                        // 9005 isolation path) are handled by learning the unsupported
                        // name(s) and retrying the remaining parameters. Do not keep
                        // recording them as device faults; otherwise every new ONT that
                        // rejects e.g. X_ZTE-COM_WebUserInfo. still pollutes the fault list
                        // even though the ACS recovers in the same session.
                        let handled_unsupported =
                            (!invalid_names.is_empty()
                                && other_faults.is_empty()
                                && non_writable_names.is_empty())
                                || isolation_enqueued > 0
                                || (non_writable_all_known
                                    && invalid_names.is_empty()
                                    && other_faults.is_empty());
                        if let Some(ref tid) = sess.active_task_id {
                            if isolation_enqueued > 0 || learned_single.is_some() || handled_unsupported {
                                let _ = state
                                    .db
                                    .finish_task(&tid, "done", &format!("Skipped: {}", result));
                            } else if invalid_names.is_empty()
                                && other_faults.is_empty()
                                && is_transient_fault(&code)
                            {
                                let _ = state.db.retry_task(&tid, &result);
                            } else {
                                let _ = state.db.finish_task(&tid, "failed", &result);
                            }
                        }
                        if handled_unsupported {
                            info!(
                                "CWMP handled set_params fault on {} without recording fault: {}",
                                sess.device_id, result
                            );
                        } else {
                            let fault_message = if let Some(ref name) = learned_single {
                                format!("{} [{}]", message, name)
                            } else {
                                message.clone()
                            };
                            let mut fault_context = task_fault_context(&sess);
                            if fault_context.is_none()
                                && (!param_faults.is_empty()
                                    || !invalid_names.is_empty()
                                    || !remaining.is_empty())
                            {
                                fault_context = Some(serde_json::json!({}));
                            }
                            if let Some(obj) =
                                fault_context.as_mut().and_then(|v| v.as_object_mut())
                            {
                                if !param_faults.is_empty() {
                                    let device_faults: Vec<serde_json::Value> = param_faults
                                        .iter()
                                        .map(|pf| {
                                            serde_json::json!({
                                                "name": pf.name,
                                                "code": pf.code,
                                                "message": pf.message,
                                            })
                                        })
                                        .collect();
                                    obj.insert(
                                        "device_faults".to_string(),
                                        serde_json::json!(device_faults),
                                    );
                                }
                                let mut learned_unsupported = invalid_names.clone();
                                learned_unsupported.extend(non_writable_names.iter().cloned());
                                learned_unsupported.sort();
                                learned_unsupported.dedup();
                                if !learned_unsupported.is_empty() {
                                    obj.insert(
                                        "learned_unsupported".to_string(),
                                        serde_json::json!(learned_unsupported),
                                    );
                                }
                                if !remaining.is_empty() {
                                    let names: Vec<&str> = remaining
                                        .iter()
                                        .filter_map(|item| item["name"].as_str())
                                        .collect();
                                    obj.insert(
                                        "remaining_params".to_string(),
                                        serde_json::json!(names),
                                    );
                                }
                                obj.insert(
                                    "retry_scheduled".to_string(),
                                    serde_json::json!(retry_scheduled),
                                );
                            }
                            let fault_detail = match fault_context.as_ref() {
                                Some(context) => append_fault_context(&body, context),
                                None => body.clone(),
                            };
                            let _ = state.db.record_fault(
                                &sess.device_id,
                                "cwmp",
                                &code,
                                &fault_message,
                                &fault_detail,
                            );
                        }

                        if retry_scheduled {
                            let mut retry = sess
                                .active_task_payload
                                .clone()
                                .unwrap_or_else(|| serde_json::json!({}));
                            if let Some(obj) = retry.as_object_mut() {
                                obj.insert(
                                    "params".to_string(),
                                    serde_json::Value::Array(remaining.clone()),
                                );
                                obj.remove("skipped_params");
                                obj.remove("isolated_from");
                                let has_cr_user = remaining.iter().any(|item| {
                                    item["name"]
                                        .as_str()
                                        .map(|n| n.ends_with(".ConnectionRequestUsername"))
                                        .unwrap_or(false)
                                });
                                let has_cr_pass = remaining.iter().any(|item| {
                                    item["name"]
                                        .as_str()
                                        .map(|n| n.ends_with(".ConnectionRequestPassword"))
                                        .unwrap_or(false)
                                });
                                if !(has_cr_user && has_cr_pass) {
                                    obj.remove("cr_sync");
                                }
                            }
                            let _ = state.db.enqueue_task(&sess.device_id, "set_params", &retry);
                            info!(
                                "CWMP retry set_params without learned unsupported params on {}",
                                sess.device_id
                            );
                        }
                    }
                }
                return dispatch_next_or_close(&state, &sid);
            }
            StatusCode::NO_CONTENT.into_response()
        }

        xml::CwmpMessage::Unknown { cwmp_id, method } => {
            if let Some(a) = audit.as_mut() {
                a.set_outcome(format!("unknown method {}", method));
            }
            warn!("Unknown CWMP method: {}", method);
            let fault = xml::build_soap_fault(
                &cwmp_id,
                "9000",
                &format!("Method {} not supported", method),
            );
            soap_response_opt(fault, existing_sid.as_deref())
        }

        xml::CwmpMessage::Malformed { cwmp_id } => {
            if let Some(a) = audit.as_mut() {
                a.set_outcome("malformed XML");
            }
            warn!("Malformed CWMP XML request");
            let fault = xml::build_soap_fault(&cwmp_id, "9003", "Invalid SOAP request");
            soap_response_opt(fault, None)
        }
    }
}

pub async fn serve_acs_file(
    State(state): State<CwmpState>,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> axum::response::Response {
    let Some(file_id) = files::verify_file_token(&state.db, &token) else {
        return (StatusCode::NOT_FOUND, "Invalid or expired firmware token").into_response();
    };
    let rec = match state.db.get_acs_file(&file_id) {
        Ok(Some(rec)) => rec,
        _ => return (StatusCode::NOT_FOUND, "Firmware file not found").into_response(),
    };
    let path = files::file_path(&rec.id);
    let meta = match tokio::fs::metadata(&path).await {
        Ok(meta) if meta.is_file() => meta,
        _ => return (StatusCode::NOT_FOUND, "Firmware file not found on disk").into_response(),
    };
    let size = meta.len();
    let range_header = headers.get(header::RANGE).and_then(|v| v.to_str().ok());
    let range = match files::parse_byte_range(range_header, size) {
        Ok(r) => r,
        Err(()) => {
            let mut h = HeaderMap::new();
            if let Ok(v) = format!("bytes */{}", size).parse() {
                h.insert(header::CONTENT_RANGE, v);
            }
            return (StatusCode::RANGE_NOT_SATISFIABLE, h, "").into_response();
        }
    };
    let (status, start, end, len) = match range {
        Some((start, end)) => (
            StatusCode::PARTIAL_CONTENT,
            start,
            end,
            end.saturating_sub(start) + 1,
        ),
        None if size == 0 => (StatusCode::OK, 0, 0, 0),
        None => (StatusCode::OK, 0, size - 1, size),
    };
    let mut file = match tokio::fs::File::open(&path).await {
        Ok(f) => f,
        Err(_) => return (StatusCode::NOT_FOUND, "Firmware file not readable").into_response(),
    };
    if len > 0 {
        if file.seek(SeekFrom::Start(start)).await.is_err() {
            return (StatusCode::INTERNAL_SERVER_ERROR, "Failed to read firmware file")
                .into_response();
        }
    }
    let stream = futures_util::stream::unfold(
        (file, len),
        |(mut file, remaining)| async move {
            if remaining == 0 {
                return None;
            }
            let chunk_size = remaining.min(64 * 1024) as usize;
            let mut buf = vec![0u8; chunk_size];
            match file.read(&mut buf).await {
                Ok(0) => None,
                Ok(n) => {
                    buf.truncate(n);
                    Some((
                        Ok::<Bytes, std::io::Error>(Bytes::from(buf)),
                        (file, remaining - n as u64),
                    ))
                }
                Err(e) => Some((Err(e), (file, 0))),
            }
        },
    );
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        header::CONTENT_TYPE,
        "application/octet-stream".parse().unwrap(),
    );
    response_headers.insert(
        header::CONTENT_LENGTH,
        len.to_string().parse().unwrap(),
    );
    response_headers.insert(header::ACCEPT_RANGES, "bytes".parse().unwrap());
    if status == StatusCode::PARTIAL_CONTENT {
        response_headers.insert(
            header::CONTENT_RANGE,
            format!("bytes {}-{}/{}", start, end, size)
                .parse()
                .unwrap(),
        );
    }
    (status, response_headers, Body::from_stream(stream)).into_response()
}

fn is_masked_or_empty(s: &str) -> bool {
    let t = s.trim();
    t.is_empty() || t.chars().all(|c| c == '*' || c == '•')
}

fn pick_www_auth(headers: &reqwest::header::HeaderMap) -> String {
    let mut all: Vec<String> = headers
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|s| s.to_string())
        .collect();
    if let Some(dig) = all.iter().find(|h| h.to_lowercase().contains("digest")) {
        return dig.clone();
    }
    all.pop().unwrap_or_default()
}

fn digest_hash(algo: &str, input: &str) -> String {
    if algo.to_uppercase().contains("SHA-256") || algo.to_uppercase().contains("SHA256") {
        let mut h = Sha256::new();
        h.update(input.as_bytes());
        h.finalize().iter().map(|b| format!("{:02x}", b)).collect()
    } else {
        format!("{:x}", md5::compute(input.as_bytes()))
    }
}

/// Trigger TR-069 Connection Request (Summon) supporting No-Auth, Basic Auth, and HTTP Digest Auth (MD5 / MD5-sess / SHA-256).
/// Handles Huawei Keep-Alive socket reuse, masked passwords, and anti-bruteforce nonce rotation.
/// Adds per-URL in-flight guard + cooldown to avoid hammering an ONT into lockout.
pub async fn summon_device(url: &str, username: &str, password: &str) -> Result<String, String> {
    let key = url.trim();
    if key.is_empty() {
        return Err("ConnectionRequestURL kosong pada perangkat ini".to_string());
    }
    let cooldown = summon_cooldown_secs();
    {
        let now = Instant::now();
        let mut gates = SUMMON_GATES
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let gate = gates.entry(key.to_string()).or_default();
        if gate.in_flight {
            return Err("Summon sedang berjalan untuk perangkat ini — tunggu hingga selesai".to_string());
        }
        if let Some(until) = gate.cooldown_until {
            if now < until {
                let secs = until.duration_since(now).as_secs().max(1);
                return Err(format!(
                    "ONU sedang cooldown Connection Request ({} detik tersisa) — hindari lockout",
                    secs
                ));
            }
            gate.cooldown_until = None;
        }
        gate.in_flight = true;
    }

    let result = summon_device_inner(key, username, password).await;

    let mut gates = SUMMON_GATES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if let Some(gate) = gates.get_mut(key) {
        gate.in_flight = false;
        gate.cooldown_until = if result.is_ok() || cooldown == 0 {
            None
        } else {
            Some(Instant::now() + Duration::from_secs(cooldown))
        };
    }
    result
}

async fn summon_device_inner(
    url: &str,
    username: &str,
    password: &str,
) -> Result<String, String> {
    let client = summon_http_client();

    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("Gagal konek ke ONU ({}): {}", url, e))?;

    if resp.status().is_success() {
        return Ok(format!("Summon OK (HTTP {})", resp.status().as_u16()));
    }

    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
        let mut www_auth = pick_www_auth(resp.headers());
        // CRITICAL for Huawei ONTs: consume body so reqwest reuses the SAME Keep-Alive TCP socket!
        let _ = resp.bytes().await;

        if www_auth.is_empty() {
            return Err("ONU sedang cooldown Connection Request (HTTP 401 tanpa WWW-Authenticate) — tunggu 30–60 detik lalu coba lagi".to_string());
        }

        let mut candidates: Vec<(String, String)> = Vec::new();
        let stored_pass_clean = if is_masked_or_empty(password) { "" } else { password };
        if !username.trim().is_empty() && !stored_pass_clean.is_empty() {
            candidates.push((username.trim().to_string(), stored_pass_clean.to_string()));
        }
        let (gu, gp) = get_global_cr_creds();
        if (!gu.is_empty() || !gp.is_empty())
            && !candidates.iter().any(|(cu, cp)| cu == &gu && cp == &gp)
        {
            candidates.push((gu, gp));
        }
        for (u, p) in [
            ("acs", "acs123"),
            ("admin", "admin123"),
            ("admin", "admin"),
            ("telecomadmin", "admintelecom"),
            ("admin", ""),
            ("user", "user"),
            ("acs", "acs"),
            ("", ""),
        ] {
            if !candidates.iter().any(|(cu, cp)| cu == u && cp == p) {
                candidates.push((u.to_string(), p.to_string()));
            }
        }

        let uri = reqwest::Url::parse(url)
            .map(|u| {
                let p = if u.path().is_empty() { "/" } else { u.path() };
                if let Some(q) = u.query() {
                    format!("{}?{}", p, q)
                } else {
                    p.to_string()
                }
            })
            .unwrap_or_else(|_| "/".to_string());

        let mut nc_counter: u32 = 1;
        for (u, p) in candidates {
            let is_digest = www_auth.to_lowercase().contains("digest");
            let resp2 = if is_digest {
                let realm = extract_digest_field(&www_auth, "realm").unwrap_or_default();
                let nonce = extract_digest_field(&www_auth, "nonce").unwrap_or_default();
                let qop = extract_digest_field(&www_auth, "qop");
                let opaque = extract_digest_field(&www_auth, "opaque");
                let algo_opt = extract_digest_field(&www_auth, "algorithm");
                let algo_name = algo_opt.as_deref().unwrap_or("MD5");
                let cnonce = "0a4f113b";
                let nc = format!("{:08x}", nc_counter);
                nc_counter += 1;

                let base_ha1 = digest_hash(algo_name, &format!("{}:{}:{}", u, realm, p));
                let ha1 = if algo_name.to_lowercase().contains("sess") {
                    digest_hash(algo_name, &format!("{}:{}:{}", base_ha1, nonce, cnonce))
                } else {
                    base_ha1
                };
                let ha2 = digest_hash(algo_name, &format!("GET:{}", uri));

                let mut auth_header = if let Some(ref q) = qop {
                    let qop_val = q
                        .split(',')
                        .map(|s| s.trim())
                        .find(|s| s.eq_ignore_ascii_case("auth"))
                        .unwrap_or_else(|| q.split(',').next().unwrap_or("auth").trim());
                    let response = digest_hash(
                        algo_name,
                        &format!("{}:{}:{}:{}:{}:{}", ha1, nonce, nc, cnonce, qop_val, ha2),
                    );
                    format!(
                        "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", cnonce=\"{}\", nc={}, qop={}, response=\"{}\"",
                        u, realm, nonce, uri, cnonce, nc, qop_val, response
                    )
                } else {
                    let response = digest_hash(algo_name, &format!("{}:{}:{}", ha1, nonce, ha2));
                    format!(
                        "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", response=\"{}\"",
                        u, realm, nonce, uri, response
                    )
                };
                if let Some(ref al) = algo_opt {
                    auth_header.push_str(&format!(", algorithm={}", al));
                }
                if let Some(op) = opaque {
                    auth_header.push_str(&format!(", opaque=\"{}\"", op));
                }
                client
                    .get(url)
                    .header(reqwest::header::AUTHORIZATION, auth_header)
                    .send()
                    .await
            } else {
                client.get(url).basic_auth(&u, Some(&p)).send().await
            };

            if let Ok(r2) = resp2 {
                let st = r2.status();
                if st.is_success() {
                    let _ = r2.bytes().await;
                    return Ok(format!("Summon OK (HTTP {}, user={})", st.as_u16(), u));
                }
                // Refresh nonce if ONU rotated it on 401; stop early if ONU entered lockout (no WWW-Authenticate)
                let next_auth = pick_www_auth(r2.headers());
                let _ = r2.bytes().await;
                if next_auth.is_empty() {
                    warn!("CWMP Summon 401 lockout (no WWW-Authenticate) on {}", url);
                    break;
                }
                www_auth = next_auth;
            }
        }
        warn!("CWMP Summon 401 rejected all candidates on {} (last www_auth={})", url, www_auth);
        return Err("ONU menolak auth Summon (HTTP 401) — isi Connection Request Username/Password asli ONT di Tab INFO (tanpa 'Push ke Modem' jika pakai password bawaan ONT)".to_string());
    }

    Err(format!("Summon gagal (HTTP {})", resp.status().as_u16()))
}

fn extract_digest_field(header: &str, key: &str) -> Option<String> {
    let low = header.to_ascii_lowercase();
    let key_low = key.to_ascii_lowercase();
    let bytes = low.as_bytes();
    let mut pos = 0usize;
    while pos < low.len() {
        let found = low[pos..].find(&key_low)?;
        let start = pos + found;
        // Require word boundary before key (start of string, whitespace, comma)
        let prev_ok = start == 0 || matches!(bytes[start - 1], b' ' | b'\t' | b',');
        let after_key = start + key_low.len();
        if prev_ok && after_key < low.len() {
            let mut eq = after_key;
            while eq < low.len() && matches!(bytes[eq], b' ' | b'\t') {
                eq += 1;
            }
            if eq < low.len() && bytes[eq] == b'=' {
                let mut val_start = eq + 1;
                while val_start < header.len() && matches!(header.as_bytes()[val_start], b' ' | b'\t') {
                    val_start += 1;
                }
                let rest = &header[val_start..];
                if let Some(stripped) = rest.strip_prefix('"') {
                    let end = stripped.find('"')?;
                    return Some(stripped[..end].to_string());
                } else {
                    let end = rest.find(',').unwrap_or(rest.len());
                    return Some(rest[..end].trim().to_string());
                }
            }
        }
        pos = after_key;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fault_context_masks_secrets_and_records_attempted_params() {
        let sess = CwmpSession {
            device_id: "dev-1".to_string(),
            active_task_id: Some("task-1".to_string()),
            active_task_type: Some("set_params".to_string()),
            active_task_paths: Vec::new(),
            active_task_payload: Some(serde_json::json!({
                "params": [
                    {
                        "name": "InternetGatewayDevice.X_TDTC_UserInterface.X_TDTC_WebUserInfo.AdminName",
                        "value": "admin",
                        "type": "xsd:string"
                    },
                    {
                        "name": "InternetGatewayDevice.X_TDTC_UserInterface.X_TDTC_WebUserInfo.AdminPassword",
                        "value": "DNA@2025",
                        "type": "xsd:string"
                    }
                ]
            })),
            data_model: "TR-098".to_string(),
            vendor_profile: "generic".to_string(),
            last_seen: Instant::now(),
            peer_ip: None,
        };

        let context = task_fault_context(&sess).expect("set_params context");
        let attempted = context["attempted_params"].as_array().unwrap();
        assert_eq!(attempted.len(), 2);
        assert_eq!(attempted[0]["value"], "admin");
        assert_eq!(attempted[1]["value"], "***");
        assert_eq!(context["task_id"], "task-1");

        let detail = append_fault_context("<SOAP-ENV:Envelope/>", &context);
        assert!(detail.starts_with("<SOAP-ENV:Envelope/>"));
        assert!(detail.contains("rust-acs-context"));
        assert!(!detail.contains("DNA@2025"));
    }

    #[test]
    fn unsupported_set_param_matches_learned_parent_prefix() {
        let unsupported = std::collections::HashSet::from([
            "InternetGatewayDevice.UserInterface.X_ZTE-COM_WebUserInfo.".to_string(),
            "InternetGatewayDevice.LANDevice.1.Hosts.Host.1.IPAddress".to_string(),
        ]);
        assert!(set_param_is_unsupported(
            &unsupported,
            "InternetGatewayDevice.UserInterface.X_ZTE-COM_WebUserInfo.UserName"
        ));
        assert!(set_param_is_unsupported(
            &unsupported,
            "InternetGatewayDevice.UserInterface.X_ZTE-COM_WebUserInfo.UserPassword"
        ));
        assert!(set_param_is_unsupported(
            &unsupported,
            "InternetGatewayDevice.LANDevice.1.Hosts.Host.1.IPAddress"
        ));
        assert!(!set_param_is_unsupported(
            &unsupported,
            "InternetGatewayDevice.UserInterface.X_ZTE-COM_WebUserInfoOther.UserName"
        ));
        assert!(!set_param_is_unsupported(
            &unsupported,
            "InternetGatewayDevice.ManagementServer.URL"
        ));
    }

    #[test]
    fn user_param_resolver_only_returns_cached_paths() {
        let zte_pmap = HashMap::from([
            (
                "InternetGatewayDevice.UserInterface.X_ZTE-COM_WebUserInfo.UserName".to_string(),
                "admin".to_string(),
            ),
            (
                "InternetGatewayDevice.UserInterface.X_ZTE-COM_WebUserInfo.UserPassword".to_string(),
                "secret".to_string(),
            ),
        ]);
        let regular = resolve_regular_user_params("zte", &zte_pmap, "user", "pass");
        assert_eq!(regular.len(), 2);
        assert_eq!(
            regular[0]["name"].as_str(),
            Some("InternetGatewayDevice.UserInterface.X_ZTE-COM_WebUserInfo.UserName")
        );
        assert!(!regular.iter().any(|v| v["name"]
            .as_str()
            .unwrap_or("")
            .contains("X_TDTC")));

        let empty: HashMap<String, String> = HashMap::new();
        assert!(resolve_regular_user_params("zte", &empty, "u", "p").is_empty());
        assert!(resolve_superuser_params("zte", &empty, "u", "p").is_empty());
        assert!(resolve_superuser_params("huawei", &empty, "u", "p").is_empty());

        let huawei_pmap = HashMap::from([(
            "InternetGatewayDevice.UserInterface.X_HW_WebUserInfo.2.UserName".to_string(),
            "admin".to_string(),
        )]);
        let super_params = resolve_superuser_params("huawei", &huawei_pmap, "root", "pw");
        assert_eq!(super_params.len(), 1);
        assert_eq!(
            super_params[0]["name"].as_str(),
            Some("InternetGatewayDevice.UserInterface.X_HW_WebUserInfo.2.UserName")
        );
    }

    #[test]
    fn fiberhome_user_resolver_reenables_admin_and_regular_accounts() {
        let pmap = HashMap::from([
            (
                "InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.Enable".to_string(),
                "false".to_string(),
            ),
            (
                "InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.UserEnable".to_string(),
                "false".to_string(),
            ),
            (
                "InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.WebSuperUsername"
                    .to_string(),
                "admin".to_string(),
            ),
            (
                "InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.WebSuperPassword"
                    .to_string(),
                "old".to_string(),
            ),
            (
                "InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.WebUsername"
                    .to_string(),
                "user".to_string(),
            ),
            (
                "InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.WebPassword"
                    .to_string(),
                "old".to_string(),
            ),
        ]);
        let super_params = resolve_superuser_params("fiberhome", &pmap, "superadmin", "newpass");
        assert_eq!(super_params.len(), 3);
        assert_eq!(
            super_params[0]["name"].as_str(),
            Some("InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.Enable")
        );
        assert_eq!(super_params[0]["value"].as_str(), Some("true"));
        assert_eq!(super_params[0]["type"].as_str(), Some("xsd:boolean"));
        assert_eq!(
            super_params[1]["name"].as_str(),
            Some("InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.WebSuperUsername")
        );
        assert_eq!(
            super_params[2]["name"].as_str(),
            Some("InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.WebSuperPassword")
        );

        let regular_params = resolve_regular_user_params("fiberhome", &pmap, "u2", "p2");
        assert_eq!(regular_params.len(), 3);
        assert_eq!(
            regular_params[0]["name"].as_str(),
            Some("InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.UserEnable")
        );
        assert_eq!(regular_params[0]["value"].as_str(), Some("true"));
        assert_eq!(
            regular_params[1]["name"].as_str(),
            Some("InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.WebUsername")
        );
        assert_eq!(
            regular_params[2]["name"].as_str(),
            Some("InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.WebPassword")
        );
    }

    #[test]
    fn provision_filter_skips_unchanged_f663_password_and_keeps_changes() {
        let current = HashMap::from([
            (
                "InternetGatewayDevice.DeviceInfo.X_CT-COM_TeleComAccount.Password".to_string(),
                "DNA@2025".to_string(),
            ),
            (
                "InternetGatewayDevice.UserInterface.X_ZTE-COM_WebUserInfo.UserName".to_string(),
                "user".to_string(),
            ),
            (
                "InternetGatewayDevice.UserInterface.X_ZTE-COM_WebUserInfo.UserPassword".to_string(),
                "******".to_string(),
            ),
            (
                "InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.Enable".to_string(),
                "1".to_string(),
            ),
        ]);
        let updates = vec![
            serde_json::json!({
                "name": "InternetGatewayDevice.DeviceInfo.X_CT-COM_TeleComAccount.Password",
                "value": "DNA@2025",
                "type": "xsd:string"
            }),
            serde_json::json!({
                "name": "InternetGatewayDevice.UserInterface.X_ZTE-COM_WebUserInfo.UserName",
                "value": "user",
                "type": "xsd:string"
            }),
            serde_json::json!({
                "name": "InternetGatewayDevice.UserInterface.X_ZTE-COM_WebUserInfo.UserPassword",
                "value": "user4321",
                "type": "xsd:string"
            }),
            serde_json::json!({
                "name": "InternetGatewayDevice.DeviceInfo.X_FH_Account.X_FH_WebUserInfo.Enable",
                "value": "true",
                "type": "xsd:boolean"
            }),
        ];
        let filtered = filter_unchanged_provision_params(updates, &current);
        assert_eq!(filtered.len(), 1);
        assert_eq!(
            filtered[0]["name"].as_str(),
            Some("InternetGatewayDevice.UserInterface.X_ZTE-COM_WebUserInfo.UserPassword")
        );
        assert_eq!(filtered[0]["value"].as_str(), Some("user4321"));
    }

    #[test]
    fn replaces_nested_placeholders_in_after_set_payload() {
        let mut value = serde_json::json!({
            "object_name": "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.{WCD}.WANPPPConnection.{SLOT}.",
            "next_set_params": [
                {
                    "name": "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.{WCD}.WANPPPConnection.{SLOT}.Enable",
                    "value": "{SLOT}",
                    "type": "xsd:boolean"
                }
            ],
            "after_set": [
                {
                    "object_name": "InternetGatewayDevice.X_ZTE-COM_PortBinding.",
                    "next_set_params": [
                        {
                            "name": "InternetGatewayDevice.X_ZTE-COM_PortBinding.{NEW_INSTANCE}.WANInterface",
                            "value": "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.{WCD}.WANPPPConnection.{SLOT}",
                            "type": "xsd:string"
                        }
                    ]
                }
            ]
        });
        replace_json_placeholders(&mut value, "{WCD}", "2");
        replace_json_placeholders(&mut value, "{SLOT}", "3");
        replace_json_placeholders(&mut value, "{NEW_INSTANCE}", "4");
        assert_eq!(
            value["object_name"].as_str(),
            Some("InternetGatewayDevice.WANDevice.1.WANConnectionDevice.2.WANPPPConnection.3.")
        );
        assert_eq!(value["next_set_params"][0]["value"].as_str(), Some("3"));
        assert_eq!(
            value["after_set"][0]["next_set_params"][0]["name"].as_str(),
            Some("InternetGatewayDevice.X_ZTE-COM_PortBinding.4.WANInterface")
        );
        assert_eq!(
            value["after_set"][0]["next_set_params"][0]["value"].as_str(),
            Some("InternetGatewayDevice.WANDevice.1.WANConnectionDevice.2.WANPPPConnection.3")
        );
    }

    #[test]
    fn merges_refresh_paths_into_last_after_set_task() {
        let mut payload = serde_json::json!({
            "after_set": [
                { "object_name": "InternetGatewayDevice.X_ZTE-COM_PortBinding." }
            ]
        });
        let paths = vec![
            "InternetGatewayDevice.WANDevice.1.".to_string(),
            "InternetGatewayDevice.X_ZTE-COM_PortBinding.".to_string(),
        ];
        merge_refresh_paths_into_after_set(&mut payload, &paths);
        assert_eq!(payload["after_set"][0]["refresh_paths"][0], paths[0]);
        assert_eq!(payload["after_set"][0]["refresh_paths"][1], paths[1]);
        // Duplicate merge must not grow the list.
        merge_refresh_paths_into_after_set(&mut payload, &paths);
        assert_eq!(payload["after_set"][0]["refresh_paths"].as_array().unwrap().len(), 2);
    }
}

#[cfg(test)]
mod zaivnet_cr_url_tests {
    use super::*;

    #[test]
    fn rejects_corrupted_connection_request_urls() {
        for value in ["", "abc", "\u{fffd}", "\0abc", "ftp://example.com"] {
            assert!(!zaivnet_cr_url_valid(value));
        }

        assert!(zaivnet_cr_url_valid("http://192.0.2.10:58000/test"));
        assert!(zaivnet_cr_url_valid("https://example.com/test"));
    }

    #[test]
    fn preserves_last_valid_connection_request_url() {
        let path = "InternetGatewayDevice.ManagementServer.ConnectionRequestURL";
        let previous = "http://192.0.2.10:58000/test";
        let mut params = HashMap::new();

        params.insert(path.to_string(), ("abc".into(), "xsd:string".into()));
        zaivnet_guard_cr_url(&mut params, previous);

        assert_eq!(params[path].0, previous);

        let new_url = "http://192.0.2.10:58000/new";
        params.insert(path.to_string(), (new_url.into(), "xsd:string".into()));
        zaivnet_guard_cr_url(&mut params, previous);

        assert_eq!(params[path].0, new_url);

        params.insert(path.to_string(), ("abc".into(), "xsd:string".into()));
        zaivnet_guard_cr_url(&mut params, "");

        assert!(!params.contains_key(path));
    }
}
