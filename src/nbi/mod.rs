use crate::cwmp;
use crate::db::{
    AcsFileRecord, Db, DeviceRecord, ParamPathFilter, PresetRecord, SqlValue,
};
use crate::vendor::VendorEngine;
use axum::{
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use base64::Engine as _;
use regex::RegexBuilder;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::{mpsc, Semaphore};
use tower_http::cors::CorsLayer;

#[derive(Clone)]
#[allow(dead_code)]
pub struct NbiState {
    pub db: Db,
    pub vendor: VendorEngine,
}

#[derive(Deserialize)]
#[allow(dead_code)]
pub struct NbiQuery {
    pub query: Option<String>,
    pub limit: Option<usize>,
    pub skip: Option<usize>,
    pub projection: Option<String>,
    pub connection_request: Option<String>,
}

/// GenieACS-Compatible NBI Router (Default Port 7557)
pub fn nbi_router(state: NbiState) -> Router {
    let max_upload_bytes: usize = std::env::var("ACS_FILE_MAX_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(|v: usize| v.clamp(1024 * 1024, 1024 * 1024 * 1024))
        .unwrap_or(128 * 1024 * 1024);
    Router::new()
        .route("/devices", get(nbi_list_devices))
        .route("/devices/", get(nbi_list_devices))
        .route("/devices/{id}", delete(nbi_delete_device))
        .route("/devices/{id}/tasks", post(nbi_create_task))
        .route(
            "/devices/{id}/zaiv-wan",
            post(nbi_add_nokia_wan)
        )
        .route("/devices/{id}/tags/{tag}", post(nbi_add_tag).delete(nbi_delete_tag))
        .route("/tasks", get(nbi_list_tasks))
        .route("/tasks/{id}", delete(nbi_delete_task))
        .route("/faults", get(nbi_list_faults))
        .route("/faults/{id}", delete(nbi_delete_fault))
        .route("/presets", get(nbi_list_presets))
        .route("/presets/{id}", put(nbi_put_preset).delete(nbi_delete_preset))
        .route("/provisions", get(nbi_list_provisions))
        .route("/provisions/{id}", put(nbi_put_provision).delete(nbi_delete_provision))
        .route("/virtual_parameters", get(nbi_list_vparams))
        .route("/virtual_parameters/{id}", put(nbi_put_vparam).delete(nbi_delete_vparam))
        .route("/files", get(nbi_list_files))
        .route("/files/{id}", get(nbi_get_file).put(nbi_put_file).delete(nbi_delete_file))
        .layer(DefaultBodyLimit::max(max_upload_bytes))
        .layer(middleware::from_fn_with_state(state.clone(), require_nbi_auth))
        .layer(CorsLayer::permissive())
        .with_state(state)
}

fn basic_auth_matches(headers: &HeaderMap, expected_user: &str, expected_pass: &str) -> bool {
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

async fn require_nbi_auth(
    State(st): State<NbiState>,
    req: Request,
    next: Next,
) -> impl IntoResponse {
    let settings = st
        .db
        .get_settings(&["nbi_auth_enabled", "nbi_auth_user", "nbi_auth_pass"])
        .unwrap_or_default();
    let enabled = settings
        .get("nbi_auth_enabled")
        .map(|v| v == "true")
        .unwrap_or(false);
    if enabled {
        let user = settings.get("nbi_auth_user").cloned().unwrap_or_default();
        let pass = settings.get("nbi_auth_pass").cloned().unwrap_or_default();
        if !basic_auth_matches(req.headers(), &user, &pass) {
            return (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Basic realm=\"TR-069 NBI\"")],
                Json(serde_json::json!({ "error": "Unauthorized — NBI authentication required" })),
            )
                .into_response();
        }
    }
    next.run(req).await
}

fn vp_leaf(v: Value) -> Value {
    serde_json::json!({ "_value": v, "_type": "xsd:string" })
}

fn find_param_from_slice(
    params: &[(String, String, String, bool)],
    contains: &str,
    suffix: &str,
) -> String {
    params
        .iter()
        .find(|(p, _, _, _)| p.contains(contains) && p.ends_with(suffix))
        .map(|(_, v, _, _)| v.trim().to_string())
        .unwrap_or_default()
}

fn find_param_from_map(map: &HashMap<String, String>, contains: &str, suffix: &str) -> String {
    map.iter()
        .find(|(p, _)| p.contains(contains) && p.ends_with(suffix))
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_default()
}

fn native_serial(serial: &str, pon_mode: &str) -> String {
    let s = serial.trim();
    if s.is_empty() {
        return String::new();
    }
    let is_hex = !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit());
    if !is_hex || s.to_ascii_lowercase().contains("40ee15") || pon_mode.to_ascii_uppercase().contains("EPON") {
        return s.to_string();
    }
    if s.len() <= 8 {
        return s.to_string();
    }
    let hex_part = &s[..8];
    let mut bytes = Vec::new();
    let mut ok = true;
    for i in (0..hex_part.len()).step_by(2) {
        match u8::from_str_radix(&hex_part[i..i + 2], 16) {
            Ok(b) => bytes.push(b),
            Err(_) => {
                ok = false;
                break;
            }
        }
    }
    if ok {
        match String::from_utf8(bytes) {
            Ok(text) => format!("{}{}", text, &s[8..]),
            Err(_) => s.to_string(),
        }
    } else {
        s.to_string()
    }
}

fn format_duration_dhms(seconds: i64) -> String {
    if seconds <= 0 {
        return "0d 00:00:00".to_string();
    }
    let days = seconds / 86400;
    let rem = seconds % 86400;
    let hours = rem / 3600;
    let mins = (rem % 3600) / 60;
    let secs = rem % 60;
    format!("{}d {:02}:{:02}:{:02}", days, hours, mins, secs)
}

fn put_vp(vp: &mut Map<String, Value>, name: &str, value: String) {
    if !value.is_empty() {
        vp.insert(name.to_string(), vp_leaf(Value::String(value)));
    }
}

fn build_virtual_params(
    d: &DeviceRecord,
    params: &[(String, String, String, bool)],
) -> Map<String, Value> {
    let mut vp = Map::new();
    if let Some(rx) = d.rx_power {
        vp.insert("RXPower".into(), vp_leaf(Value::String(format!("{:.2}", rx))));
        vp.insert("redaman".into(), vp_leaf(Value::String(format!("{:.2}", rx))));
    }
    if let Some(tx) = d.tx_power {
        vp.insert("TXPower".into(), vp_leaf(Value::String(format!("{:.2}", tx))));
    }
    if let Some(t) = d.temperature {
        vp.insert("temp".into(), vp_leaf(Value::String(format!("{:.1}", t))));
        vp.insert("gettemp".into(), vp_leaf(Value::String(format!("{:.1}", t))));
    }
    put_vp(&mut vp, "WlanSSID", d.wlan_ssid.clone());
    put_vp(&mut vp, "WlanPassword", d.wlan_password.clone());
    put_vp(&mut vp, "pppoeUsername", d.pppoe_username.clone());
    put_vp(&mut vp, "pppUsername", d.pppoe_username.clone());
    put_vp(&mut vp, "pppoeUsername2", d.pppoe_username.clone());
    put_vp(&mut vp, "pppoeIP", d.pppoe_ip.clone());
    put_vp(&mut vp, "pppIP", d.pppoe_ip.clone());
    put_vp(&mut vp, "WanIP", d.pppoe_ip.clone());
    put_vp(&mut vp, "VlanID", d.vlan_id.clone());
    put_vp(&mut vp, "vlan", d.vlan_id.clone());
    put_vp(&mut vp, "PonMode", d.pon_mode.clone());
    put_vp(&mut vp, "getponmode", d.pon_mode.clone());
    put_vp(&mut vp, "softwareVersion", d.software_version.clone());
    put_vp(&mut vp, "hardwareVersion", d.hardware_version.clone());
    vp.insert("activedevices".into(), vp_leaf(Value::Number(d.active_devices.into())));
    vp.insert("userconnected".into(), vp_leaf(Value::Number(d.active_devices.into())));
    vp.insert("uptimeDevice".into(), vp_leaf(Value::Number(d.uptime_seconds.into())));
    vp.insert("uptime".into(), vp_leaf(Value::Number(d.uptime_seconds.into())));
    put_vp(&mut vp, "MacAddress", d.wan_mac.clone());
    put_vp(&mut vp, "IPTR069", d.ip_address.clone());
    let pppoe_mac = {
        let value = find_param_from_slice(params, "WANPPPConnection.", ".MACAddress");
        if value.is_empty() { d.wan_mac.clone() } else { value }
    };
    put_vp(&mut vp, "pppoeMac", pppoe_mac.clone());
    let pon_mac = if d.manufacturer.eq_ignore_ascii_case("ZIONCOM") {
        pppoe_mac
    } else {
        let cu = find_param_from_slice(params, "DeviceInfo.X_CU_SerialNumber", "");
        if !cu.is_empty() {
            cu
        } else {
            let lan = find_param_from_slice(params, "LANHostConfigManagement.MACAddress", "");
            if lan.is_empty() { d.wan_mac.clone() } else { lan }
        }
    };
    put_vp(&mut vp, "PonMac", pon_mac);
    put_vp(&mut vp, "getSerialNumber", native_serial(&d.serial_number, &d.pon_mode));
    put_vp(&mut vp, "getdeviceuptime", format_duration_dhms(d.uptime_seconds));
    let ppp_uptime = {
        let value = find_param_from_slice(params, "WANPPPConnection.", ".Uptime");
        value
            .parse::<i64>()
            .ok()
            .filter(|v| *v > 0)
            .unwrap_or(d.uptime_seconds)
    };
    put_vp(&mut vp, "getpppuptime", format_duration_dhms(ppp_uptime));
    put_vp(&mut vp, "pppoePassword", find_param_from_slice(params, "WANPPPConnection.", ".Password"));
    vp
}

fn virtual_param_requires_params(name: &str) -> bool {
    matches!(name, "getpppuptime" | "PonMac" | "pppoeMac" | "pppoePassword")
}

#[derive(Clone, Default)]
struct NbiProjection {
    full: bool,
    last_inform: bool,
    tags: bool,
    device_id_all: bool,
    device_id_fields: Vec<String>,
    virtual_params_all: bool,
    virtual_params: Vec<String>,
    param_paths: Vec<String>,
}

impl NbiProjection {
    fn parse(raw: Option<&str>) -> Self {
        let Some(raw) = raw else {
            return Self {
                full: true,
                ..Self::default()
            };
        };
        let mut projection = Self::default();
        for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match item {
                "_id" => {}
                "_lastInform" => projection.last_inform = true,
                "_tags" => projection.tags = true,
                "_deviceId" => projection.device_id_all = true,
                path if path.starts_with("_deviceId.") => {
                    let field = &path["_deviceId.".len()..];
                    if matches!(
                        field,
                        "_Manufacturer" | "_OUI" | "_ProductClass" | "_SerialNumber"
                    ) && !projection.device_id_fields.iter().any(|f| f == field)
                    {
                        projection.device_id_fields.push(field.to_string());
                    }
                }
                "VirtualParameters" => projection.virtual_params_all = true,
                path if path.starts_with("VirtualParameters.") => {
                    let name = &path["VirtualParameters.".len()..];
                    if !name.is_empty()
                        && !projection.virtual_params.iter().any(|n| n == name)
                    {
                        projection.virtual_params.push(name.to_string());
                    }
                }
                path => {
                    let normalized = path.trim_end_matches('.');
                    if !normalized.is_empty()
                        && !projection.param_paths.iter().any(|p| p == normalized)
                    {
                        projection.param_paths.push(normalized.to_string());
                    }
                }
            }
        }
        projection
    }

    fn needs_device_params(&self) -> bool {
        if self.full || !self.param_paths.is_empty() {
            return true;
        }
        if self.virtual_params_all {
            return true;
        }
        self.virtual_params
            .iter()
            .any(|name| virtual_param_requires_params(name))
    }

    fn param_filters(&self) -> Vec<ParamPathFilter> {
        if self.full {
            return Vec::new();
        }
        let mut filters = Vec::new();
        for path in &self.param_paths {
            filters.push(ParamPathFilter::Prefix(path.clone()));
        }
        let wants = |name: &str| {
            self.virtual_params_all || self.virtual_params.iter().any(|n| n == name)
        };
        if wants("getpppuptime") {
            filters.push(ParamPathFilter::ContainsEndsWith(
                "WANPPPConnection.".to_string(),
                ".Uptime".to_string(),
            ));
        }
        if wants("pppoeMac") || wants("PonMac") {
            filters.push(ParamPathFilter::ContainsEndsWith(
                "WANPPPConnection.".to_string(),
                ".MACAddress".to_string(),
            ));
        }
        if wants("pppoePassword") {
            filters.push(ParamPathFilter::ContainsEndsWith(
                "WANPPPConnection.".to_string(),
                ".Password".to_string(),
            ));
        }
        if wants("PonMac") {
            filters.push(ParamPathFilter::Contains(
                "DeviceInfo.X_CU_SerialNumber".to_string(),
            ));
            filters.push(ParamPathFilter::Contains(
                "LANHostConfigManagement.MACAddress".to_string(),
            ));
        }
        filters
    }
}

fn param_path_matches(path: &str, projection: &str) -> bool {
    path == projection
        || (path.starts_with(projection)
            && path.as_bytes().get(projection.len()) == Some(&b'.'))
}

fn write_json_str(buf: &mut Vec<u8>, value: &str) -> serde_json::Result<()> {
    serde_json::to_writer(&mut *buf, value)
}

fn write_key(
    buf: &mut Vec<u8>,
    has_entries: &mut bool,
    key: &str,
) -> serde_json::Result<()> {
    if *has_entries {
        buf.push(b',');
    }
    *has_entries = true;
    write_json_str(buf, key)?;
    buf.push(b':');
    Ok(())
}

fn write_param_leaf(
    buf: &mut Vec<u8>,
    value: &str,
    ptype: &str,
    writable: bool,
) -> serde_json::Result<()> {
    buf.extend_from_slice(b"{\"_value\":");
    write_json_str(buf, value)?;
    buf.extend_from_slice(b",\"_type\":");
    write_json_str(buf, ptype)?;
    buf.extend_from_slice(if writable {
        b",\"_writable\":true}"
    } else {
        b",\"_writable\":false}"
    });
    Ok(())
}

/// Write nested TR-069 parameters directly to the JSON buffer. Paths must be
/// sorted ascending (as returned by SQLite `ORDER BY path ASC`), which lets us
/// keep only the currently open object path on a small stack instead of
/// building a `serde_json::Value` tree per device.
fn write_params_nested<'a, I>(
    buf: &mut Vec<u8>,
    params: I,
    root_has_entries: bool,
) -> serde_json::Result<()>
where
    I: IntoIterator<Item = (&'a str, &'a str, &'a str, bool)>,
{
    let mut stack: Vec<(String, bool)> = vec![(String::new(), root_has_entries)];
    for (path, value, ptype, writable) in params {
        if path.is_empty() {
            continue;
        }
        let parts: Vec<&str> = path.split('.').collect();
        let parent_len = parts.len() - 1;
        let leaf = parts[parent_len];
        let mut common = 0;
        while common + 1 < stack.len()
            && common < parent_len
            && stack[common + 1].0 == parts[common]
        {
            common += 1;
        }
        while stack.len() - 1 > common {
            buf.push(b'}');
            stack.pop();
        }
        for part in &parts[common..parent_len] {
            let needs_comma = {
                let current = stack.last_mut().unwrap();
                let prev = current.1;
                current.1 = true;
                prev
            };
            if needs_comma {
                buf.push(b',');
            }
            write_json_str(buf, part)?;
            buf.extend_from_slice(b":{");
            stack.push(((*part).to_string(), false));
        }
        {
            let current = stack.last_mut().unwrap();
            if current.1 {
                buf.push(b',');
            }
            current.1 = true;
        }
        write_json_str(buf, leaf)?;
        buf.push(b':');
        write_param_leaf(buf, value, ptype, writable)?;
    }
    while stack.len() > 1 {
        buf.push(b'}');
        stack.pop();
    }
    Ok(())
}

fn write_device_json(
    buf: &mut Vec<u8>,
    d: &DeviceRecord,
    params: &[(String, String, String, bool)],
    projection: &NbiProjection,
) -> serde_json::Result<()> {
    debug_assert!(params.windows(2).all(|w| w[0].0 <= w[1].0));
    let full = projection.full;
    let include_last_inform = full || projection.last_inform;
    let include_tags = full || projection.tags;
    let device_id_all = full || projection.device_id_all;
    let device_id_fields: &[String] = if full {
        &[]
    } else {
        &projection.device_id_fields
    };
    let vp_all = full || projection.virtual_params_all;
    let vp_selected = if full {
        None
    } else if projection.virtual_params.is_empty() {
        None
    } else {
        Some(&projection.virtual_params)
    };

    buf.push(b'{');
    let mut has_entries = false;
    // GenieACS clients expect `_id` on every device row, even when omitted
    // from the projection list.
    write_key(buf, &mut has_entries, "_id")?;
    write_json_str(buf, &d.id)?;
    if include_last_inform {
        write_key(buf, &mut has_entries, "_lastInform")?;
        write_json_str(buf, &d.last_inform)?;
    }
    if include_tags {
        write_key(buf, &mut has_entries, "_tags")?;
        buf.push(b'[');
        for (idx, tag) in d.tags.iter().enumerate() {
            if idx > 0 {
                buf.push(b',');
            }
            write_json_str(buf, tag)?;
        }
        buf.push(b']');
    }
    if device_id_all {
        write_key(buf, &mut has_entries, "_deviceId")?;
        buf.push(b'{');
        write_json_str(buf, "_Manufacturer")?;
        buf.push(b':');
        write_json_str(buf, &d.manufacturer)?;
        buf.push(b',');
        write_json_str(buf, "_OUI")?;
        buf.push(b':');
        write_json_str(buf, &d.oui)?;
        buf.push(b',');
        write_json_str(buf, "_ProductClass")?;
        buf.push(b':');
        write_json_str(buf, &d.product_class)?;
        buf.push(b',');
        write_json_str(buf, "_SerialNumber")?;
        buf.push(b':');
        write_json_str(buf, &d.serial_number)?;
        buf.push(b'}');
    } else if !device_id_fields.is_empty() {
        write_key(buf, &mut has_entries, "_deviceId")?;
        buf.push(b'{');
        let mut field_has = false;
        for field in device_id_fields {
            let value = match field.as_str() {
                "_Manufacturer" => &d.manufacturer,
                "_OUI" => &d.oui,
                "_ProductClass" => &d.product_class,
                "_SerialNumber" => &d.serial_number,
                _ => continue,
            };
            write_key(buf, &mut field_has, field)?;
            write_json_str(buf, value)?;
        }
        buf.push(b'}');
    }
    if vp_all || vp_selected.is_some() {
        let mut vp = build_virtual_params(d, params);
        if let Some(selected) = vp_selected {
            vp.retain(|name, _| selected.iter().any(|want| want == name));
        }
        if !vp.is_empty() {
            write_key(buf, &mut has_entries, "VirtualParameters")?;
            serde_json::to_writer(&mut *buf, &vp)?;
        }
    }
    if full {
        write_params_nested(
            buf,
            params
                .iter()
                .map(|(p, v, t, w)| (p.as_str(), v.as_str(), t.as_str(), *w)),
            has_entries,
        )?;
    } else if !projection.param_paths.is_empty() {
        write_params_nested(
            buf,
            params
                .iter()
                .filter(|(path, _, _, _)| {
                    projection
                        .param_paths
                        .iter()
                        .any(|wanted| param_path_matches(path, wanted))
                })
                .map(|(p, v, t, w)| (p.as_str(), v.as_str(), t.as_str(), *w)),
            has_entries,
        )?;
    }
    buf.push(b'}');
    Ok(())
}

#[cfg(test)]
fn render_device_json(
    d: &DeviceRecord,
    params: &[(String, String, String, bool)],
    projection: &NbiProjection,
) -> serde_json::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(512 + params.len() * 96);
    write_device_json(&mut buf, d, params, projection)?;
    Ok(buf)
}

fn build_nbi_regex(raw: &str, extra_options: &str) -> Option<regex::Regex> {
    let trimmed = raw.trim();
    let (pattern, literal_flags) = if trimmed.starts_with('/') {
        if let Some(last) = trimmed.rfind('/') {
            if last > 0 {
                (&trimmed[1..last], &trimmed[last + 1..])
            } else {
                (trimmed, "")
            }
        } else {
            (trimmed, "")
        }
    } else {
        (trimmed, "")
    };

    let flags = format!("{literal_flags}{extra_options}").to_ascii_lowercase();
    let cache_key = format!("{pattern}\0{flags}");

    static REGEX_CACHE: OnceLock<Mutex<HashMap<String, Option<regex::Regex>>>> = OnceLock::new();
    let cache = REGEX_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some(found) = guard.get(&cache_key) {
            return found.clone();
        }
    }

    let mut builder = RegexBuilder::new(pattern);
    if flags.contains('i') {
        builder.case_insensitive(true);
    }
    if flags.contains('m') {
        builder.multi_line(true);
    }
    if flags.contains('s') {
        builder.dot_matches_new_line(true);
    }
    let built = builder.build().ok();
    if let Ok(mut guard) = cache.lock() {
        guard.insert(cache_key, built.clone());
    }
    built
}

fn is_regex_literal(s: &str) -> bool {
    if !s.starts_with('/') {
        return false;
    }
    match s.rfind('/') {
        Some(last) if last > 0 => s[last + 1..].chars().all(|c| c.is_ascii_alphabetic()),
        _ => false,
    }
}

fn compare_nbi_value(value: &str, bound: &Value) -> Option<Ordering> {
    match bound {
        Value::Number(n) => {
            let b = n.as_f64()?;
            let a = value.trim().parse::<f64>().ok()?;
            a.partial_cmp(&b)
        }
        Value::String(s) => Some(value.cmp(s.as_str())),
        Value::Bool(b) => Some(value.to_ascii_lowercase().cmp(&b.to_string())),
        _ => None,
    }
}

fn matches_nbi_condition(values: &[String], cond: &Value) -> bool {
    match cond {
        Value::Object(ops) => {
            if ops.is_empty() {
                return false;
            }
            let options = ops.get("$options").and_then(|v| v.as_str()).unwrap_or("");
            for (op, operand) in ops {
                match op.as_str() {
                    "$options" => {}
                    "$regex" => {
                        let Some(raw) = operand.as_str() else { return false };
                        let Some(re) = build_nbi_regex(raw, options) else { return false };
                        if !values.iter().any(|v| re.is_match(v)) {
                            return false;
                        }
                    }
                    "$gt" => {
                        if !values.iter().any(|v| compare_nbi_value(v, operand) == Some(Ordering::Greater)) {
                            return false;
                        }
                    }
                    "$gte" => {
                        if !values.iter().any(|v| {
                            matches!(compare_nbi_value(v, operand), Some(Ordering::Greater | Ordering::Equal))
                        }) {
                            return false;
                        }
                    }
                    "$lt" => {
                        if !values.iter().any(|v| compare_nbi_value(v, operand) == Some(Ordering::Less)) {
                            return false;
                        }
                    }
                    "$lte" => {
                        if !values.iter().any(|v| {
                            matches!(compare_nbi_value(v, operand), Some(Ordering::Less | Ordering::Equal))
                        }) {
                            return false;
                        }
                    }
                    "$ne" => {
                        if matches_nbi_condition(values, operand) {
                            return false;
                        }
                    }
                    "$not" => {
                        if matches_nbi_condition(values, operand) {
                            return false;
                        }
                    }
                    "$in" => {
                        let Some(items) = operand.as_array() else { return false };
                        if !items.iter().any(|item| matches_nbi_condition(values, item)) {
                            return false;
                        }
                    }
                    "$nin" => {
                        let Some(items) = operand.as_array() else { return false };
                        if items.iter().any(|item| matches_nbi_condition(values, item)) {
                            return false;
                        }
                    }
                    "$all" => {
                        let Some(items) = operand.as_array() else { return false };
                        if !items.iter().all(|item| matches_nbi_condition(values, item)) {
                            return false;
                        }
                    }
                    "$exists" => {
                        let exists = operand.as_bool().unwrap_or(true);
                        if exists != !values.is_empty() {
                            return false;
                        }
                    }
                    _ => return false,
                }
            }
            true
        }
        Value::String(s) => {
            if is_regex_literal(s) {
                let Some(re) = build_nbi_regex(s, "") else { return false };
                values.iter().any(|v| re.is_match(v))
            } else {
                values.iter().any(|v| v == s)
            }
        }
        Value::Number(n) => {
            let want = n.to_string();
            values.iter().any(|v| v == &want)
        }
        Value::Bool(b) => {
            let want = b.to_string();
            values.iter().any(|v| v.eq_ignore_ascii_case(&want))
        }
        Value::Null => values.is_empty(),
        Value::Array(items) => items.iter().any(|item| matches_nbi_condition(values, item)),
    }
}

fn nonempty_values(value: &str) -> Vec<String> {
    if value.is_empty() {
        Vec::new()
    } else {
        vec![value.to_string()]
    }
}

fn field_values_for_nbi(
    d: &DeviceRecord,
    params: Option<&HashMap<String, String>>,
    path: &str,
) -> Vec<String> {
    let num_values = |value: Option<f64>, digits: usize| -> Vec<String> {
        value
            .map(|v| vec![format!("{v:.digits$}")])
            .unwrap_or_default()
    };
    let empty_params = HashMap::new();
    let map = params.unwrap_or(&empty_params);

    match path {
        "_id" => vec![d.id.clone()],
        "_lastInform" => nonempty_values(&d.last_inform),
        "_tags" => d.tags.clone(),
        "_deviceId._SerialNumber" => nonempty_values(&d.serial_number),
        "_deviceId._OUI" => nonempty_values(&d.oui),
        "_deviceId._Manufacturer" => nonempty_values(&d.manufacturer),
        "_deviceId._ProductClass" => nonempty_values(&d.product_class),
        _ => {
            if let Some(rest) = path.strip_prefix("VirtualParameters.") {
                let mapped = match rest {
                    "RXPower" | "redaman" => num_values(d.rx_power, 2),
                    "TXPower" => num_values(d.tx_power, 2),
                    "temp" | "gettemp" => num_values(d.temperature, 1),
                    "WlanSSID" | "getWlanPass24G-1" => nonempty_values(&d.wlan_ssid),
                    "WlanPassword" => nonempty_values(&d.wlan_password),
                    "IPTR069" => nonempty_values(&d.ip_address),
                    "PonMode" | "getponmode" => nonempty_values(&d.pon_mode),
                    "getSerialNumber" => {
                        nonempty_values(&native_serial(&d.serial_number, &d.pon_mode))
                    }
                    "getdeviceuptime" => {
                        if d.uptime_seconds > 0 {
                            vec![format_duration_dhms(d.uptime_seconds)]
                        } else {
                            Vec::new()
                        }
                    }
                    "getpppuptime" => {
                        let ppp_uptime = find_param_from_map(map, "WANPPPConnection.", ".Uptime")
                            .parse::<i64>()
                            .ok()
                            .filter(|v| *v > 0)
                            .unwrap_or(d.uptime_seconds);
                        if ppp_uptime > 0 {
                            vec![format_duration_dhms(ppp_uptime)]
                        } else {
                            Vec::new()
                        }
                    }
                    "PonMac" => {
                        let pppoe_mac = find_param_from_map(map, "WANPPPConnection.", ".MACAddress");
                        let pon_mac = if d.manufacturer.eq_ignore_ascii_case("ZIONCOM") {
                            if pppoe_mac.is_empty() { d.wan_mac.clone() } else { pppoe_mac }
                        } else {
                            let cu = find_param_from_map(map, "DeviceInfo.X_CU_SerialNumber", "");
                            if !cu.is_empty() {
                                cu
                            } else {
                                let lan = find_param_from_map(
                                    map,
                                    "LANHostConfigManagement.MACAddress",
                                    "",
                                );
                                if lan.is_empty() { d.wan_mac.clone() } else { lan }
                            }
                        };
                        nonempty_values(&pon_mac)
                    }
                    "pppoeMac" => {
                        let pppoe_mac = find_param_from_map(map, "WANPPPConnection.", ".MACAddress");
                        if pppoe_mac.is_empty() {
                            nonempty_values(&d.wan_mac)
                        } else {
                            nonempty_values(&pppoe_mac)
                        }
                    }
                    "pppoePassword" => {
                        nonempty_values(&find_param_from_map(map, "WANPPPConnection.", ".Password"))
                    }
                    "pppoeUsername" | "pppUsername" | "pppoeUsername2" => {
                        nonempty_values(&d.pppoe_username)
                    }
                    "pppoeIP" | "pppIP" | "WanIP" => nonempty_values(&d.pppoe_ip),
                    "VlanID" | "vlan" => nonempty_values(&d.vlan_id),
                    "activedevices" | "userconnected" => {
                        if d.active_devices > 0 { vec![d.active_devices.to_string()] } else { vec!["0".to_string()] }
                    }
                    "uptimeDevice" | "uptime" => {
                        if d.uptime_seconds > 0 { vec![d.uptime_seconds.to_string()] } else { Vec::new() }
                    }
                    "MacAddress" => nonempty_values(&d.wan_mac),
                    "softwareVersion" => nonempty_values(&d.software_version),
                    "hardwareVersion" => nonempty_values(&d.hardware_version),
                    _ => Vec::new(),
                };
                if !mapped.is_empty() {
                    return mapped;
                }
            }

            let lower = path.to_ascii_lowercase();
            let shortcut = if lower.ends_with(".serialnumber") || lower.ends_with("_serialnumber") {
                nonempty_values(&d.serial_number)
            } else if lower.ends_with(".manufacturer") {
                nonempty_values(&d.manufacturer)
            } else if lower.ends_with(".productclass") {
                nonempty_values(&d.product_class)
            } else if lower.ends_with(".modelname") {
                nonempty_values(&d.model_name)
            } else if lower.ends_with(".softwareversion") {
                nonempty_values(&d.software_version)
            } else if lower.ends_with(".hardwareversion") {
                nonempty_values(&d.hardware_version)
            } else if lower.ends_with(".connectionrequesturl") {
                nonempty_values(&d.connection_request_url)
            } else if lower.ends_with(".username")
                && (lower.contains("wanpppconnection") || lower.contains(".ppp.interface."))
            {
                nonempty_values(&d.pppoe_username)
            } else if lower.ends_with(".externalipaddress") || lower.ends_with(".localipaddress") {
                nonempty_values(&d.pppoe_ip)
            } else if lower.ends_with(".rxpower") {
                num_values(d.rx_power, 2)
            } else if lower.ends_with(".txpower") {
                num_values(d.tx_power, 2)
            } else if lower.ends_with(".ssid") {
                nonempty_values(&d.wlan_ssid)
            } else if lower.ends_with(".macaddress") {
                nonempty_values(&d.wan_mac)
            } else if lower.ends_with(".uptime") {
                if d.uptime_seconds > 0 { vec![d.uptime_seconds.to_string()] } else { Vec::new() }
            } else {
                Vec::new()
            };
            if !shortcut.is_empty() {
                return shortcut;
            }

            map.get(path)
                .map(|v| nonempty_values(v))
                .unwrap_or_default()
        }
    }
}

fn nbi_path_requires_params(path: &str) -> bool {
    match path {
        "_id" | "_lastInform" | "_tags" => return false,
        "_deviceId._SerialNumber" | "_deviceId._OUI" | "_deviceId._Manufacturer"
        | "_deviceId._ProductClass" => return false,
        _ => {}
    }
    if let Some(rest) = path.strip_prefix("VirtualParameters.") {
        return virtual_param_requires_params(rest);
    }
    let lower = path.to_ascii_lowercase();
    let cached = lower.ends_with(".serialnumber")
        || lower.ends_with("_serialnumber")
        || lower.ends_with(".manufacturer")
        || lower.ends_with(".productclass")
        || lower.ends_with(".modelname")
        || lower.ends_with(".softwareversion")
        || lower.ends_with(".hardwareversion")
        || lower.ends_with(".connectionrequesturl")
        || (lower.ends_with(".username")
            && (lower.contains("wanpppconnection") || lower.contains(".ppp.interface.")))
        || lower.ends_with(".externalipaddress")
        || lower.ends_with(".localipaddress")
        || lower.ends_with(".rxpower")
        || lower.ends_with(".txpower")
        || lower.ends_with(".ssid")
        || lower.ends_with(".macaddress")
        || lower.ends_with(".uptime");
    !cached
}

fn query_needs_params(q: &Value) -> bool {
    match q {
        Value::Object(map) => map.iter().any(|(key, cond)| match key.as_str() {
            "$or" | "$and" | "$nor" => cond
                .as_array()
                .map(|items| items.iter().any(query_needs_params))
                .unwrap_or(false),
            _ => nbi_path_requires_params(key),
        }),
        Value::Array(items) => items.iter().any(query_needs_params),
        _ => false,
    }
}

fn nbi_sql_text_expr(path: &str) -> Option<&'static str> {
    match path {
        "_id" => return Some("id"),
        "_lastInform" => return Some("last_inform"),
        "_deviceId._SerialNumber" => return Some("serial_number"),
        "_deviceId._OUI" => return Some("oui"),
        "_deviceId._Manufacturer" => return Some("manufacturer"),
        "_deviceId._ProductClass" => return Some("product_class"),
        _ => {}
    }
    if let Some(rest) = path.strip_prefix("VirtualParameters.") {
        match rest {
            "WlanSSID" | "getWlanPass24G-1" => return Some("wlan_ssid"),
            "WlanPassword" => return Some("wlan_password"),
            "IPTR069" => return Some("ip_address"),
            "PonMode" | "getponmode" => return Some("pon_mode"),
            "pppoeUsername" | "pppUsername" | "pppoeUsername2" => {
                return Some("pppoe_username")
            }
            "pppoeIP" | "pppIP" | "WanIP" => return Some("pppoe_ip"),
            "VlanID" | "vlan" => return Some("vlan_id"),
            "MacAddress" => return Some("wan_mac"),
            "softwareVersion" => return Some("software_version"),
            "hardwareVersion" => return Some("hardware_version"),
            "activedevices" | "userconnected" => {
                return Some("CAST(active_devices AS TEXT)")
            }
            _ => {}
        }
    }
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".serialnumber") || lower.ends_with("_serialnumber") {
        Some("serial_number")
    } else if lower.ends_with(".manufacturer") {
        Some("manufacturer")
    } else if lower.ends_with(".productclass") {
        Some("product_class")
    } else if lower.ends_with(".modelname") {
        Some("model_name")
    } else if lower.ends_with(".softwareversion") {
        Some("software_version")
    } else if lower.ends_with(".hardwareversion") {
        Some("hardware_version")
    } else if lower.ends_with(".connectionrequesturl") {
        Some("connection_request_url")
    } else if lower.ends_with(".username")
        && (lower.contains("wanpppconnection") || lower.contains(".ppp.interface."))
    {
        Some("pppoe_username")
    } else if lower.ends_with(".externalipaddress") || lower.ends_with(".localipaddress") {
        Some("pppoe_ip")
    } else if lower.ends_with(".ssid") {
        Some("wlan_ssid")
    } else if lower.ends_with(".macaddress") {
        Some("wan_mac")
    } else {
        None
    }
}

fn translate_text_condition(
    expr: &str,
    cond: &Value,
) -> Option<(String, Vec<SqlValue>)> {
    let present = format!("(COALESCE({expr}, '') != '')");
    match cond {
        Value::String(s) => {
            if is_regex_literal(s) {
                return None;
            }
            if s.is_empty() {
                return Some(("0".to_string(), Vec::new()));
            }
            Some((
                format!("({present} AND {expr} = ?)"),
                vec![SqlValue::Text(s.clone())],
            ))
        }
        Value::Number(n) => Some((
            format!("({present} AND {expr} = ?)"),
            vec![SqlValue::Text(n.to_string())],
        )),
        Value::Bool(b) => Some((
            format!("({present} AND lower({expr}) = ?)"),
            vec![SqlValue::Text(b.to_string())],
        )),
        Value::Null => Some((format!("(COALESCE({expr}, '') = '')"), Vec::new())),
        Value::Array(items) => {
            if items.is_empty() {
                return Some(("0".to_string(), Vec::new()));
            }
            let mut clauses = Vec::new();
            let mut values = Vec::new();
            for item in items {
                let (clause, mut vals) = translate_text_condition(expr, item)?;
                clauses.push(format!("({clause})"));
                values.append(&mut vals);
            }
            Some((format!("({})", clauses.join(" OR ")), values))
        }
        Value::Object(ops) => {
            if ops.is_empty() {
                return Some(("0".to_string(), Vec::new()));
            }
            let mut clauses = Vec::new();
            let mut values = Vec::new();
            for (op, operand) in ops {
                match op.as_str() {
                    "$options" => {}
                    "$regex" => return None,
                    "$gt" | "$gte" | "$lt" | "$lte" => {
                        let Value::String(bound) = operand else {
                            return None;
                        };
                        let sql_op = match op.as_str() {
                            "$gt" => ">",
                            "$gte" => ">=",
                            "$lt" => "<",
                            "$lte" => "<=",
                            _ => unreachable!(),
                        };
                        clauses.push(format!("({present} AND {expr} {sql_op} ?)"));
                        values.push(SqlValue::Text(bound.clone()));
                    }
                    "$ne" | "$not" => {
                        let (inner, mut vals) = translate_text_condition(expr, operand)?;
                        clauses.push(format!("(NOT ({inner}))"));
                        values.append(&mut vals);
                    }
                    "$in" | "$nin" => {
                        let Some(items) = operand.as_array() else {
                            return Some(("0".to_string(), Vec::new()));
                        };
                        if items.is_empty() {
                            clauses.push(if op == "$in" { "0" } else { "1" }.to_string());
                            continue;
                        }
                        let mut ors = Vec::new();
                        let mut vals = Vec::new();
                        for item in items {
                            let (clause, mut item_vals) =
                                translate_text_condition(expr, item)?;
                            ors.push(format!("({clause})"));
                            vals.append(&mut item_vals);
                        }
                        let joined = ors.join(" OR ");
                        if op == "$in" {
                            clauses.push(format!("({joined})"));
                        } else {
                            clauses.push(format!("(NOT ({joined}))"));
                        }
                        values.append(&mut vals);
                    }
                    "$all" => {
                        let Some(items) = operand.as_array() else {
                            return Some(("0".to_string(), Vec::new()));
                        };
                        if items.is_empty() {
                            clauses.push("1".to_string());
                            continue;
                        }
                        let mut ands = Vec::new();
                        let mut vals = Vec::new();
                        for item in items {
                            let (clause, mut item_vals) =
                                translate_text_condition(expr, item)?;
                            ands.push(format!("({clause})"));
                            vals.append(&mut item_vals);
                        }
                        clauses.push(format!("({})", ands.join(" AND ")));
                        values.append(&mut vals);
                    }
                    "$exists" => {
                        let exists = operand.as_bool().unwrap_or(true);
                        if exists {
                            clauses.push(present.clone());
                        } else {
                            clauses.push(format!("(NOT {present})"));
                        }
                    }
                    _ => return None,
                }
            }
            if clauses.is_empty() {
                Some(("1".to_string(), Vec::new()))
            } else {
                Some((format!("({})", clauses.join(" AND ")), values))
            }
        }
    }
}

fn translate_nbi_field_condition(
    path: &str,
    cond: &Value,
) -> Option<(String, Vec<SqlValue>)> {
    let expr = nbi_sql_text_expr(path)?;
    translate_text_condition(expr, cond)
}

fn translate_nbi_query_clause(q: &Value) -> Option<(String, Vec<SqlValue>)> {
    let map = q.as_object()?;
    let mut clauses = Vec::new();
    let mut values = Vec::new();
    for (key, cond) in map {
        let (clause, mut vals) = match key.as_str() {
            "$or" | "$and" | "$nor" => {
                let items = cond.as_array()?;
                if items.is_empty() {
                    let clause = if key == "$or" { "0" } else { "1" };
                    (clause.to_string(), Vec::new())
                } else {
                    let mut sub_clauses = Vec::new();
                    let mut sub_vals = Vec::new();
                    for item in items {
                        let (sub_clause, mut item_vals) = translate_nbi_query_clause(item)?;
                        sub_clauses.push(format!("({sub_clause})"));
                        sub_vals.append(&mut item_vals);
                    }
                    let joiner = if key == "$and" { " AND " } else { " OR " };
                    let joined = sub_clauses.join(joiner);
                    if key == "$nor" {
                        (format!("(NOT ({joined}))"), sub_vals)
                    } else {
                        (format!("({joined})"), sub_vals)
                    }
                }
            }
            _ => translate_nbi_field_condition(key, cond)?,
        };
        clauses.push(format!("({clause})"));
        values.append(&mut vals);
    }
    let sql = if clauses.is_empty() {
        "1".to_string()
    } else {
        clauses.join(" AND ")
    };
    Some((sql, values))
}

struct NbiSqlQuery {
    clauses: Vec<String>,
    values: Vec<SqlValue>,
    residual: Option<Value>,
}

fn translate_nbi_query_partial(q: &Value) -> NbiSqlQuery {
    let Some(map) = q.as_object() else {
        return NbiSqlQuery {
            clauses: Vec::new(),
            values: Vec::new(),
            residual: None,
        };
    };
    let mut clauses = Vec::new();
    let mut values = Vec::new();
    let mut residual = Map::new();
    for (key, cond) in map {
        let translated = match key.as_str() {
            "$or" | "$and" | "$nor" => {
                let items = cond.as_array().and_then(|items| {
                    let mut sub_clauses = Vec::new();
                    let mut sub_vals = Vec::new();
                    for item in items {
                        let (sub_clause, mut item_vals) =
                            translate_nbi_query_clause(item)?;
                        sub_clauses.push(format!("({sub_clause})"));
                        sub_vals.append(&mut item_vals);
                    }
                    if items.is_empty() {
                        let clause = if key == "$or" { "0" } else { "1" };
                        return Some((clause.to_string(), Vec::new()));
                    }
                    let joiner = if key == "$and" { " AND " } else { " OR " };
                    let joined = sub_clauses.join(joiner);
                    let clause = if key == "$nor" {
                        format!("(NOT ({joined}))")
                    } else {
                        format!("({joined})")
                    };
                    Some((clause, sub_vals))
                });
                items
            }
            _ => translate_nbi_field_condition(key, cond),
        };
        match translated {
            Some((clause, mut vals)) => {
                clauses.push(format!("({clause})"));
                values.append(&mut vals);
            }
            None => {
                residual.insert(key.clone(), cond.clone());
            }
        }
    }
    let residual = if residual.is_empty() {
        None
    } else {
        Some(Value::Object(residual))
    };
    NbiSqlQuery {
        clauses,
        values,
        residual,
    }
}

fn matches_nbi_query(
    d: &DeviceRecord,
    params: Option<&HashMap<String, String>>,
    q: &Value,
) -> bool {
    let Some(map) = q.as_object() else { return true };
    for (key, cond) in map {
        match key.as_str() {
            "$or" => {
                let Some(items) = cond.as_array() else { return false };
                if !items.iter().any(|item| matches_nbi_query(d, params, item)) {
                    return false;
                }
            }
            "$and" => {
                let Some(items) = cond.as_array() else { return false };
                if !items.iter().all(|item| matches_nbi_query(d, params, item)) {
                    return false;
                }
            }
            "$nor" => {
                let Some(items) = cond.as_array() else { return false };
                if items.iter().any(|item| matches_nbi_query(d, params, item)) {
                    return false;
                }
            }
            _ => {
                let values = field_values_for_nbi(d, params, key);
                if !matches_nbi_condition(&values, cond) {
                    return false;
                }
            }
        }
    }
    true
}

fn nbi_list_semaphore() -> &'static Arc<Semaphore> {
    static SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEMAPHORE.get_or_init(|| {
        let permits = std::env::var("NBI_LIST_CONCURRENCY")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .map(|v| v.clamp(1, 16))
            .unwrap_or(2);
        Arc::new(Semaphore::new(permits))
    })
}

fn nbi_batch_size() -> usize {
    std::env::var("NBI_LIST_BATCH_SIZE")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map(|v| v.clamp(1, 256))
        .unwrap_or(32)
}

fn nbi_stream_chunk_bytes() -> usize {
    std::env::var("NBI_STREAM_CHUNK_BYTES")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map(|v| v.clamp(1024, 262_144))
        .unwrap_or(16 * 1024)
}

struct NbiListPrep {
    selected: Vec<DeviceRecord>,
    total: usize,
    projection: NbiProjection,
}

fn filter_nbi_residual(
    db: &Db,
    devices: &[DeviceRecord],
    residual: &Value,
) -> anyhow::Result<Vec<DeviceRecord>> {
    let filter_batch = nbi_batch_size();
    let needs_maps = query_needs_params(residual);
    let mut filtered = Vec::new();
    for chunk in devices.chunks(filter_batch) {
        let maps = if needs_maps {
            let ids: Vec<String> = chunk.iter().map(|d| d.id.clone()).collect();
            db.get_device_param_maps(&ids)?
        } else {
            HashMap::new()
        };
        for d in chunk {
            if matches_nbi_query(d, maps.get(&d.id), residual) {
                filtered.push(d.clone());
            }
        }
    }
    Ok(filtered)
}

fn prepare_nbi_list(
    db: &Db,
    query_val: Option<&Value>,
    skip: usize,
    limit: usize,
    projection_raw: Option<&str>,
) -> anyhow::Result<NbiListPrep> {
    let projection = NbiProjection::parse(projection_raw);
    let (selected, total) = if let Some(qv) = query_val {
        let translated = translate_nbi_query_partial(qv);
        let where_sql = if translated.clauses.is_empty() {
            "1".to_string()
        } else {
            translated.clauses.join(" AND ")
        };
        if let Some(residual) = translated.residual {
            let (all_matching, _) = db.list_devices_nbi_filtered(
                &where_sql,
                &translated.values,
                0,
                usize::MAX,
            )?;
            let filtered = filter_nbi_residual(db, &all_matching, &residual)?;
            let total = filtered.len();
            let selected = filtered.into_iter().skip(skip).take(limit).collect();
            (selected, total)
        } else {
            db.list_devices_nbi_filtered(
                &where_sql,
                &translated.values,
                skip,
                limit,
            )?
        }
    } else {
        db.list_devices_nbi_page(skip, limit)?
    };
    Ok(NbiListPrep {
        selected,
        total,
        projection,
    })
}

async fn nbi_list_devices(
    State(st): State<NbiState>,
    Query(q): Query<NbiQuery>,
) -> Response {
    let permit = match nbi_list_semaphore().clone().acquire_owned().await {
        Ok(permit) => permit,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "error": "NBI list queue unavailable" })),
            )
                .into_response();
        }
    };
    let query_val: Option<Value> = q
        .query
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok());
    let skip = q.skip.unwrap_or(0);
    // GenieACS compatible: no default cap unless `limit` is explicitly requested.
    let limit = q.limit.unwrap_or(usize::MAX);
    let projection_raw = q.projection.clone();
    let db = st.db.clone();
    let prep = tokio::task::spawn_blocking(move || {
        prepare_nbi_list(
            &db,
            query_val.as_ref(),
            skip,
            limit,
            projection_raw.as_deref(),
        )
    })
    .await;

    let prep = match prep {
        Ok(Ok(prep)) => prep,
        Ok(Err(err)) => {
            drop(permit);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": err.to_string() })),
            )
                .into_response();
        }
        Err(err) => {
            drop(permit);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("NBI list worker error: {err}") })),
            )
                .into_response();
        }
    };

    let mut headers = HeaderMap::new();
    headers.insert("Total", prep.total.to_string().parse().unwrap());
    headers.insert("X-Total-Count", prep.total.to_string().parse().unwrap());
    if prep.selected.is_empty() {
        drop(permit);
        return (
            StatusCode::OK,
            headers,
            Json(Vec::<Value>::new()),
        )
            .into_response();
    }

    let batch_size = nbi_batch_size();
    let stream_chunk_bytes = nbi_stream_chunk_bytes();
    let db = st.db.clone();
    let selected = prep.selected;
    let projection = prep.projection;
    let needs_params = projection.needs_device_params();
    let param_filters = projection.param_filters();
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);

    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        // Coalesce small per-device JSON writes into larger chunks before
        // handing them to hyper. Streams stay bounded in memory, while fewer
        // small socket writes avoid TCP Nagle/delayed-ACK tail latency.
        let mut buffer: Vec<u8> = Vec::with_capacity(stream_chunk_bytes + 1024);
        buffer.push(b'[');
        let mut first = true;
        for chunk in selected.chunks(batch_size) {
            let mut params_map = if needs_params {
                let ids: Vec<String> = chunk.iter().map(|d| d.id.clone()).collect();
                let result = if param_filters.is_empty() {
                    db.get_device_params_for_devices(&ids)
                } else {
                    db.get_device_params_for_devices_filtered(&ids, &param_filters)
                };
                match result {
                    Ok(map) => map,
                    Err(err) => {
                        tracing::warn!("NBI list parameter batch query failed: {err}");
                        HashMap::new()
                    }
                }
            } else {
                HashMap::new()
            };
            for d in chunk {
                let params: Vec<(String, String, String, bool)> = params_map
                    .remove(&d.id)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|p| (p.path, p.value, p.param_type, p.writable))
                    .collect();
                if !first {
                    buffer.push(b',');
                }
                first = false;
                if let Err(err) = write_device_json(&mut buffer, d, &params, &projection) {
                    let _ = tx.blocking_send(Err(std::io::Error::other(err)));
                    return;
                }
                if buffer.len() >= stream_chunk_bytes {
                    let out = std::mem::replace(
                        &mut buffer,
                        Vec::with_capacity(stream_chunk_bytes + 1024),
                    );
                    if tx.blocking_send(Ok(Bytes::from(out))).is_err() {
                        return;
                    }
                }
            }
            drop(params_map);
        }
        buffer.push(b']');
        let _ = tx.blocking_send(Ok(Bytes::from(buffer)));
    });

    let stream = futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    (StatusCode::OK, headers, Body::from_stream(stream)).into_response()
}

async fn nbi_delete_device(State(st): State<NbiState>, Path(id): Path<String>) -> impl IntoResponse {
    let exists = st.db.get_device(&id).ok().flatten().is_some();
    if !exists {
        return StatusCode::NOT_FOUND;
    }
    let _ = st.db.delete_device(&id);
    StatusCode::OK
}

async fn nbi_create_task(
    State(st): State<NbiState>,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
    Json(body): Json<Value>,
) -> impl IntoResponse {
    let Some(dev) = st.db.get_device(&id).ok().flatten() else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "Device not found" })),
        );
    };

    let name = body["name"].as_str().unwrap_or("");
    if name == "ping" {
        let summon = if q.contains_key("connection_request") {
            cwmp::summon_device(
                &dev.connection_request_url,
                &dev.connection_request_user,
                &dev.connection_request_pass,
            )
            .await
            .unwrap_or_else(|e| format!("Queued ({e})"))
        } else {
            "Queued".to_string()
        };
        return (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({
                "_id": "",
                "device": id,
                "name": name,
                "status": "queued",
                "summon": summon
            })),
        );
    }
    let (task_type, payload) = match name {
        "getParameterValues" => {
            let paths: Vec<String> = match body.get("parameterNames") {
                Some(Value::Array(arr)) => arr
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .filter(|s| !s.trim().is_empty())
                    .collect(),
                Some(Value::String(s)) if !s.trim().is_empty() => vec![s.clone()],
                _ => Vec::new(),
            };
            ("get_params", serde_json::json!({ "paths": paths }))
        }
        "refreshObject" => {
            let raw_obj = body["objectName"].as_str().unwrap_or("").trim();
            let obj = if raw_obj.is_empty() {
                if dev.data_model == "TR-181" { "Device." } else { "InternetGatewayDevice." }
            } else {
                raw_obj
            };
            ("get_params", serde_json::json!({ "paths": [obj] }))
        }
        "addObject" => {
            let obj = body["objectName"].as_str().unwrap_or("");
            ("add_object", serde_json::json!({ "object_name": obj }))
        }
        "deleteObject" => {
            let obj = body["objectName"].as_str().unwrap_or("");
            ("delete_object", serde_json::json!({ "object_name": obj }))
        }
        "getParameterNames" => {
            let path = body["parameterPath"]
                .as_str()
                .or_else(|| body["parameterNames"].as_array().and_then(|a| a.first()).and_then(|v| v.as_str()))
                .or_else(|| body["objectName"].as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(if dev.data_model == "TR-181" { "Device." } else { "InternetGatewayDevice." });
            let next_level = body["nextLevel"]
                .as_bool()
                .or_else(|| body["nextLevel"].as_i64().map(|v| v != 0))
                .unwrap_or(true);
            (
                "get_names",
                serde_json::json!({ "path": path, "next_level": next_level }),
            )
        }
        "getParameterAttributes" => {
            let mut names: Vec<String> = Vec::new();
            if let Some(arr) = body["parameterNames"].as_array() {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        if !s.trim().is_empty() {
                            names.push(s.to_string());
                        }
                    }
                }
            } else if let Some(s) = body["parameterNames"].as_str() {
                if !s.trim().is_empty() {
                    names.push(s.to_string());
                }
            }
            ("get_attributes", serde_json::json!({ "names": names }))
        }
        "getRPCMethods" => ("get_rpc_methods", serde_json::json!({})),
        "scheduleInform" => {
            let delay = body["delaySeconds"]
                .as_u64()
                .or_else(|| body["delay_seconds"].as_u64())
                .unwrap_or(60)
                .clamp(1, 86400);
            ("schedule_inform", serde_json::json!({ "delay_seconds": delay }))
        }
        "scheduleDownload" => {
            let url = body["url"].as_str().unwrap_or("").trim();
            if url.is_empty() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "url firmware wajib diisi" })),
                );
            }
            let file_type = body["fileType"]
                .as_str()
                .or_else(|| body["file_type"].as_str())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("1 Firmware Upgrade Image");
            let size = body["fileSize"]
                .as_u64()
                .or_else(|| body["size"].as_u64())
                .unwrap_or(0);
            let delay_seconds = body["delaySeconds"]
                .as_u64()
                .or_else(|| body["delay_seconds"].as_u64())
                .unwrap_or(60)
                .clamp(1, 86400);
            (
                "schedule_download",
                serde_json::json!({
                    "file_type": file_type,
                    "url": url,
                    "size": size,
                    "delay_seconds": delay_seconds
                }),
            )
        }
        "cancelTransfer" => {
            let key = body["commandKey"]
                .as_str()
                .or_else(|| body["command_key"].as_str())
                .unwrap_or("")
                .trim();
            if key.is_empty() {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": "commandKey wajib diisi" })),
                );
            }
            (
                "cancel_transfer",
                serde_json::json!({ "command_key": key }),
            )
        }
        "setParameterAttributes" => {
            let source = body["parameterAttributes"]
                .as_array()
                .or_else(|| body["parameterList"].as_array());
            let mut attrs: Vec<serde_json::Value> = Vec::new();
            if let Some(arr) = source {
                for item in arr {
                    let name = item["name"]
                        .as_str()
                        .or_else(|| item["Name"].as_str())
                        .unwrap_or("")
                        .trim();
                    if name.is_empty() {
                        continue;
                    }
                    let notification_change = item["notificationChange"]
                        .as_bool()
                        .or_else(|| item["NotificationChange"].as_bool())
                        .or_else(|| item["notification_change"].as_bool())
                        .unwrap_or(false);
                    let notification = item["notification"]
                        .as_i64()
                        .or_else(|| item["Notification"].as_i64())
                        .unwrap_or(0);
                    let access_list: Vec<String> = item["accessList"]
                        .as_array()
                        .or_else(|| item["AccessList"].as_array())
                        .or_else(|| item["access_list"].as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                                .collect()
                        })
                        .unwrap_or_default();
                    attrs.push(serde_json::json!({
                        "name": name,
                        "notification_change": notification_change,
                        "notification": notification,
                        "access_list": access_list
                    }));
                }
            }
            ("set_attributes", serde_json::json!({ "attributes": attrs }))
        }
        "setParameterValues" => {
            // GenieACS format: parameterValues: [[name, value, type], ...]
            let mut list = Vec::new();
            if let Some(arr) = body["parameterValues"].as_array() {
                for item in arr {
                    if let Some(tuple) = item.as_array() {
                        let pname = tuple.first().and_then(|v| v.as_str()).unwrap_or("");
                        let pval = tuple
                            .get(1)
                            .map(|v| v.as_str().map(|s| s.to_string()).unwrap_or_else(|| v.to_string()))
                            .unwrap_or_default();
                        let ptype = tuple.get(2).and_then(|v| v.as_str()).unwrap_or("xsd:string");
                        if !pname.is_empty() {
                            list.push(serde_json::json!({ "name": pname, "value": pval, "type": ptype }));
                        }
                    }
                }
            }
            ("set_params", serde_json::json!({ "params": list }))
        }
        "reboot" => ("reboot", serde_json::json!({})),
        "factoryReset" => ("factory_reset", serde_json::json!({})),
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("Unsupported GenieACS task: {}", name) })),
            );
        }
    };

    let tid = match st.db.enqueue_task(&id, task_type, &payload) {
        Ok(tid) => tid,
        Err(e) => {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({ "error": e.to_string() })),
            );
        }
    };
    if q.contains_key("connection_request") {
        let _ = cwmp::summon_device(
            &dev.connection_request_url,
            &dev.connection_request_user,
            &dev.connection_request_pass,
        )
        .await;
    }

    (
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "_id": tid,
            "device": id,
            "name": name,
            "status": "queued"
        })),
    )
}

async fn nbi_add_tag(
    State(st): State<NbiState>,
    Path((id, tag)): Path<(String, String)>,
) -> impl IntoResponse {
    if let Ok(Some(mut d)) = st.db.get_device(&id) {
        if !d.tags.contains(&tag) {
            d.tags.push(tag);
            let _ = st.db.update_device_tags(&id, &d.tags);
        }
        return StatusCode::OK;
    }
    StatusCode::NOT_FOUND
}

async fn nbi_delete_tag(
    State(st): State<NbiState>,
    Path((id, tag)): Path<(String, String)>,
) -> impl IntoResponse {
    if let Ok(Some(mut d)) = st.db.get_device(&id) {
        d.tags.retain(|t| t != &tag);
        let _ = st.db.update_device_tags(&id, &d.tags);
        return StatusCode::OK;
    }
    StatusCode::NOT_FOUND
}


// High-level Nokia WAN request; never accept raw chained RPC payloads.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NokiaWanRequest {
    mode: String,
    vlan_id: u16,
    bind_interfaces: String,
    pppoe_user: Option<String>,
    pppoe_pass: Option<String>,
}

async fn nbi_add_nokia_wan(
    State(st): State<NbiState>,
    Path(id): Path<String>,
    Json(req): Json<NokiaWanRequest>,
) -> (StatusCode, Json<serde_json::Value>) {

    let reject = |status: StatusCode, message: &str| {
        (
            status,
            Json(serde_json::json!({
                "ok": false,
                "error": message
            })),
        )
    };

    let dev = match st.db.get_device(&id) {
        Ok(Some(dev)) => dev,
        Ok(None) => {
            return reject(
                StatusCode::NOT_FOUND,
                "Device not found"
            );
        }
        Err(_) => {
            return reject(
                StatusCode::BAD_GATEWAY,
                "Device lookup failed"
            );
        }
    };

    // Integration pilot: only the verified Nokia model/firmware.
    if !dev.model_name.eq_ignore_ascii_case("G-240W-L")
        || dev.software_version != "3FE46606CGBA08"
    {
        return reject(
            StatusCode::FORBIDDEN,
            "Native NBI WAN integration not enabled for this model/firmware"
        );
    }

    if req.vlan_id == 0
        || req.vlan_id == 900
        || req.vlan_id > 4094
    {
        return reject(
            StatusCode::BAD_REQUEST,
            "Invalid or protected VLAN"
        );
    }

    let (conn_mode, service_list) =
        match req.mode.as_str() {

            "pppoe" => ("IP_Routed", "INTERNET"),

            "bridge" => {
                if req.pppoe_user.is_some()
                    || req.pppoe_pass.is_some()
                {
                    return reject(
                        StatusCode::BAD_REQUEST,
                        "Bridge must not contain PPPoE credentials"
                    );
                }
                ("PPPoE_Bridged", "OTHER")
            }

            _ => {
                return reject(
                    StatusCode::BAD_REQUEST,
                    "Unsupported WAN mode"
                );
            }
        };

    let params = match st.db.get_device_params_map(&id) {
        Ok(params) => params,
        Err(_) => {
            return reject(
                StatusCode::BAD_GATEWAY,
                "WAN inventory unavailable"
            );
        }
    };

    let root =
        "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.";

    // The ONT determines the real instance via AddObjectResponse.
    // Choose an unused target number only to request a new WCD.
    let max_wcd = params.keys()
        .filter_map(|path| {
            let remainder = path.strip_prefix(root)?;
            let (number, _) = remainder.split_once('.')?;
            number.parse::<u32>().ok()
        })
        .max()
        .unwrap_or(0);

    let Some(wcd) = max_wcd.checked_add(1) else {
        return reject(
            StatusCode::CONFLICT,
            "WAN inventory invalid"
        );
    };

    let native = crate::api::AddWanReq {
        slot_type: "WANPPPConnection".to_string(),
        wan_conn_dev: Some(wcd),
        slot_index: Some(1),
        create_new_object: Some(true),
        conn_mode: conn_mode.to_string(),
        service_list: service_list.to_string(),
        vlan_id: Some(req.vlan_id.to_string()),
        pppoe_user: req.pppoe_user,
        pppoe_pass: req.pppoe_pass,
        bind_interfaces: Some(req.bind_interfaces),
        dhcp_enable: None,
    };

    let (status, mut response) =
        crate::api::enqueue_wan_config(st.db, id, native).await;

    if status == StatusCode::OK {
        response.0["task_status"] =
            serde_json::json!("queued");

        return (StatusCode::ACCEPTED, response);
    }

    (status, response)
}

async fn nbi_list_tasks(State(st): State<NbiState>) -> impl IntoResponse {
    let tasks = st.db.list_tasks(None).unwrap_or_default();
    let out: Vec<Value> = tasks
        .into_iter()
        .map(|t| {
            let name = match t.task_type.as_str() {
                "get_params" => "getParameterValues",
                "get_names" => "getParameterNames",
                "get_attributes" => "getParameterAttributes",
                "set_attributes" => "setParameterAttributes",
                "get_rpc_methods" => "getRPCMethods",
                "schedule_inform" => "scheduleInform",
                "schedule_download" => "scheduleDownload",
                "cancel_transfer" => "cancelTransfer",
                "set_params" => "setParameterValues",
                "add_object" => "addObject",
                "delete_object" => "deleteObject",
                "download" => "download",
                "reboot" => "reboot",
                "factory_reset" => "factoryReset",
                other => other,
            };
            serde_json::json!({
                "_id": t.id,
                "id": t.id,
                "device": t.device_id,
                "device_id": t.device_id,
                "name": name,
                "task_type": t.task_type,
                "status": t.status,
                "timestamp": t.created_at,
                "created_at": t.created_at,
                "result": t.result,
                "payload": t.payload,
            })
        })
        .collect();
    Json(out)
}

async fn nbi_delete_task(State(st): State<NbiState>, Path(id): Path<String>) -> impl IntoResponse {
    let _ = st.db.delete_task(&id);
    StatusCode::OK
}

async fn nbi_list_faults(State(st): State<NbiState>) -> impl IntoResponse {
    Json(st.db.list_faults().unwrap_or_default())
}

async fn nbi_delete_fault(State(st): State<NbiState>, Path(id): Path<String>) -> impl IntoResponse {
    let _ = st.db.delete_fault(&id);
    StatusCode::OK
}

async fn nbi_list_presets(State(st): State<NbiState>) -> impl IntoResponse {
    Json(st.db.list_presets().unwrap_or_default())
}

async fn nbi_put_preset(
    State(st): State<NbiState>,
    Path(id): Path<String>,
    Json(mut body): Json<Value>,
) -> impl IntoResponse {
    let p = PresetRecord {
        id,
        channel: body["channel"].as_str().unwrap_or("").to_string(),
        weight: body["weight"].as_i64().unwrap_or(0),
        precondition: body["precondition"].as_str().unwrap_or("").to_string(),
        events: body.get_mut("events").map(|v| v.take()).unwrap_or_else(|| serde_json::json!({})),
        configurations: body.get_mut("configurations").map(|v| v.take()).unwrap_or_else(|| serde_json::json!([])),
    };
    let _ = st.db.upsert_preset(&p);
    StatusCode::OK
}

async fn nbi_delete_preset(State(st): State<NbiState>, Path(id): Path<String>) -> impl IntoResponse {
    let _ = st.db.delete_preset(&id);
    StatusCode::OK
}

async fn nbi_list_provisions(State(st): State<NbiState>) -> impl IntoResponse {
    Json(st.db.list_provisions().unwrap_or_default())
}

async fn nbi_put_provision(
    State(st): State<NbiState>,
    Path(id): Path<String>,
    body: String,
) -> impl IntoResponse {
    let script = serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|v| v["script"].as_str().map(|s| s.to_string()))
        .unwrap_or(body);
    let _ = st.db.upsert_provision(&id, &script);
    StatusCode::OK
}

async fn nbi_delete_provision(State(st): State<NbiState>, Path(id): Path<String>) -> impl IntoResponse {
    let _ = st.db.delete_provision(&id);
    StatusCode::OK
}

async fn nbi_list_vparams(State(st): State<NbiState>) -> impl IntoResponse {
    Json(st.db.list_virtual_parameters().unwrap_or_default())
}

async fn nbi_put_vparam(
    State(st): State<NbiState>,
    Path(id): Path<String>,
    body: String,
) -> impl IntoResponse {
    let script = serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|v| v["script"].as_str().map(|s| s.to_string()))
        .unwrap_or(body);
    let _ = st.db.upsert_virtual_parameter(&id, &script);
    StatusCode::OK
}

async fn nbi_delete_vparam(State(st): State<NbiState>, Path(id): Path<String>) -> impl IntoResponse {
    let _ = st.db.delete_virtual_parameter(&id);
    StatusCode::OK
}

async fn nbi_list_files(State(st): State<NbiState>) -> impl IntoResponse {
    Json(st.db.list_acs_files().unwrap_or_default())
}

async fn nbi_get_file(Path(id): Path<String>) -> impl IntoResponse {
    let path = cwmp::files::file_path(&id);
    match tokio::fs::read(&path).await {
        Ok(bytes) => (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/octet-stream".to_string())],
            bytes,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "Firmware file not found").into_response(),
    }
}

async fn nbi_put_file(
    State(st): State<NbiState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let dir = cwmp::files::files_dir();
    let _ = tokio::fs::create_dir_all(&dir).await;
    let path = cwmp::files::file_path(&id);
    if tokio::fs::write(&path, &body).await.is_err() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": "Gagal menyimpan file firmware" })),
        )
            .into_response();
    }
    let h = |k: &str| {
        headers
            .get(k)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string()
    };
    let rec = AcsFileRecord {
        id,
        file_type: {
            let ft = h("fileType");
            if ft.is_empty() { "1 Firmware Upgrade Image".into() } else { ft }
        },
        oui: h("oui"),
        product_class: h("productClass"),
        version: h("version"),
        size: body.len() as i64,
    };
    let _ = st.db.upsert_acs_file(&rec);
    StatusCode::CREATED.into_response()
}

async fn nbi_delete_file(State(st): State<NbiState>, Path(id): Path<String>) -> impl IntoResponse {
    let _ = tokio::fs::remove_file(cwmp::files::file_path(&id)).await;
    let _ = st.db.delete_acs_file(&id);
    StatusCode::OK
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::DeviceRecord;

    fn sample_device() -> DeviceRecord {
        DeviceRecord {
            id: "949869-F670L-TEST".into(),
            oui: "949869".into(),
            manufacturer: "ZTE".into(),
            product_class: "F670L".into(),
            model_name: "F670L".into(),
            serial_number: "4857544354455354".into(),
            software_version: "V1".into(),
            hardware_version: "H1".into(),
            data_model: "TR-098".into(),
            vendor_profile: "zte".into(),
            connection_request_url: "http://192.168.1.10:58000/x".into(),
            connection_request_user: "acs".into(),
            connection_request_pass: "acs123".into(),
            ip_address: "192.168.1.10".into(),
            last_inform: String::new(),
            inform_events: String::new(),
            tags: vec![],
            rx_power: Some(-20.5),
            tx_power: Some(2.1),
            temperature: Some(45.0),
            pon_mode: "GPON".into(),
            wlan_ssid: "SSID".into(),
            wlan_password: "password123".into(),
            pppoe_username: "user@isp".into(),
            pppoe_ip: "10.0.0.2".into(),
            wan_mac: "AA:BB:CC:DD:EE:FF".into(),
            vlan_id: "100".into(),
            active_devices: 3,
            uptime_seconds: 90_061,
        }
    }

    #[test]
    fn native_virtual_params_map_imported_scripts() {
        let d = sample_device();
        let params = vec![
            (
                "InternetGatewayDevice.DeviceInfo.X_CU_SerialNumber".to_string(),
                "CC:DD:EE:FF:00:11".to_string(),
                "xsd:string".to_string(),
                false,
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.MACAddress"
                    .to_string(),
                "11:22:33:44:55:66".to_string(),
                "xsd:string".to_string(),
                false,
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.Password"
                    .to_string(),
                "pppoe-secret".to_string(),
                "xsd:string".to_string(),
                false,
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.Uptime"
                    .to_string(),
                "3600".to_string(),
                "xsd:unsignedInt".to_string(),
                false,
            ),
        ];
        let bytes = render_device_json(&d, &params, &NbiProjection::parse(None)).unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        let vp = json["VirtualParameters"].as_object().unwrap();
        let val = |k: &str| vp.get(k).and_then(|v| v["_value"].as_str()).unwrap_or("");
        assert_eq!(val("IPTR069"), "192.168.1.10");
        assert_eq!(val("PonMac"), "CC:DD:EE:FF:00:11");
        assert_eq!(val("pppoeMac"), "11:22:33:44:55:66");
        assert_eq!(val("pppoePassword"), "pppoe-secret");
        assert_eq!(val("getSerialNumber"), "HWTC54455354");
        assert_eq!(val("getdeviceuptime"), "1d 01:01:01");
        assert_eq!(val("getpppuptime"), "0d 01:00:00");
        assert_eq!(val("getponmode"), "GPON");
        assert_eq!(val("pppoeUsername2"), "user@isp");
    }

    #[test]
    fn projection_limits_metadata_virtual_params_and_parameter_subtree() {
        let d = sample_device();
        let params = vec![
            (
                "InternetGatewayDevice.DeviceInfo.SoftwareVersion".to_string(),
                "V1".to_string(),
                "xsd:string".to_string(),
                false,
            ),
            (
                "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1.Username"
                    .to_string(),
                "user@isp".to_string(),
                "xsd:string".to_string(),
                false,
            ),
        ];
        let projection = NbiProjection::parse(Some(
            "_lastInform,VirtualParameters.RXPower,VirtualParameters.PonMac,InternetGatewayDevice.DeviceInfo",
        ));
        let bytes = render_device_json(&d, &params, &projection).unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["_id"], "949869-F670L-TEST");
        assert_eq!(json["_lastInform"], "");
        assert!(json.get("_tags").is_none());
        assert!(json.get("_deviceId").is_none());
        assert_eq!(json["VirtualParameters"]["RXPower"]["_value"], "-20.50");
        assert!(json["VirtualParameters"].get("TXPower").is_none());
        assert_eq!(
            json["VirtualParameters"]["PonMac"]["_value"],
            "AA:BB:CC:DD:EE:FF"
        );
        assert_eq!(
            json["InternetGatewayDevice"]["DeviceInfo"]["SoftwareVersion"]["_value"],
            "V1"
        );
        assert!(json["InternetGatewayDevice"].get("WANDevice").is_none());
    }

    #[test]
    fn projection_detects_when_device_parameters_are_needed() {
        assert!(!NbiProjection::parse(Some("_id,_lastInform,VirtualParameters.RXPower"))
            .needs_device_params());
        assert!(
            NbiProjection::parse(Some("_id,VirtualParameters.PonMac")).needs_device_params()
        );
        assert!(NbiProjection::parse(Some(
            "_id,InternetGatewayDevice.DeviceInfo.SoftwareVersion"
        ))
        .needs_device_params());
        assert!(NbiProjection::parse(None).needs_device_params());
    }

    #[test]
    fn query_param_requirement_detection_handles_cached_and_logical_fields() {
        assert!(!query_needs_params(&serde_json::json!({
            "_id": "x",
            "InternetGatewayDevice.DeviceInfo.SoftwareVersion": "V1"
        })));
        assert!(query_needs_params(&serde_json::json!({
            "InternetGatewayDevice.DeviceInfo.X_CustomParam": "x"
        })));
        assert!(query_needs_params(&serde_json::json!({
            "$or": [
                { "_id": "a" },
                { "VirtualParameters.PonMac": "AA:BB" }
            ]
        })));
        assert!(!query_needs_params(&serde_json::json!({
            "$and": [
                { "_id": "a" },
                { "VirtualParameters.RXPower": "-20.5" }
            ]
        })));
    }

    #[test]
    fn query_sql_pushdown_translates_common_fields_and_keeps_residual() {
        let full = translate_nbi_query_partial(&serde_json::json!({
            "_id": "dev-1",
            "_deviceId._SerialNumber": "SN1",
            "VirtualParameters.activedevices": "3",
            "InternetGatewayDevice.DeviceInfo.SoftwareVersion": {
                "$in": ["V1", "V2"]
            }
        }));
        assert_eq!(full.clauses.len(), 4);
        assert_eq!(full.values.len(), 5);
        assert!(full.residual.is_none());

        let mixed = translate_nbi_query_partial(&serde_json::json!({
            "_id": "dev-1",
            "InternetGatewayDevice.DeviceInfo.X_CustomParam": "x"
        }));
        assert_eq!(mixed.clauses.len(), 1);
        assert!(mixed.residual.is_some());

        let regex = translate_nbi_query_partial(&serde_json::json!({
            "_deviceId._SerialNumber": { "$regex": "^SN" }
        }));
        assert!(regex.clauses.is_empty());
        assert!(regex.residual.is_some());

        let logical = translate_nbi_query_partial(&serde_json::json!({
            "$or": [
                { "_id": "a" },
                { "_deviceId._Manufacturer": "ZTE" }
            ]
        }));
        assert_eq!(logical.clauses.len(), 1);
        assert!(logical.residual.is_none());
    }

    #[test]
    fn prepare_nbi_list_handles_sql_pushdown_and_residual_filters() {
        use crate::db::Db;
        let path = std::env::temp_dir().join(format!(
            "rust-acs-nbi-prep-test-{}-{}.db",
            std::process::id(),
            crate::db::now_rfc3339().replace(':', "-")
        ));
        let db = Db::open(path.to_str().unwrap()).unwrap();
        let mut a = sample_device();
        a.id = "dev-a".into();
        a.manufacturer = "ZTE".into();
        a.serial_number = "SN-A".into();
        a.active_devices = 3;
        a.software_version = "V1".into();
        let mut b = sample_device();
        b.id = "dev-b".into();
        b.manufacturer = "Huawei".into();
        b.serial_number = "SN-B".into();
        b.active_devices = 1;
        b.software_version = "V2".into();
        let mut c = sample_device();
        c.id = "dev-c".into();
        c.manufacturer = "ZTE".into();
        c.serial_number = "SN-C".into();
        c.active_devices = 0;
        c.software_version = "V2".into();
        let params = |version: &str| {
            let mut map = HashMap::new();
            map.insert(
                "InternetGatewayDevice.DeviceInfo.SoftwareVersion".to_string(),
                (version.to_string(), "xsd:string".to_string()),
            );
            map
        };
        db.upsert_device_inform(&a, &params("V1")).unwrap();
        db.upsert_device_inform(&b, &params("V2")).unwrap();
        db.upsert_device_inform(&c, &params("V2")).unwrap();

        let run = |query: Value| {
            prepare_nbi_list(&db, Some(&query), 0, usize::MAX, Some("_id"))
                .unwrap()
        };
        let exact = run(serde_json::json!({ "_id": "dev-a" }));
        assert_eq!(exact.total, 1);
        assert_eq!(exact.selected[0].id, "dev-a");

        let ne = run(serde_json::json!({ "_id": { "$ne": "dev-a" } }));
        assert_eq!(ne.total, 2);
        assert!(ne.selected.iter().all(|d| d.id != "dev-a"));

        let combinations = run(serde_json::json!({
            "_deviceId._Manufacturer": "ZTE",
            "InternetGatewayDevice.DeviceInfo.SoftwareVersion": "V2"
        }));
        assert_eq!(combinations.total, 1);
        assert_eq!(combinations.selected[0].id, "dev-c");

        let active = run(serde_json::json!({
            "VirtualParameters.activedevices": { "$in": ["1", "3"] }
        }));
        assert_eq!(active.total, 2);

        // Regex is not pushed to SQLite, but the supported manufacturer filter
        // is pushed first and the residual regex still filters the result.
        let mixed = run(serde_json::json!({
            "_id": { "$regex": "^dev-[ab]$" },
            "_deviceId._Manufacturer": "ZTE"
        }));
        assert_eq!(mixed.total, 1);
        assert_eq!(mixed.selected[0].id, "dev-a");

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn coalesced_buffer_concatenates_devices_as_valid_json() {
        let d1 = sample_device();
        let mut d2 = sample_device();
        d2.id = "949869-F670L-TEST-2".into();
        let projection = NbiProjection::parse(Some("_id,_lastInform,_deviceId"));
        let mut buf = vec![b'['];
        write_device_json(&mut buf, &d1, &[], &projection).unwrap();
        buf.push(b',');
        write_device_json(&mut buf, &d2, &[], &projection).unwrap();
        buf.push(b']');
        let out: Value = serde_json::from_slice(&buf).unwrap();
        assert_eq!(out.as_array().unwrap().len(), 2);
        assert_eq!(out[0]["_id"], "949869-F670L-TEST");
        assert_eq!(out[1]["_id"], "949869-F670L-TEST-2");
    }
}
