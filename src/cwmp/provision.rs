//! Native provisioning engine for presets/provisions.
//!
//! GenieACS provisions are arbitrary JavaScript. Rust-ACS executes a safe,
//! native subset driven by preset events + preconditions + configuration
//! actions, plus built-in native handlers for common provision names that
//! exist in imported production configurations.

use super::paths::resolve_path_for_model;
use super::xml::CwmpInform;
use super::{get_unsupported_set_params, get_unsupported_subtrees, CwmpState};
use crate::db::{Db, DeviceRecord, PresetRecord};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Default)]
pub struct ProvisionOutcome {
    pub inform_provision_handled: bool,
}

struct EngineCtx<'a> {
    state: &'a CwmpState,
    db: &'a Db,
    device_id: &'a str,
    record: &'a DeviceRecord,
    data_model: &'a str,
    inf: &'a CwmpInform,
    merged: &'a HashMap<String, String>,
    settings: &'a HashMap<String, String>,
}

#[derive(Default)]
struct ActionPlan {
    set_params: Vec<Value>,
    set_names: HashSet<String>,
    get_paths: Vec<String>,
    tags_add: Vec<String>,
    tags_remove: Vec<String>,
    tasks: Vec<(&'static str, Value)>,
}

impl ActionPlan {
    fn is_empty(&self) -> bool {
        self.set_params.is_empty()
            && self.get_paths.is_empty()
            && self.tags_add.is_empty()
            && self.tags_remove.is_empty()
            && self.tasks.is_empty()
    }

    fn add_set(&mut self, ctx: &EngineCtx, name: &str, value: &str, xsd_type: &str) {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.ends_with('.') {
            return;
        }
        let resolved = resolve_path_for_model(ctx.data_model, trimmed);
        if self.set_names.contains(&resolved) {
            return;
        }
        if let Some(existing) = ctx.merged.get(&resolved) {
            if values_equal(existing, xsd_type, value) {
                return;
            }
        }
        self.set_names.insert(resolved.clone());
        self.set_params.push(json!({
            "name": resolved,
            "value": value,
            "type": if xsd_type.is_empty() { "xsd:string" } else { xsd_type }
        }));
    }

    fn add_refresh(&mut self, ctx: &EngineCtx, path: &str) {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return;
        }
        let resolved = resolve_path_for_model(ctx.data_model, trimmed);
        if !self.get_paths.iter().any(|p| p == &resolved) {
            self.get_paths.push(resolved);
        }
    }

    fn merge(&mut self, other: ActionPlan) {
        for item in other.set_params {
            let name = item["name"].as_str().unwrap_or("").to_string();
            if self.set_names.insert(name) {
                self.set_params.push(item);
            }
        }
        for path in other.get_paths {
            if !self.get_paths.iter().any(|p| p == &path) {
                self.get_paths.push(path);
            }
        }
        self.tags_add.extend(other.tags_add);
        self.tags_remove.extend(other.tags_remove);
        self.tasks.extend(other.tasks);
    }
}

fn values_equal(existing: &str, xsd_type: &str, target: &str) -> bool {
    let e = existing.trim();
    let t = target.trim();
    if e == t {
        return true;
    }
    let ty = xsd_type.to_ascii_lowercase();
    if ty.contains("boolean") {
        if let (Some(a), Some(b)) = (parse_bool(e), parse_bool(t)) {
            return a == b;
        }
    }
    if ty.contains("int") || ty.contains("unsigned") || ty.contains("long") {
        if let (Ok(a), Ok(b)) = (e.parse::<i64>(), t.parse::<i64>()) {
            return a == b;
        }
    }
    false
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" => Some(true),
        "false" | "0" => Some(false),
        _ => None,
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

// ---------------------------------------------------------------------------
// Event + precondition matching
// ---------------------------------------------------------------------------

fn event_key_matches(key: &str, inform_events: &[String]) -> bool {
    let key_upper = key.trim().to_ascii_uppercase();
    if key_upper.is_empty() {
        return true;
    }
    let mapped: Vec<String> = match key_upper.as_str() {
        "PERIODIC" => vec!["2 PERIODIC".to_string()],
        "BOOTSTRAP" => vec!["0 BOOTSTRAP".to_string()],
        "BOOT" => vec!["1 BOOT".to_string()],
        "VALUE CHANGE" => vec!["4 VALUE CHANGE".to_string()],
        "CONNECTION REQUEST" => vec!["6 CONNECTION REQUEST".to_string()],
        "TRANSFER COMPLETE" => vec!["7 TRANSFER COMPLETE".to_string()],
        "DIAGNOSTICS COMPLETE" => vec!["8 DIAGNOSTICS COMPLETE".to_string()],
        "SCHEDULE INFORM" => vec!["M SCHEDULEINFORM".to_string()],
        "REBOOT" => vec!["M Reboot".to_string()],
        _ => vec![key_upper.clone()],
    };
    inform_events.iter().any(|ev| {
        let e = ev.trim().to_ascii_uppercase();
        mapped.iter().any(|needle| {
            let n = needle.trim().to_ascii_uppercase();
            if n == e {
                return true;
            }
            // Event codes like "2 PERIODIC" may be prefixed by the CPE, e.g. "2 PERIODIC ".
            if n.split_whitespace().count() > 1 && (e == n || e.starts_with(&(n.clone() + " "))) {
                return true;
            }
            if n.split_whitespace().count() == 1 {
                return e.split_whitespace().any(|word| word == n);
            }
            false
        })
    })
}

fn preset_events_match(preset: &PresetRecord, inform_events: &[String]) -> bool {
    let Some(map) = preset.events.as_object() else {
        return true;
    };
    if map.is_empty() {
        // GenieACS empty events map means "on any Inform"; state comparisons
        // and cooldown in the engine make this safe without flooding tasks.
        return true;
    }
    for (key, value) in map {
        if value.as_bool().unwrap_or(false) && event_key_matches(key, inform_events) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Ident(String),
    Str(String),
    Op(String),
    And,
    Or,
    LParen,
    RParen,
}

fn tokenize_precondition(expr: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let chars: Vec<char> = expr.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '(' {
            out.push(Token::LParen);
            i += 1;
            continue;
        }
        if c == ')' {
            out.push(Token::RParen);
            i += 1;
            continue;
        }
        if c == '"' || c == '\'' {
            let quote = c;
            i += 1;
            let mut s = String::new();
            while i < chars.len() {
                let ch = chars[i];
                if ch == '\\' && i + 1 < chars.len() {
                    s.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if ch == quote {
                    i += 1;
                    break;
                }
                s.push(ch);
                i += 1;
            }
            out.push(Token::Str(s));
            continue;
        }
        if c == '<' || c == '>' || c == '=' || c == '!' {
            let mut op = c.to_string();
            if i + 1 < chars.len() {
                let next = chars[i + 1];
                if (c == '<' && next == '>')
                    || (c == '!' && next == '=')
                    || (c == '=' && next == '=')
                    || (c == '<' && next == '=')
                    || (c == '>' && next == '=')
                {
                    op.push(next);
                    i += 2;
                } else {
                    i += 1;
                }
            } else {
                i += 1;
            }
            out.push(Token::Op(op));
            continue;
        }
        let mut word = String::new();
        while i < chars.len() {
            let ch = chars[i];
            if ch.is_whitespace() || matches!(ch, '(' | ')' | '"' | '\'' | '<' | '>' | '=' | '!') {
                break;
            }
            word.push(ch);
            i += 1;
        }
        if word.eq_ignore_ascii_case("AND") || word == "&&" {
            out.push(Token::And);
        } else if word.eq_ignore_ascii_case("OR") || word == "||" {
            out.push(Token::Or);
        } else if !word.is_empty() {
            out.push(Token::Ident(word));
        }
    }
    out
}

struct PreconditionParser {
    tokens: Vec<Token>,
    pos: usize,
    ctx: EvalContext,
}

#[derive(Clone)]
struct EvalContext {
    manufacturer: String,
    product_class: String,
    oui: String,
    serial_number: String,
    device_id: String,
    model_name: String,
    software_version: String,
    hardware_version: String,
    params: HashMap<String, String>,
}

impl PreconditionParser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn eat(&mut self) -> Option<Token> {
        let t = self.tokens.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn parse_or(&mut self) -> Result<bool, ()> {
        let mut value = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.eat();
            let rhs = self.parse_and()?;
            value = value || rhs;
        }
        Ok(value)
    }

    fn parse_and(&mut self) -> Result<bool, ()> {
        let mut value = self.parse_atom()?;
        while matches!(self.peek(), Some(Token::And)) {
            self.eat();
            let rhs = self.parse_atom()?;
            value = value && rhs;
        }
        Ok(value)
    }

    fn parse_atom(&mut self) -> Result<bool, ()> {
        if matches!(self.peek(), Some(Token::LParen)) {
            self.eat();
            let value = self.parse_or()?;
            if !matches!(self.eat(), Some(Token::RParen)) {
                return Err(());
            }
            return Ok(value);
        }
        let field = match self.eat() {
            Some(Token::Ident(v)) | Some(Token::Str(v)) => v,
            _ => return Err(()),
        };
        let op = match self.eat() {
            Some(Token::Op(op)) => op,
            _ => return Err(()),
        };
        let expected = match self.eat() {
            Some(Token::Str(v)) | Some(Token::Ident(v)) => v,
            _ => return Err(()),
        };
        let actual = self.ctx.resolve(&field);
        let lhs = actual.trim();
        let rhs = expected.trim();
        match op.as_str() {
            "=" | "==" => Ok(lhs == rhs),
            "<>" | "!=" => Ok(lhs != rhs),
            _ => Ok(false),
        }
    }
}

impl EvalContext {
    fn resolve(&self, field: &str) -> String {
        match field.trim() {
            "DeviceID.Manufacturer"
            | "InternetGatewayDevice.DeviceInfo.Manufacturer"
            | "Device.DeviceInfo.Manufacturer" => self.manufacturer.clone(),
            "DeviceID.ProductClass"
            | "InternetGatewayDevice.DeviceInfo.ProductClass"
            | "Device.DeviceInfo.ProductClass" => self.product_class.clone(),
            "DeviceID.OUI" | "InternetGatewayDevice.DeviceInfo.OUI" => self.oui.clone(),
            "DeviceID.SerialNumber"
            | "InternetGatewayDevice.DeviceInfo.SerialNumber"
            | "Device.DeviceInfo.SerialNumber" => self.serial_number.clone(),
            "DeviceID.ID" => self.device_id.clone(),
            "InternetGatewayDevice.DeviceInfo.ModelName" | "Device.DeviceInfo.ModelName" => {
                self.model_name.clone()
            }
            "InternetGatewayDevice.DeviceInfo.SoftwareVersion"
            | "Device.DeviceInfo.SoftwareVersion" => self.software_version.clone(),
            "InternetGatewayDevice.DeviceInfo.HardwareVersion"
            | "Device.DeviceInfo.HardwareVersion" => self.hardware_version.clone(),
            other => self
                .params
                .get(other)
                .cloned()
                .unwrap_or_default(),
        }
    }
}

fn precondition_matches(precondition: &str, ctx: &EngineCtx) -> bool {
    precondition_matches_for(precondition, ctx.record, ctx.device_id, ctx.inf, ctx.merged)
}

fn precondition_matches_for(
    precondition: &str,
    record: &DeviceRecord,
    device_id: &str,
    inf: &CwmpInform,
    merged: &HashMap<String, String>,
) -> bool {
    let expr = precondition.trim();
    if expr.is_empty() {
        return true;
    }
    let tokens = tokenize_precondition(expr);
    if tokens.is_empty() {
        return true;
    }
    let eval_ctx = EvalContext {
        manufacturer: if record.manufacturer.is_empty() {
            inf.manufacturer.clone()
        } else {
            record.manufacturer.clone()
        },
        product_class: record.product_class.clone(),
        oui: record.oui.clone(),
        serial_number: record.serial_number.clone(),
        device_id: device_id.to_string(),
        model_name: record.model_name.clone(),
        software_version: record.software_version.clone(),
        hardware_version: record.hardware_version.clone(),
        params: merged.clone(),
    };
    let mut parser = PreconditionParser {
        tokens,
        pos: 0,
        ctx: eval_ctx,
    };
    match parser.parse_or() {
        Ok(value) if parser.pos >= parser.tokens.len() => value,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Engine entry point
// ---------------------------------------------------------------------------

pub fn run_inform_presets(
    state: &CwmpState,
    device_id: &str,
    record: &DeviceRecord,
    data_model: &str,
    inf: &CwmpInform,
    merged: &HashMap<String, String>,
    settings: &HashMap<String, String>,
) -> ProvisionOutcome {
    let mut outcome = ProvisionOutcome::default();
    let ctx = EngineCtx {
        state,
        db: &state.db,
        device_id,
        record,
        data_model,
        inf,
        merged,
        settings,
    };
    let presets = match state.db.list_presets() {
        Ok(items) => items,
        Err(_) => return outcome,
    };
    let base_cooldown: i64 = settings
        .get("provision_cooldown_seconds")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|v| *v >= 0)
        .unwrap_or(60);
    let boot_event = inf.events.iter().any(|ev| {
        let up = ev.to_ascii_uppercase();
        up.contains("BOOTSTRAP") || up.starts_with("1 ")
    });
    let now = now_secs();
    let mut pending_settings: HashMap<String, String> = HashMap::new();
    let mut combined = ActionPlan::default();
    let mut contributing_presets: Vec<String> = Vec::new();

    for preset in presets {
        if !preset_events_match(&preset, &inf.events)
            || !precondition_matches(&preset.precondition, &ctx)
        {
            continue;
        }
        if preset
            .configurations
            .as_array()
            .map(|arr| {
                arr.iter().any(|cfg| {
                    cfg["type"].as_str() == Some("provision")
                        && cfg["name"].as_str() == Some("inform")
                })
            })
            .unwrap_or(false)
        {
            outcome.inform_provision_handled = true;
        }
        let has_refresh_provision = preset
            .configurations
            .as_array()
            .map(|arr| {
                arr.iter().any(|cfg| {
                    cfg["type"].as_str() == Some("provision")
                        && matches!(
                            cfg["name"].as_str().unwrap_or(""),
                            "default" | "bootstrap"
                        )
                })
            })
            .unwrap_or(false);
        let cooldown = if has_refresh_provision {
            base_cooldown.max(3600)
        } else {
            base_cooldown
        };
        let last_key = format!("preset_last_run::{}::{}", device_id, preset.id);
        if !boot_event && cooldown > 0 {
            let last = pending_settings
                .get(&last_key)
                .and_then(|v| v.parse::<i64>().ok())
                .or_else(|| {
                    ctx.db
                        .get_setting(&last_key)
                        .ok()
                        .flatten()
                        .and_then(|v| v.trim().parse::<i64>().ok())
                });
            if let Some(last) = last {
                if now.saturating_sub(last) < cooldown {
                    continue;
                }
            }
        }

        let mut plan = ActionPlan::default();
        if let Some(configs) = preset.configurations.as_array() {
            for cfg in configs {
                apply_configuration(&ctx, &preset, cfg, &mut plan, &mut outcome);
            }
        }
        if !plan.is_empty() {
            combined.merge(plan);
            contributing_presets.push(last_key);
        }
    }

    if !combined.is_empty() && apply_plan(state, device_id, &mut combined) {
        for key in contributing_presets {
            pending_settings.insert(key, now.to_string());
        }
    }
    if !pending_settings.is_empty() {
        let _ = state.db.save_settings(&pending_settings);
    }
    outcome
}

fn apply_configuration(
    ctx: &EngineCtx,
    _preset: &PresetRecord,
    cfg: &Value,
    plan: &mut ActionPlan,
    outcome: &mut ProvisionOutcome,
) {
    match cfg["type"].as_str().unwrap_or("") {
        "provision" => {
            if let Some(name) = cfg["name"].as_str() {
                handle_native_provision(ctx, name, cfg, plan, outcome);
            }
        }
        "value" => {
            if let (Some(name), Some(value)) = (cfg["name"].as_str(), cfg["value"].as_str()) {
                let typ = cfg["type_name"]
                    .as_str()
                    .or_else(|| cfg["xsd_type"].as_str())
                    .unwrap_or("xsd:string");
                plan.add_set(ctx, name, value, typ);
            }
        }
        "set" | "set_params" => {
            if let Some(arr) = cfg["params"].as_array() {
                for item in arr {
                    if let (Some(name), Some(value)) =
                        (item["name"].as_str(), item["value"].as_str())
                    {
                        let typ = item["type"].as_str().unwrap_or("xsd:string");
                        plan.add_set(ctx, name, value, typ);
                    }
                }
            } else if let Some(map) = cfg["params"].as_object() {
                for (name, value) in map {
                    if let Some(v) = value.as_str() {
                        plan.add_set(ctx, name, v, "xsd:string");
                    } else {
                        plan.add_set(ctx, name, &value.to_string(), "xsd:string");
                    }
                }
            }
        }
        "refresh" | "get_params" => {
            if let Some(paths) = cfg["paths"].as_array() {
                for path in paths {
                    if let Some(p) = path.as_str() {
                        plan.add_refresh(ctx, p);
                    }
                }
            } else if let Some(path) = cfg["path"].as_str() {
                plan.add_refresh(ctx, path);
            }
        }
        "add_tag" => {
            if let Some(tag) = cfg["tag"].as_str().or_else(|| cfg["name"].as_str()) {
                if !tag.trim().is_empty() {
                    plan.tags_add.push(tag.trim().to_string());
                }
            }
        }
        "remove_tag" | "delete_tag" => {
            if let Some(tag) = cfg["tag"].as_str().or_else(|| cfg["name"].as_str()) {
                if !tag.trim().is_empty() {
                    plan.tags_remove.push(tag.trim().to_string());
                }
            }
        }
        "reboot" => plan.tasks.push(("reboot", json!({}))),
        "factory_reset" => plan.tasks.push(("factory_reset", json!({}))),
        "download" => {
            let url = cfg["url"].as_str().unwrap_or("").trim();
            if !url.is_empty() {
                plan.tasks.push((
                    "download",
                    json!({
                        "file_type": cfg["file_type"].as_str().unwrap_or("1 Firmware Upgrade Image"),
                        "url": url,
                        "size": cfg["size"].as_u64().unwrap_or(0)
                    }),
                ));
            }
        }
        _ => {}
    }
}

fn handle_native_provision(
    ctx: &EngineCtx,
    name: &str,
    cfg: &Value,
    plan: &mut ActionPlan,
    outcome: &mut ProvisionOutcome,
) {
    match name {
        "bootstrap" => {
            if ctx.settings.get("auto_refresh_enabled").map(|v| v == "false").unwrap_or(false) {
                add_refresh_subtrees(ctx, plan);
            }
        }
        "default" => {
            // Native default: ensure refresh when auto-refresh is disabled.
            // Remote-WAN ACL side effects from legacy JS are security-sensitive
            // and intentionally not executed without explicit admin action.
            if ctx.settings.get("auto_refresh_enabled").map(|v| v == "false").unwrap_or(false) {
                add_refresh_subtrees(ctx, plan);
            }
        }
        "inform" => {
            outcome.inform_provision_handled = true;
            handle_inform_provision(ctx, plan);
        }
        "dns" => handle_dns_provision(ctx, name, cfg, plan),
        "disable_netsphere" => handle_disable_netsphere(ctx, plan),
        "useradmin" => {
            // Native User tab / bulk accounts handle this; legacy provision is a no-op.
        }
        other => {
            tracing::debug!(
                "Provision native '{}' belum didukung; script JS diabaikan",
                other
            );
        }
    }
}

fn add_refresh_subtrees(ctx: &EngineCtx, plan: &mut ActionPlan) {
    let unsupported = get_unsupported_subtrees(ctx.db, ctx.device_id);
    for subtree in ctx.state.vendor.refresh_subtrees_for_device(
        ctx.data_model, &ctx.record.model_name, &ctx.record.software_version
    ) {
        if !unsupported.contains(&subtree) {
            plan.add_refresh(ctx, &subtree);
        }
    }
}

fn handle_inform_provision(ctx: &EngineCtx, plan: &mut ActionPlan) {
    let igd_prefix = "InternetGatewayDevice.ManagementServer";
    let dev_prefix = "Device.ManagementServer";
    let igd_interval = format!("{}.PeriodicInformInterval", igd_prefix);
    let dev_interval = format!("{}.PeriodicInformInterval", dev_prefix);
    let use_tr181 = ctx.merged.contains_key(&dev_interval)
        || (ctx.data_model == "TR-181" && !ctx.merged.contains_key(&igd_interval));
    let prefix = if use_tr181 { dev_prefix } else { igd_prefix };
    let interval: u32 = ctx
        .settings
        .get("periodic_inform_interval")
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|v| (30..=86400).contains(v))
        .unwrap_or(60);
    let auto_cr = ctx
        .settings
        .get("auto_cr_sync_enabled")
        .map(|v| v != "false")
        .unwrap_or(true);
    let cr_user = ctx
        .settings
        .get("cr_username")
        .filter(|v| !v.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| "acs".to_string());
    let cr_pass = ctx
        .settings
        .get("cr_password")
        .filter(|v| !v.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| "acs123".to_string());
    if auto_cr {
        let db_dev = ctx.db.get_device(ctx.device_id).ok().flatten();
        let cr_synced = db_dev
            .as_ref()
            .map(|d| d.connection_request_user == cr_user && d.connection_request_pass == cr_pass)
            .unwrap_or(false);
        if !cr_synced {
            plan.add_set(
                ctx,
                &format!("{}.ConnectionRequestUsername", prefix),
                &cr_user,
                "xsd:string",
            );
            plan.add_set(
                ctx,
                &format!("{}.ConnectionRequestPassword", prefix),
                &cr_pass,
                "xsd:string",
            );
        }
    }
    plan.add_set(
        ctx,
        &format!("{}.PeriodicInformEnable", prefix),
        "true",
        "xsd:boolean",
    );
    plan.add_set(
        ctx,
        &format!("{}.PeriodicInformInterval", prefix),
        &interval.to_string(),
        "xsd:unsignedInt",
    );
}

fn dns_from_config(ctx: &EngineCtx, name: &str, cfg: &Value) -> Option<String> {
    if let Some(args) = cfg.get("args") {
        if let Some(s) = args.get("servers").and_then(|v| v.as_str()) {
            let clean = s.trim();
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
        if let Some(arr) = args.get("servers").and_then(|v| v.as_array()) {
            let values: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect();
            if !values.is_empty() {
                return Some(values.join(","));
            }
        }
        if let Some(s) = args.as_str() {
            let clean = s.trim();
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    if let Some(s) = ctx
        .settings
        .get("provision_dns_servers")
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
    {
        return Some(s.to_string());
    }
    // Legacy compatibility for imported GenieACS JS provision: extract the
    // first comma-separated IPv4 list literal from the script.
    let script = ctx.db.get_provision_script(name).ok().flatten()?;
    extract_first_ipv4_list(&script)
}

fn extract_first_ipv4_list(script: &str) -> Option<String> {
    let re = Regex::new(
        r"\b(?:\d{1,3}\.){3}\d{1,3}(?:\s*,\s*(?:\d{1,3}\.){3}\d{1,3})+\b",
    )
    .ok()?;
    re.find(script)
        .map(|m| m.as_str().split(',').map(str::trim).collect::<Vec<_>>().join(","))
}

fn handle_dns_provision(ctx: &EngineCtx, name: &str, cfg: &Value, plan: &mut ActionPlan) {
    let Some(servers) = dns_from_config(ctx, name, cfg) else {
        return;
    };
    let igd_path = "InternetGatewayDevice.LANDevice.1.LANHostConfigManagement.DNSServers";
    let tr181_path = "Device.DHCPv4.Server.Pool.1.DNSServers";
    let path = if ctx.merged.contains_key(igd_path) {
        igd_path
    } else if ctx.merged.contains_key(tr181_path) {
        tr181_path
    } else if ctx.data_model == "TR-181" {
        tr181_path
    } else {
        igd_path
    };
    plan.add_set(ctx, path, &servers, "xsd:string");
}

fn handle_disable_netsphere(ctx: &EngineCtx, plan: &mut ActionPlan) {
    let entries: Vec<(String, String)> = ctx
        .merged
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (path, value) in entries {
        if !path.ends_with(".SSID") {
            continue;
        }
        if !path.contains(".WLANConfiguration.") && !path.starts_with("Device.WiFi.SSID.") {
            continue;
        }
        if !value.to_ascii_lowercase().contains("netsphere") {
            continue;
        }
        let enable_path = format!("{}.Enable", path.trim_end_matches(".SSID"));
        if let Some(current) = ctx.merged.get(&enable_path) {
            if parse_bool(current) == Some(false) {
                continue;
            }
        }
        plan.add_set(ctx, &enable_path, "false", "xsd:boolean");
    }
}

fn apply_plan(state: &CwmpState, device_id: &str, plan: &mut ActionPlan) -> bool {
    let mut applied = false;
    let unsupported = get_unsupported_set_params(&state.db, device_id);
    let params: Vec<Value> = plan
        .set_params
        .drain(..)
        .filter(|item| {
            let name = item["name"].as_str().unwrap_or("");
            !name.ends_with('.') && !unsupported.contains(name)
        })
        .collect();
    if !params.is_empty() {
        let has_pending_set = state
            .db
            .has_pending_task_type(device_id, "set_params")
            .unwrap_or(false);
        if !has_pending_set {
            match state.db.enqueue_task(
                device_id,
                "set_params",
                &json!({ "params": params }),
            ) {
                Ok(_) => applied = true,
                Err(e) => {
                    tracing::warn!("Gagal enqueue set_params provisioning {}: {}", device_id, e);
                }
            }
        }
    }

    if !plan.get_paths.is_empty() {
        let has_pending_get = state
            .db
            .has_pending_task_type(device_id, "get_params")
            .unwrap_or(false);
        if !has_pending_get {
            if state
                .db
                .enqueue_task(
                    device_id,
                    "get_params",
                    &json!({ "paths": plan.get_paths }),
                )
                .is_ok()
            {
                applied = true;
            }
        }
    }

    if !plan.tags_add.is_empty() || !plan.tags_remove.is_empty() {
        if let Ok(Some(mut dev)) = state.db.get_device(device_id) {
            let before = dev.tags.clone();
            for tag in &plan.tags_add {
                if !dev.tags.iter().any(|t| t == tag) {
                    dev.tags.push(tag.clone());
                }
            }
            dev.tags.retain(|t| !plan.tags_remove.iter().any(|r| r == t));
            if dev.tags != before {
                let _ = state.db.update_device_tags(device_id, &dev.tags);
                applied = true;
            }
        }
    }

    for (task_type, payload) in plan.tasks.drain(..) {
        match state.db.enqueue_task(device_id, task_type, &payload) {
            Ok(_) => applied = true,
            Err(e) => tracing::warn!(
                "Gagal enqueue provisioning task {} untuk {}: {}",
                task_type,
                device_id,
                e
            ),
        }
    }
    applied
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precondition_supports_boolean_expressions() {
        let record = DeviceRecord {
            id: "949869-F670L-TEST".into(),
            oui: "949869".into(),
            manufacturer: "ZTE".into(),
            product_class: "F670L".into(),
            model_name: "F670L".into(),
            serial_number: "TEST".into(),
            software_version: String::new(),
            hardware_version: String::new(),
            data_model: "TR-098".into(),
            vendor_profile: "zte".into(),
            connection_request_url: String::new(),
            connection_request_user: String::new(),
            connection_request_pass: String::new(),
            ip_address: String::new(),
            last_inform: String::new(),
            inform_events: String::new(),
            tags: vec![],
            rx_power: None,
            tx_power: None,
            temperature: None,
            pon_mode: String::new(),
            wlan_ssid: String::new(),
            wlan_password: String::new(),
            pppoe_username: String::new(),
            pppoe_ip: String::new(),
            wan_mac: String::new(),
            vlan_id: String::new(),
            active_devices: 0,
            uptime_seconds: 0,
        };
        let inf = CwmpInform::default();
        let merged = HashMap::new();
        assert!(precondition_matches_for(
            r#"DeviceID.Manufacturer <> "ZIONCOM" AND DeviceID.Manufacturer <> "Huawei Technologies Co., Ltd""#,
            &record,
            &record.id,
            &inf,
            &merged,
        ));
        assert!(!precondition_matches_for(
            r#"DeviceID.Manufacturer = "HUAWEI""#,
            &record,
            &record.id,
            &inf,
            &merged,
        ));
        assert!(precondition_matches_for(
            "InternetGatewayDevice.DeviceInfo.Manufacturer = ZTE",
            &record,
            &record.id,
            &inf,
            &merged,
        ));
        assert!(precondition_matches_for(
            "",
            &record,
            &record.id,
            &inf,
            &merged,
        ));
    }

    #[test]
    fn event_aliases_match_inform_codes() {
        let events = vec!["2 PERIODIC".to_string(), "4 VALUE CHANGE".to_string()];
        assert!(event_key_matches("PERIODIC", &events));
        assert!(event_key_matches("2 PERIODIC", &events));
        assert!(event_key_matches("VALUE CHANGE", &events));
        assert!(!event_key_matches("BOOTSTRAP", &events));
        assert!(event_key_matches("1 BOOT", &vec!["1 BOOT".to_string()]));
    }
}
