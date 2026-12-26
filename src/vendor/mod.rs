use crate::db::Db;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, RwLock};

const EMBEDDED_PROFILES: &str = include_str!("../../profiles/indonesian_onts.toml");
const PROFILES_SETTING_KEY: &str = "vendor_profiles_json";

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProfileFile {
    pub profiles: Vec<VendorProfile>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct VendorProfile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub match_manufacturers: Vec<String>,
    #[serde(default)]
    pub match_models: Vec<String>,
    #[serde(default)]
    pub match_ouis: Vec<String>,
    #[serde(default)]
    pub rx_power_paths: Vec<String>,
    #[serde(default)]
    pub tx_power_paths: Vec<String>,
    #[serde(default)]
    pub temperature_paths: Vec<String>,
    #[serde(default)]
    pub pon_mode_paths: Vec<String>,
    #[serde(default)]
    pub wlan_ssid_paths: Vec<String>,
    #[serde(default)]
    pub wlan_password_paths: Vec<String>,
    #[serde(default)]
    pub wlan_standard_paths: Vec<String>,
    #[serde(default)]
    pub associated_mac_paths: Vec<String>,
    #[serde(default)]
    pub associated_ip_paths: Vec<String>,
    #[serde(default)]
    pub associated_name_paths: Vec<String>,
    #[serde(default)]
    pub associated_rssi_paths: Vec<String>,
    #[serde(default)]
    pub associated_snr_paths: Vec<String>,
    #[serde(default)]
    pub associated_noise_paths: Vec<String>,
    #[serde(default)]
    pub associated_radio_paths: Vec<String>,
    #[serde(default)]
    pub associated_mode_paths: Vec<String>,
    #[serde(default)]
    pub associated_rate_paths: Vec<String>,
    #[serde(default)]
    pub associated_auth_paths: Vec<String>,
    #[serde(default)]
    pub pppoe_user_paths: Vec<String>,
    #[serde(default)]
    pub pppoe_pass_paths: Vec<String>,
    #[serde(default)]
    pub pppoe_ip_paths: Vec<String>,
    #[serde(default)]
    pub vlan_paths: Vec<String>,
    #[serde(default)]
    pub active_devices_paths: Vec<String>,
    #[serde(default)]
    pub uptime_paths: Vec<String>,
    #[serde(default)]
    pub super_admin_user_paths: Vec<String>,
    #[serde(default)]
    pub super_admin_pass_paths: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct NormalizedTelemetry {
    pub vendor_profile: String,
    pub rx_power: Option<f64>,
    pub tx_power: Option<f64>,
    pub temperature: Option<f64>,
    pub pon_mode: String,
    pub pon_mac: String,
    pub wlan_ssid: String,
    pub wlan_password: String,
    pub pppoe_username: String,
    pub pppoe_ip: String,
    pub wan_mac: String,
    pub vlan_id: String,
    pub active_devices: i64,
    pub uptime_seconds: i64,
}

#[derive(Clone)]
pub struct VendorEngine {
    profiles: Arc<RwLock<Vec<VendorProfile>>>,
    db: Option<Db>,
}

impl fmt::Debug for VendorEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VendorEngine")
            .field("profiles", &self.len())
            .field("persistent", &self.db.is_some())
            .finish()
    }
}

impl VendorEngine {
    pub fn load(profiles_dir: Option<&str>, db: Option<Db>) -> Self {
        let mut profiles = Vec::new();

        // Profil yang sudah diedit lewat UI disimpan di tabel settings agar tidak
        // tertimpa file TOML bawaan saat upgrade/install ulang.
        if let Some(database) = db.as_ref() {
            if let Ok(settings) = database.get_all_settings() {
                if let Some(raw) = settings.get(PROFILES_SETTING_KEY) {
                    if let Ok(stored) = serde_json::from_str::<Vec<VendorProfile>>(raw) {
                        if !stored.is_empty() {
                            profiles = stored;
                        }
                    }
                }
            }
        }

        if profiles.is_empty() {
            if let Some(dir) = profiles_dir {
                let p = Path::new(dir).join("indonesian_onts.toml");
                if let Ok(content) = std::fs::read_to_string(&p) {
                    if let Ok(parsed) = toml::from_str::<ProfileFile>(&content) {
                        profiles = parsed.profiles;
                    }
                }
            }
        }
        if profiles.is_empty() {
            let parsed: ProfileFile =
                toml::from_str(EMBEDDED_PROFILES).expect("Embedded indonesian_onts.toml invalid");
            profiles = parsed.profiles;
        }
        Self {
            profiles: Arc::new(RwLock::new(profiles)),
            db,
        }
    }

    pub fn len(&self) -> usize {
        self.profiles.read().map(|p| p.len()).unwrap_or(0)
    }

    pub fn list_profiles(&self) -> Vec<VendorProfile> {
        self.profiles
            .read()
            .map(|profiles| profiles.clone())
            .unwrap_or_default()
    }

    pub fn profile_for_device(
        &self,
        oui: &str,
        manufacturer: &str,
        model: &str,
    ) -> Option<VendorProfile> {
        let profiles = self
            .profiles
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if profiles.is_empty() {
            return None;
        }
        detect_profile_in(&profiles, oui, manufacturer, model).cloned()
    }

    fn persist_profiles(&self, profiles: &[VendorProfile]) -> Result<(), String> {
        let Some(database) = self.db.as_ref() else {
            return Ok(());
        };
        let raw = serde_json::to_string(profiles)
            .map_err(|e| format!("Gagal serialisasi profil vendor: {e}"))?;
        let mut items = HashMap::new();
        items.insert(PROFILES_SETTING_KEY.to_string(), raw);
        database
            .save_settings(&items)
            .map_err(|e| format!("Gagal menyimpan profil vendor ke database: {e}"))
    }

    pub fn create_profile(&self, profile: VendorProfile) -> Result<VendorProfile, String> {
        let normalized = normalize_vendor_profile(profile)?;
        let mut guard = self
            .profiles
            .write()
            .map_err(|_| "Gagal mengunci daftar profil vendor".to_string())?;
        if guard.iter().any(|p| p.id == normalized.id) {
            return Err(format!("ID profil vendor '{}' sudah dipakai", normalized.id));
        }
        let mut next = guard.clone();
        next.push(normalized.clone());
        self.persist_profiles(&next)?;
        *guard = next;
        Ok(normalized)
    }

    pub fn update_profile(
        &self,
        existing_id: &str,
        profile: VendorProfile,
    ) -> Result<VendorProfile, String> {
        let incoming_id = profile.id.trim();
        if !incoming_id.is_empty() && incoming_id.to_lowercase() != existing_id {
            return Err("ID profil vendor tidak dapat diubah".to_string());
        }
        let mut incoming = profile;
        incoming.id = existing_id.to_string();
        let normalized = normalize_vendor_profile(incoming)?;

        let mut guard = self
            .profiles
            .write()
            .map_err(|_| "Gagal mengunci daftar profil vendor".to_string())?;
        let Some(pos) = guard.iter().position(|p| p.id == existing_id) else {
            return Err(format!("Profil vendor '{}' tidak ditemukan", existing_id));
        };
        let mut next = guard.clone();
        next[pos] = normalized.clone();
        self.persist_profiles(&next)?;
        *guard = next;
        Ok(normalized)
    }

    pub fn delete_profile(&self, id: &str) -> Result<(), String> {
        let mut guard = self
            .profiles
            .write()
            .map_err(|_| "Gagal mengunci daftar profil vendor".to_string())?;
        let Some(pos) = guard.iter().position(|p| p.id == id) else {
            return Err(format!("Profil vendor '{}' tidak ditemukan", id));
        };
        if guard.len() <= 1 {
            return Err("Minimal satu profil vendor harus tersisa".to_string());
        }
        let mut next = guard.clone();
        next.remove(pos);
        self.persist_profiles(&next)?;
        *guard = next;
        Ok(())
    }

    /// Build TR-069 partial subtree paths (trailing '.') so CPE returns all supported vendor params without 9005 Faults
    // ZAIV_NOKIA_OPTICAL_REFRESH
    pub fn optical_subtree_for_device(
        &self,
        data_model: &str,
        model: &str,
        firmware: &str,
    ) -> Option<&'static str> {
        if data_model != "TR-181"
            && model.eq_ignore_ascii_case("G-240W-L")
            && firmware == "3FE46606CGBA08"
        {
            Some("InternetGatewayDevice.X_ALU_OntOpticalParam.")
        } else {
            None
        }
    }

    pub fn refresh_subtrees_for_device(
        &self,
        data_model: &str,
        model: &str,
        firmware: &str,
    ) -> Vec<String> {
        let mut paths = self.refresh_subtrees_for(data_model);
        if let Some(path) = self.optical_subtree_for_device(
            data_model, model, firmware
        ) {
            paths.push(path.to_string());
        }
        paths
    }

    pub fn refresh_subtrees_for(&self, data_model: &str) -> Vec<String> {
        if data_model == "TR-181" {
            vec![
                "Device.DeviceInfo.".to_string(),
                "Device.ManagementServer.".to_string(),
                "Device.Optical.".to_string(),
                "Device.WiFi.".to_string(),
                "Device.PPP.".to_string(),
                "Device.IP.".to_string(),
            ]
        } else {
            vec![
                "InternetGatewayDevice.DeviceInfo.".to_string(),
                "InternetGatewayDevice.ManagementServer.".to_string(),
                "InternetGatewayDevice.WANDevice.1.".to_string(),
                "InternetGatewayDevice.LANDevice.1.WLANConfiguration.".to_string(),
                "InternetGatewayDevice.LANDevice.1.LANHostConfigManagement.".to_string(),
                "InternetGatewayDevice.LANDevice.1.LANEthernetInterfaceConfig.".to_string(),
                "InternetGatewayDevice.LANDevice.1.Hosts.".to_string(),
                "InternetGatewayDevice.UserInterface.".to_string(),
                "InternetGatewayDevice.X_TDTC_UserInterface.".to_string(),
            ]
        }
    }

    /// Normalize raw TR-069 parameters into unified telemetry fields
    pub fn extract_telemetry(
        &self,
        oui: &str,
        manufacturer: &str,
        model: &str,
        params: &HashMap<String, String>,
    ) -> NormalizedTelemetry {
        let profiles = self
            .profiles
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if profiles.is_empty() {
            return NormalizedTelemetry::default();
        }
        let profile = detect_profile_in(&profiles, oui, manufacturer, model)
            .unwrap_or(&profiles[0]);
        let generic = profiles
            .iter()
            .find(|p| p.id == "generic")
            .unwrap_or(profile);

        let find_val = |primary: &[String], fallback: &[String], suffix: &str| -> Option<String> {
            for p in primary.iter().chain(fallback.iter()) {
                if let Some(v) = params.get(p) {
                    if !v.trim().is_empty() {
                        return Some(v.trim().to_string());
                    }
                }
            }
            // Wildcard suffix scan (e.g. WANConnectionDevice.2.WANPPPConnection.1.Username)
            if !suffix.is_empty() {
                for (k, v) in params {
                    if k.ends_with(suffix) && !v.trim().is_empty() {
                        return Some(v.trim().to_string());
                    }
                }
            }
            None
        };

        let rx_power = find_val(&profile.rx_power_paths, &generic.rx_power_paths, ".RXPower")
            .or_else(|| find_val(&[], &[], ".OpticalPower"))
            .or_else(|| find_val(&[], &[], ".RxPower"))
            .and_then(|v| normalize_rx_power(&v));
        let tx_power = find_val(&profile.tx_power_paths, &generic.tx_power_paths, ".TXPower")
            .or_else(|| find_val(&[], &[], ".TxPower"))
            .and_then(|v| normalize_tx_power(&v));
        let temperature = find_val(
            &profile.temperature_paths,
            &generic.temperature_paths,
            ".TransceiverTemperature",
        )
        .or_else(|| find_val(&[], &[], ".Temperature"))
        .and_then(|v| normalize_temperature(&v));

        let pon_mode = find_val(&profile.pon_mode_paths, &generic.pon_mode_paths, ".WANAccessType")
            .or_else(|| find_val(&[], &[], ".X_HW_UpPortMode"))
            .unwrap_or_default();
        let wlan_ssid = find_val(&profile.wlan_ssid_paths, &generic.wlan_ssid_paths, ".WLANConfiguration.1.SSID")
            .or_else(|| find_val(&[], &[], ".SSID"))
            .unwrap_or_default();
        let wlan_password = find_val(
            &profile.wlan_password_paths,
            &generic.wlan_password_paths,
            ".KeyPassphrase",
        )
        .or_else(|| find_val(&[], &[], ".PreSharedKey"))
        .unwrap_or_default();
        // Smart Multi-WAN PPPoE extraction: scans ALL WANDevice.*.WANConnectionDevice.*.WANPPPConnection.*
        // (WAN1, WAN2, WAN3, WAN4, etc.) and picks the active INTERNET PPPoE slot (never ManagementServer.Username)
        let mut wan_slots: HashMap<String, HashMap<String, String>> = HashMap::new();
        for (k, v) in params {
            if let Some(idx) = k.find(".WANPPPConnection.") {
                let after = &k[idx + ".WANPPPConnection.".len()..];
                if let Some((inst, leaf)) = after.split_once('.') {
                    let base = format!("{}.WANPPPConnection.{}", &k[..idx], inst);
                    wan_slots
                        .entry(base)
                        .or_default()
                        .insert(leaf.to_string(), v.trim().to_string());
                }
            }
        }

        let mut best_wan: Option<(i32, String, &HashMap<String, String>)> = None;
        for (base, leaves) in &wan_slots {
            let user = leaves.get("Username").map(|s| s.as_str()).unwrap_or("");
            if user.is_empty() {
                continue;
            }
            let mut score = 10i32;
            let status = leaves.get("ConnectionStatus").map(|s| s.as_str()).unwrap_or("");
            if status.eq_ignore_ascii_case("Connected") {
                score += 50;
            }
            let enable = leaves.get("Enable").map(|s| s.as_str()).unwrap_or("");
            if enable == "1" || enable.eq_ignore_ascii_case("true") {
                score += 20;
            }
            let svc = leaves
                .iter()
                .find(|(lk, _)| lk.to_lowercase().contains("servicelist") || *lk == "Name")
                .map(|(_, lv)| lv.to_uppercase())
                .unwrap_or_default();
            if svc.contains("INTERNET") {
                score += 30;
            } else if svc == "TR069" {
                score -= 25;
            }
            if let Some(ip) = leaves.get("ExternalIPAddress") {
                if !ip.is_empty() && ip != "0.0.0.0" {
                    score += 15;
                }
            }
            if best_wan
                .as_ref()
                .map(|(bs, bbase, _)| score > *bs || (score == *bs && base < bbase))
                .unwrap_or(true)
            {
                best_wan = Some((score, base.clone(), leaves));
            }
        }

        let (pppoe_username, pppoe_ip, vlan_id, wan_mac) = if let Some((_, _, leaves)) = best_wan {
            let u = leaves.get("Username").cloned().unwrap_or_default();
            let ip = leaves
                .get("ExternalIPAddress")
                .filter(|s| !s.is_empty() && *s != "0.0.0.0")
                .cloned()
                .or_else(|| find_val(&profile.pppoe_ip_paths, &generic.pppoe_ip_paths, ".ExternalIPAddress"))
                .unwrap_or_default();
            let vlan = ["X_CMCC_VLANIDMark", "X_ZTE-COM_VLANID", "X_ZTE-COM_VlanID", "X_HW_VLAN", "X_FH_VLAN", "X_CT-COM_VlanID", "X_ALU_COM_VlanID", "VLANID"]
                .iter()
                .find_map(|k| leaves.get(*k).filter(|v| !v.is_empty() && *v != "-1").cloned())
                .or_else(|| find_val(&profile.vlan_paths, &generic.vlan_paths, "VLANIDMark"))
                .or_else(|| find_val(&[], &[], "VlanID"))
                .or_else(|| find_val(&[], &[], "X_HW_VLAN"))
                .unwrap_or_default();
            let mac = leaves
                .get("MACAddress")
                .filter(|s| !s.is_empty())
                .cloned()
                .or_else(|| {
                    params
                        .iter()
                        .find(|(k, v)| k.ends_with(".MACAddress") && !v.trim().is_empty())
                        .map(|(_, v)| v.trim().to_string())
                })
                .unwrap_or_default();
            (u, ip, vlan, mac)
        } else {
            let u = find_val(&profile.pppoe_user_paths, &generic.pppoe_user_paths, "PPP.Interface.1.Username")
                .unwrap_or_default();
            let ip = find_val(&profile.pppoe_ip_paths, &generic.pppoe_ip_paths, ".ExternalIPAddress")
                .unwrap_or_default();
            let vlan = find_val(&profile.vlan_paths, &generic.vlan_paths, "VLANIDMark")
                .or_else(|| find_val(&[], &[], "VlanID"))
                .or_else(|| find_val(&[], &[], "X_HW_VLAN"))
                .or_else(|| find_val(&[], &[], ".VLANID"))
                .unwrap_or_default();
            let mac = params
                .iter()
                .find(|(k, v)| k.ends_with(".MACAddress") && !v.trim().is_empty())
                .map(|(_, v)| v.trim().to_string())
                .unwrap_or_default();
            (u, ip, vlan, mac)
        };
        let mut active_devices = find_val(
            &profile.active_devices_paths,
            &generic.active_devices_paths,
            ".TotalAssociations",
        )
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
        // Tenda HG10c/HG7 punya beberapa WLANConfiguration aktif (2.4G & 5G).
        // Ambil nilai pertama saja membuat jumlah client di dashboard salah,
        // jadi khusus Tenda jumlahkan TotalAssociations semua WLAN.
        if is_tenda_vendor(oui, manufacturer, params) {
            if let Some(total) = tenda_active_devices(params) {
                active_devices = total;
            }
        }
        if active_devices == 0 {
            let mut macs = std::collections::HashSet::new();
            for (k, v) in params {
                if k.contains(".AssociatedDevice.") && k.ends_with("MACAddress") && !v.trim().is_empty() {
                    macs.insert(v.trim().to_uppercase());
                }
            }
            if !macs.is_empty() {
                active_devices = macs.len() as i64;
            }
        }
        let uptime_seconds = find_val(&profile.uptime_paths, &generic.uptime_paths, ".UpTime")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(0);

        NormalizedTelemetry {
            vendor_profile: profile.id.clone(),
            rx_power,
            tx_power,
            temperature,
            pon_mode,
            pon_mac: wan_mac.clone(),
            wlan_ssid,
            wlan_password,
            pppoe_username,
            pppoe_ip,
            wan_mac,
            vlan_id,
            active_devices,
            uptime_seconds,
        }
    }
}

fn detect_profile_in<'a>(
    profiles: &'a [VendorProfile],
    oui: &str,
    manufacturer: &str,
    model: &str,
) -> Option<&'a VendorProfile> {
    let oui_up = oui.trim().to_uppercase();
    let man_up = manufacturer.trim().to_uppercase();
    let mod_up = model.trim().to_uppercase();

    // 1. Exact OUI match
    for p in profiles {
        if p.match_ouis
            .iter()
            .any(|o| !oui_up.is_empty() && o.to_uppercase() == oui_up)
        {
            return Some(p);
        }
    }
    // 2. Manufacturer substring match
    for p in profiles {
        if p.match_manufacturers
            .iter()
            .any(|m| !m.is_empty() && man_up.contains(&m.to_uppercase()))
        {
            return Some(p);
        }
    }
    // 3. Model substring match
    for p in profiles {
        if p.match_models
            .iter()
            .any(|m| !m.is_empty() && mod_up.contains(&m.to_uppercase()))
        {
            return Some(p);
        }
    }
    // 4. Fallback to generic
    profiles
        .iter()
        .find(|p| p.id == "generic")
        .or_else(|| profiles.first())
}

fn clean_list(items: Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        let cleaned = item.trim();
        if !cleaned.is_empty() && !out.iter().any(|existing: &String| existing == cleaned) {
            out.push(cleaned.to_string());
        }
    }
    out
}

fn normalize_vendor_profile(mut profile: VendorProfile) -> Result<VendorProfile, String> {
    profile.id = profile.id.trim().to_lowercase();
    profile.name = profile.name.trim().to_string();

    if profile.id.is_empty() {
        return Err("ID profil vendor wajib diisi".to_string());
    }
    if !profile
        .id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("ID profil hanya boleh berisi huruf, angka, '-' atau '_'".to_string());
    }
    if profile.name.is_empty() {
        return Err("Nama profil vendor wajib diisi".to_string());
    }

    profile.match_manufacturers = clean_list(profile.match_manufacturers);
    profile.match_models = clean_list(profile.match_models);
    profile.match_ouis = clean_list(profile.match_ouis);
    profile.rx_power_paths = clean_list(profile.rx_power_paths);
    profile.tx_power_paths = clean_list(profile.tx_power_paths);
    profile.temperature_paths = clean_list(profile.temperature_paths);
    profile.pon_mode_paths = clean_list(profile.pon_mode_paths);
    profile.wlan_ssid_paths = clean_list(profile.wlan_ssid_paths);
    profile.wlan_password_paths = clean_list(profile.wlan_password_paths);
    profile.wlan_standard_paths = clean_list(profile.wlan_standard_paths);
    profile.associated_mac_paths = clean_list(profile.associated_mac_paths);
    profile.associated_ip_paths = clean_list(profile.associated_ip_paths);
    profile.associated_name_paths = clean_list(profile.associated_name_paths);
    profile.associated_rssi_paths = clean_list(profile.associated_rssi_paths);
    profile.associated_snr_paths = clean_list(profile.associated_snr_paths);
    profile.associated_noise_paths = clean_list(profile.associated_noise_paths);
    profile.associated_radio_paths = clean_list(profile.associated_radio_paths);
    profile.associated_mode_paths = clean_list(profile.associated_mode_paths);
    profile.associated_rate_paths = clean_list(profile.associated_rate_paths);
    profile.associated_auth_paths = clean_list(profile.associated_auth_paths);
    profile.pppoe_user_paths = clean_list(profile.pppoe_user_paths);
    profile.pppoe_pass_paths = clean_list(profile.pppoe_pass_paths);
    profile.pppoe_ip_paths = clean_list(profile.pppoe_ip_paths);
    profile.vlan_paths = clean_list(profile.vlan_paths);
    profile.active_devices_paths = clean_list(profile.active_devices_paths);
    profile.uptime_paths = clean_list(profile.uptime_paths);
    profile.super_admin_user_paths = clean_list(profile.super_admin_user_paths);
    profile.super_admin_pass_paths = clean_list(profile.super_admin_pass_paths);
    Ok(profile)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn tenda_active_devices_sums_wlans_and_active_wired_hosts() {
        let p = params(&[
            ("InternetGatewayDevice.LANDevice.1.WLANConfiguration.1.TotalAssociations", "2"),
            ("InternetGatewayDevice.LANDevice.1.WLANConfiguration.6.TotalAssociations", "16"),
            (
                "InternetGatewayDevice.LANDevice.1.WLANConfiguration.6.AssociatedDevice.1.AssociatedDeviceMACAddress",
                "AA:BB:CC:DD:EE:01",
            ),
            ("InternetGatewayDevice.LANDevice.1.Hosts.Host.1.InterfaceType", "802.11"),
            ("InternetGatewayDevice.LANDevice.1.Hosts.Host.1.Active", "1"),
            ("InternetGatewayDevice.LANDevice.1.Hosts.Host.1.MACAddress", "AA:BB:CC:DD:EE:01"),
            ("InternetGatewayDevice.LANDevice.1.Hosts.Host.2.InterfaceType", "Ethernet"),
            ("InternetGatewayDevice.LANDevice.1.Hosts.Host.2.Active", "true"),
            ("InternetGatewayDevice.LANDevice.1.Hosts.Host.2.MACAddress", "AA:BB:CC:DD:EE:02"),
            ("InternetGatewayDevice.LANDevice.1.Hosts.Host.3.InterfaceType", "Ethernet"),
            ("InternetGatewayDevice.LANDevice.1.Hosts.Host.3.Active", "0"),
            ("InternetGatewayDevice.LANDevice.1.Hosts.Host.3.MACAddress", "AA:BB:CC:DD:EE:03"),
        ]);
        assert_eq!(tenda_active_devices(&p), Some(19));
    }

    #[test]
    fn tenda_vendor_detection_from_oui_manufacturer_or_extension() {
        let empty = HashMap::new();
        assert!(is_tenda_vendor("809FE4", "", &empty));
        assert!(is_tenda_vendor("", "TDTC", &empty));
        assert!(!is_tenda_vendor("F4B5AA", "ZTE", &empty));
    }
}

fn is_tenda_vendor(oui: &str, manufacturer: &str, params: &HashMap<String, String>) -> bool {
    let oui_up = oui.trim().to_ascii_uppercase();
    let man_up = manufacturer.trim().to_ascii_uppercase();
    oui_up == "809FE4"
        || man_up.contains("TDTC")
        || man_up.contains("TENDA")
        || params
            .keys()
            .any(|k| k.contains("X_TDTC_") || k.contains("X_TDTC-"))
}

fn tenda_active_devices(params: &HashMap<String, String>) -> Option<i64> {
    let mut wlan_total = 0i64;
    let mut has_wlan_total = false;
    let mut associated_macs = std::collections::HashSet::new();
    let mut host_fields: std::collections::HashMap<&str, std::collections::HashMap<&str, &str>> =
        std::collections::HashMap::new();

    for (k, v) in params {
        if k.starts_with("InternetGatewayDevice.LANDevice.1.WLANConfiguration.") {
            if k.ends_with(".TotalAssociations") {
                if let Ok(n) = v.trim().parse::<i64>() {
                    wlan_total += n;
                    has_wlan_total = true;
                }
            }
            if k.contains(".AssociatedDevice.") && k.ends_with("MACAddress") {
                let mac = v.trim().to_ascii_uppercase();
                if !mac.is_empty() {
                    associated_macs.insert(mac);
                }
            }
        }
        if let Some(rest) = k.strip_prefix("InternetGatewayDevice.LANDevice.1.Hosts.Host.") {
            if let Some((idx, field)) = rest.split_once('.') {
                host_fields
                    .entry(idx)
                    .or_default()
                    .insert(field, v.as_str());
            }
        }
    }

    if !has_wlan_total {
        return None;
    }

    // Client kabel LAN tidak masuk AssociatedDevice/TotalAssociations WLAN.
    // Hitung host Ethernet yang benar-benar ditandai aktif oleh ONT.
    let mut wired_macs = std::collections::HashSet::new();
    let mut wired_without_mac = 0i64;
    for fields in host_fields.values() {
        let active = matches!(
            fields
                .get("Active")
                .map(|v| v.trim().to_ascii_lowercase())
                .as_deref(),
            Some("1") | Some("true") | Some("yes")
        );
        if !active {
            continue;
        }
        let iface = fields
            .get("InterfaceType")
            .map(|v| v.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let is_wifi = iface.contains("802.11")
            || iface.contains("wifi")
            || iface.contains("wlan");
        let is_wired = iface.contains("ether") || iface == "lan";
        if is_wifi || !is_wired {
            continue;
        }
        let mac = fields
            .get("MACAddress")
            .map(|v| v.trim().to_ascii_uppercase())
            .unwrap_or_default();
        if mac.is_empty() {
            wired_without_mac += 1;
        } else if !associated_macs.contains(&mac) {
            wired_macs.insert(mac);
        }
    }

    Some(wlan_total + wired_macs.len() as i64 + wired_without_mac)
}

/// Normalize optical RX/TX power across ZTE, Huawei, FiberHome, Nokia, CIOT, ZICG, RTEG units into dBm
pub fn normalize_rx_power(raw: &str) -> Option<f64> {
    let cleaned = raw.trim().trim_end_matches("dBm").trim();
    let val: f64 = cleaned.parse().ok()?;
    if val == 0.0 || val.is_nan() {
        return None;
    }
    let dbm = if val < 0.0 && val > -50.0 {
        val
    } else if val <= -50.0 {
        val / 100.0
    } else {
        // Positive raw optical power in 0.1 uW (SFF-8472, e.g., 70 -> -21.55 dBm, 374 -> -14.27 dBm)
        30.0 + (val * 1e-7).log10() * 10.0
    };
    if dbm <= -50.0 || dbm > 15.0 || dbm.is_nan() {
        return None;
    }
    Some((dbm * 100.0).round() / 100.0)
}

/// Normalize optical TX power into dBm. Newer ONTs report TX directly in dBm
/// (typically 0..+7 dBm for GPON ONUs), while older ZTE F660 firmware exposes raw
/// SFF-8472 optical power in 0.1 uW units (e.g., 17106 -> +2.33 dBm).
pub fn normalize_tx_power(raw: &str) -> Option<f64> {
    let cleaned = raw.trim().trim_end_matches("dBm").trim();
    let val: f64 = cleaned.parse().ok()?;
    if !val.is_finite() || val == 0.0 {
        return None;
    }
    let dbm = if val > -15.0 && val < 15.0 {
        val
    } else if val > 0.0 {
        let converted = 30.0 + (val * 1e-7).log10() * 10.0;
        if !converted.is_finite() || converted <= -15.0 || converted >= 15.0 {
            return None;
        }
        converted
    } else {
        return None;
    };
    Some((dbm * 100.0).round() / 100.0)
}

/// Normalize transceiver temperature (handles direct °C, raw 1/256 °C, and linear sensor values)
pub fn normalize_temperature(raw: &str) -> Option<f64> {
    let cleaned = raw.trim().trim_end_matches('C').trim_end_matches('°').trim();
    let val: f64 = cleaned.parse().ok()?;
    if val <= 0.0 || val.is_nan() {
        return None;
    }
    let c = if val < 150.0 {
        val
    } else {
        let mut t = val / 256.0;
        if t > 100.0 || t < 10.0 {
            t = (val * 0.0038) + 1.5;
        }
        t
    };
    if c <= 0.0 || c > 120.0 {
        return None;
    }
    Some((c * 10.0).round() / 10.0)
}

#[cfg(test)]
mod zaiv_nokia_optical_tests {
    use super::VendorEngine;

    #[test]
    fn optical_refresh_is_limited_to_verified_nokia() {
        let engine = VendorEngine::load(None, None);
        let optical = "InternetGatewayDevice.X_ALU_OntOpticalParam.";

        assert!(engine.refresh_subtrees_for_device(
            "TR-098", "G-240W-L", "3FE46606CGBA08"
        ).iter().any(|p| p == optical));

        assert!(!engine.refresh_subtrees_for_device(
            "TR-098", "F679L", "3FE46606CGBA08"
        ).iter().any(|p| p == optical));

        assert!(!engine.refresh_subtrees_for_device(
            "TR-098", "G-240W-L", "unknown"
        ).iter().any(|p| p == optical));

        assert!(!engine.refresh_subtrees_for_device(
            "TR-181", "G-240W-L", "3FE46606CGBA08"
        ).iter().any(|p| p == optical));
    }
}
