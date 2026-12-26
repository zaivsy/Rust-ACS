import { t } from '../../core/i18n.js';

const WAN_VLAN_KEYS = [
  'X_CMCC_VLANIDMark',
  'X_ZTE-COM_VLANID',
  'X_ZTE-COM_VlanID',
  'X_HW_VLAN',
  'X_FH_VLAN',
  'X_CT-COM_VlanID',
  'X_ALU_COM_VlanID',
  'X_TDTC_VLAN',
  'VLANID',
  'VLANIDMark',
];

function toNumber(value) {
  if (value === null || value === undefined || value === '') return null;
  const parsed = Number(String(value).trim().replace(/[^\d+.-]/g, ''));
  return Number.isFinite(parsed) ? parsed : null;
}

function round(value, digits = 2) {
  if (value === null || value === undefined) return null;
  const factor = 10 ** digits;
  return Math.round(value * factor) / factor;
}

export function pickLeaf(wan, keys) {
  for (const key of keys) {
    if (wan.leaves[key] !== undefined) return [key, wan.leaves[key]];
  }
  return [keys[0], ''];
}

export function collectWanSlots(params) {
  const wanMap = {};

  params.forEach((param) => {
    const match = param.path.match(
      /^(InternetGatewayDevice\.WANDevice\.\d+\.WANConnectionDevice\.\d+\.(WANPPPConnection|WANIPConnection)\.\d+)\.(.+)$/
    );
    if (!match) return;

    const base = match[1];
    wanMap[base] = wanMap[base] || { base, kind: match[2], leaves: {} };
    wanMap[base].leaves[match[3]] = param.value;
  });


  // ZAIVNET: Nokia stores VLAN at WANConnectionDevice level.
  const parentVlans = new Map();

  params.forEach(param => {
    const match = (param.path || '').match(
      /^(InternetGatewayDevice\.WANDevice\.\d+\.WANConnectionDevice\.\d+)\.X_CT-COM_WANGponLinkConfig\.VLANIDMark$/
    );

    if (match && param.value != null) {
      parentVlans.set(match[1], {
        path: param.path,
        key: 'VLANIDMark',
        value: param.value,
      });
    }
  });

  Object.values(wanMap).forEach(wan => {
    const nokia =
      Object.hasOwn(wan.leaves, 'X_D0542D_ServiceList') ||
      Object.hasOwn(wan.leaves, 'X_ALU-COM_LanInterface');

    if (!nokia) return;

    const parent = wan.base.replace(
      /\.(WANPPPConnection|WANIPConnection)\.\d+$/, ''
    );

    wan.parentVlan = parentVlans.get(parent) || null;
  });

  return Object.values(wanMap).sort(
    (a, b) => a.base.localeCompare(b.base)
  );

}

function isEnabled(value) {
  const normalized = String(value ?? '').trim().toLowerCase();
  return normalized === '1' || normalized === 'true' || normalized === 'yes';
}

function scoreWan(wan) {
  const leaves = wan.leaves;
  let score = 10;
  if (String(leaves.ConnectionStatus || '').toLowerCase() === 'connected') score += 50;
  if (isEnabled(leaves.Enable)) score += 20;

  const serviceLeaf = Object.entries(leaves)
    .find(([key]) => /servicelist$/i.test(key));
  const serviceText = [serviceLeaf?.[1], leaves['X_ZTE-COM_ServiceList'], leaves['X_CMCC_ServiceList'], leaves['X_HW_SERVICELIST'], leaves['X_FH_ServiceList'], leaves['X_CT-COM_ServiceList'], leaves['X_TDTC_ServiceList'], leaves.Name]
    .filter(Boolean)
    .join(' ')
    .toUpperCase();
  if (serviceText.includes('INTERNET')) score += 30;
  else if (serviceText === 'TR069') score -= 25;

  const ip = leaves.ExternalIPAddress || '';
  if (ip && ip !== '0.0.0.0') score += 15;
  if (wan.kind === 'WANPPPConnection') score += 5;
  return score;
}

export function getPrimaryWan(wans) {
  if (!wans.length) return null;
  return [...wans].sort((a, b) => {
    const diff = scoreWan(b) - scoreWan(a);
    if (diff !== 0) return diff;
    return a.base.localeCompare(b.base);
  })[0];
}

export function getPrimaryVlan(wans) {
  const primaryWan = getPrimaryWan(wans);
  if (!primaryWan) return { value: '', path: '', key: '', wan: null };

  const [key, rawValue] = primaryWan.parentVlan
    ? [primaryWan.parentVlan.key, primaryWan.parentVlan.value]
    : pickLeaf(primaryWan, WAN_VLAN_KEYS);
  const value = rawValue === undefined || rawValue === null ? '' : String(rawValue).trim();
  const valid = value && value !== '-1' ? value : '';
  return {
    value: valid,
    key,
    path: valid && !primaryWan.parentVlan ? `${primaryWan.base}.${key}` : '',
    wan: primaryWan,
  };
}

export function collectPortMappings(params) {
  const mappingMap = {};

  params.forEach((param) => {
    const match = param.path.match(
      /^(InternetGatewayDevice\.WANDevice\.\d+\.WANConnectionDevice\.\d+\.(?:WANPPPConnection|WANIPConnection)\.\d+)\.PortMapping\.(\d+)\.(.+)$/
    );
    if (!match) return;

    const key = `${match[1]}.${match[2]}`;
    mappingMap[key] = mappingMap[key] || {
      wanBase: match[1],
      idx: parseInt(match[2], 10),
      leaves: {},
    };
    mappingMap[key].leaves[match[3]] = param.value;
  });

  return Object.values(mappingMap).sort((a, b) => {
    const byWan = a.wanBase.localeCompare(b.wanBase);
    return byWan || a.idx - b.idx;
  });
}

export function isPortMappingEnabled(mapping) {
  const flag = mapping.leaves.PortMappingEnabled;
  return flag === undefined || flag === '' ? true : isEnabled(flag);
}

export function getOpticalInfo(pmap, device) {
  const keys = Object.keys(pmap).sort((a, b) => {
    const aPrimary = a.startsWith('InternetGatewayDevice.WANDevice.1.') ? 0 : 1;
    const bPrimary = b.startsWith('InternetGatewayDevice.WANDevice.1.') ? 0 : 1;
    return aPrimary - bPrimary || a.localeCompare(b);
  });

  const findValue = (patterns) => {
    for (const pattern of patterns) {
      for (const key of keys) {
        if (!pattern.test(key) || key.includes('.Stats.')) continue;
        const value = pmap[key];
        if (value !== undefined && value !== null && String(value).trim() !== '') {
          return value;
        }
      }
    }
    return null;
  };

  const rawOpticalToDbm = (value) => {
    if (!(value > 0)) return null;
    const dbm = 30 + Math.log10(value * 1e-7) * 10;
    return Number.isFinite(dbm) ? dbm : null;
  };

  const rawRx = toNumber(findValue([
    /(?:Interface|Interafce)Config\.RXPower$/i,
    /(?:Interface|Interafce)Config\.RxPower$/i,
    /(?:Interface|Interafce)Config\.OpticalPower$/i,
    /^Device\.Optical\..*\.RxPower$/i,
  ]));
  let rx = device.rx_power;
  if (rawRx !== null && rawRx !== 0) {
    if (rawRx < 0 && rawRx > -50) rx = rawRx;
    else if (rawRx <= -50) rx = rawRx / 100;
    else {
      const dbm = rawOpticalToDbm(rawRx);
      if (dbm !== null && dbm > -50 && dbm <= 15) rx = dbm;
    }
  }

  const rawTx = toNumber(findValue([
    /(?:Interface|Interafce)Config\.TXPower$/i,
    /(?:Interface|Interafce)Config\.TxPower$/i,
    /^Device\.Optical\..*\.TxPower$/i,
  ]));
  let tx = device.tx_power;
  if (rawTx !== null && rawTx !== 0) {
    if (rawTx > -15 && rawTx < 15) {
      tx = rawTx;
    } else if (rawTx > 0) {
      // Older ZTE F660 firmware reports raw SFF-8472 power in 0.1 uW units.
      const dbm = rawOpticalToDbm(rawTx);
      if (dbm !== null && dbm > -15 && dbm < 15) tx = dbm;
    }
  }

  const rawTemp = toNumber(findValue([
    /(?:Interface|Interafce)Config\.TransceiverTemperature$/i,
    /(?:Interface|Interafce)Config\.Temperature$/i,
    /^Device\.Optical\..*\.Temperature$/i,
  ]));
  let temperature = device.temperature;
  if (rawTemp !== null) {
    temperature = rawTemp > 150 ? rawTemp / 256 : rawTemp;
    temperature = round(temperature, 1);
  }

  const rawBias = toNumber(findValue([
    /(?:Interface|Interafce)Config\.BiasCurrent$/i,
    /^Device\.Optical\..*\.BiasCurrent$/i,
  ]));
  // Engineering unit is mA, but older ZTE F660 firmware reports raw SFF-8472
  // bias current in 2 uA units (e.g., 6825 -> 13.65 mA).
  const biasCurrent = round(
    rawBias !== null && rawBias > 100 ? rawBias / 500 : rawBias,
    2,
  );

  const rawVoltage = toNumber(findValue([
    /(?:Interface|Interafce)Config\.SupplyVo[lt]tage$/i,
    /^Device\.Optical\..*\.SupplyVo[lt]tage$/i,
  ]));
  // Older ZTE F660 reports raw SFF-8472 voltage in 100 uV units (32440 -> 3.244 V),
  // some vendors report mV (3300 -> 3.3 V), others report V directly.
  const supplyVoltage = rawVoltage === null
    ? null
    : round(
      rawVoltage >= 10000
        ? rawVoltage / 10000
        : rawVoltage > 100
          ? rawVoltage / 1000
          : rawVoltage,
      3,
    );

  const ponStatus = findValue([
    /(?:Interface|Interafce)Config\.Status$/i,
    /^Device\.Optical\..*\.Status$/i,
    /^InternetGatewayDevice\.WANDevice\.\d+\.WANCommonInterfaceConfig\.PhysicalLinkStatus$/i,
  ]);

  const statsValue = (suffix) => keys
    .filter((key) => key.includes('InterfaceConfig.Stats.') && key.endsWith(suffix))
    .map((key) => pmap[key])
    .find((value) => value !== undefined && value !== null && String(value).trim() !== '') ?? null;

  return {
    rx: round(rx, 2),
    tx: round(tx, 2),
    temperature,
    biasCurrent,
    supplyVoltage,
    ponStatus: ponStatus ? String(ponStatus) : '',
    fecError: statsValue('FECError'),
    hecError: statsValue('HECError'),
    dropPackets: statsValue('DropPackets'),
    bytesReceived: statsValue('BytesReceived'),
    bytesSent: statsValue('BytesSent'),
  };
}

export function rxQuality(rx, thresholds = null) {
  if (rx === null || rx === undefined) return { label: t('N/A'), className: 'tag-warn' };
  const optimal = thresholds?.optimal ?? -20;
  const good = thresholds?.good ?? -24;
  const alarm = thresholds?.alarm ?? -27;
  if (rx > optimal) return { label: t('Optimal'), className: 'tag-on' };
  if (rx > good) return { label: t('Baik'), className: 'tag-on' };
  if (rx > alarm) return { label: t('Waspada'), className: 'tag-warn' };
  return { label: t('Kritis'), className: 'tag-off' };
}

export function formatDbm(value, signed = false) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) return '-';
  const numeric = Number(value);
  const prefix = signed && numeric > 0 ? '+' : '';
  return `${prefix}${numeric.toFixed(2)} dBm`;
}

export function getWlanBand(leaves, idx) {
  const raw = leaves['X_ZTE-COM_OperatingFrequencyBand']
    || leaves['X_ZTE-COM_WLAN_SupportedFrequencyBands']
    || leaves['X_ZTE-COM_WLAN_Radio']
    || leaves['OperatingFrequencyBand']
    || leaves['SupportedFrequencyBands']
    || leaves['Radio']
    || '';
  const rawText = String(raw).toLowerCase();
  if (rawText.includes('5')) return '5GHz';
  if (rawText.includes('2.4')) return '2.4GHz';

  // Urutan slot berbeda per vendor (Tenda HG7: slot 1-5 = 5 GHz, 6-10 = 2.4 GHz),
  // jadi utamakan channel aktual sebelum fallback berbasis indeks slot.
  const channel = Number(String(leaves.Channel ?? '').trim());
  if (Number.isFinite(channel) && channel > 0) {
    return channel > 14 ? '5GHz' : '2.4GHz';
  }

  const ssid = String(leaves.SSID ?? '').trim().toLowerCase();
  if (/(?:^|[-_\s])5g(?:hz)?$/.test(ssid) || ssid.includes('5ghz')) return '5GHz';
  if (/(?:^|[-_\s])2\.4g(?:hz)?$/.test(ssid) || ssid.includes('2.4ghz')) return '2.4GHz';

  return idx >= 5 ? '5GHz' : '2.4GHz';
}

export function shortBand(band) {
  const text = String(band ?? '').toLowerCase();
  if (!text) return '-';
  return text.includes('5') ? '5G' : '2.4G';
}

function isActiveHost(host) {
  const value = String(host?.Active ?? '').trim().toLowerCase();
  return value === '' || value === '1' || value === 'true' || value === 'yes';
}

function isWifiHost(host) {
  const value = String(host?.InterfaceType ?? '').toLowerCase();
  return value.includes('802.11') || value.includes('wifi') || value.includes('wlan');
}

export function formatClientRate(raw) {
  const numeric = toNumber(raw);
  if (numeric === null || numeric <= 0) return raw ? String(raw) : '-';
  if (numeric >= 1000) {
    const mbps = numeric / 1000;
    return `${Number.isInteger(mbps) ? mbps : mbps.toFixed(1)} Mbps`;
  }
  return `${numeric} Mbps`;
}

function pickLeafValue(leaves, names) {
  for (const name of names) {
    const value = leaves[name];
    if (value !== undefined && value !== null && String(value).trim() !== '') {
      return String(value).trim();
    }
  }
  const lowerLeaves = {};
  for (const [key, value] of Object.entries(leaves)) {
    if (value === undefined || value === null || String(value).trim() === '') continue;
    const lowerKey = key.toLowerCase();
    if (lowerLeaves[lowerKey] === undefined) lowerLeaves[lowerKey] = String(value).trim();
  }
  for (const name of names) {
    const value = lowerLeaves[name.toLowerCase()];
    if (value !== undefined) return value;
  }
  return '';
}

function normalizeClientMode(raw) {
  const text = String(raw ?? '').trim();
  if (!text) return '';
  const lower = text.toLowerCase();
  if (lower.includes('ax')) return '11ax';
  if (lower.includes('ac')) return '11ac';
  if (lower.includes('n')) return '11n';
  if (lower.includes('g')) return '11g';
  if (lower.includes('b')) return '11b';
  if (lower.includes('a')) return '11a';
  return text;
}

// Fallback aliases so profil vendor lama yang belum memiliki field associated_*
// tetap berfungsi. Path dari profil vendor (boleh full TR-069 path atau leaf saja)
// selalu dicek lebih dulu.
const DEFAULT_WIFI_LEAF_PATHS = {
  wlanStandard: [
    'Standard',
    'X_ZTE-COM_Standard',
    'X_ZTE-COM_WLAN_Standard',
    'X_ZTE-COM_WLAN_Mode',
    'X_ZTE-COM_Mode',
  ],
  mac: [
    'AssociatedDeviceMACAddress',
    'X_ZTE-COM_MACAddress',
    'X_ZTE-COM_MAC',
    'MACAddress',
  ],
  ip: [
    'AssociatedDeviceIPAddress',
    'X_ZTE-COM_IPAddress',
    'IPAddress',
  ],
  name: [
    'X_ZTE-COM_AssociatedDeviceName',
    'X_ZTE-COM_DeviceName',
    'X_ZTE-COM_ClientName',
    'X_ZTE-COM_Name',
    'X_HW_AssociatedDevicedescriptions',
    'X_HW_AssociatedDeviceDescriptions',
    'X_HW_DeviceName',
    'AssociatedDeviceName',
  ],
  rssi: [
    'X_ZTE-COM_WLAN_RSSI',
    'X_ZTE-COM_RSSI',
    'X_ZTE-COM_Rssi',
    'AssociatedDeviceRssi',
    'X_ZTE-COM_WLAN_ClientSignalStrength',
    'X_ZTE-COM_SignalStrength',
    'X_HW_AssociatedDeviceRssi',
    'X_HW_RSSI',
    'X_HW_WLAN_RSSI',
    'X_CMCC_RSSI',
    'X_CT_COM_RSSI',
    'RSSI',
  ],
  snr: [
    'X_ZTE-COM_WLAN_SNR',
    'X_ZTE-COM_SNR',
    'X_HW_AssociatedDeviceSNR',
    'AssociatedDeviceSNR',
    'SNR',
  ],
  noise: [
    'X_ZTE-COM_WLAN_Noise',
    'X_ZTE-COM_Noise',
    'Noise',
  ],
  radio: [
    'X_ZTE-COM_WLAN_Radio',
    'X_ZTE-COM_OperatingFrequencyBand',
    'X_ZTE-COM_WLAN_SupportedFrequencyBands',
  ],
  mode: [
    'X_ZTE-COM_WLAN_ClientMode',
    'X_ZTE-COM_WLAN_ClientStandard',
    'X_ZTE-COM_ClientMode',
    'X_ZTE-COM_ClientStandard',
    'X_ZTE-COM_WLAN_Mode',
    'X_ZTE-COM_WLAN_Standard',
    'X_ZTE-COM_Mode',
    'X_ZTE-COM_Standard',
    'X_ZTE-COM_WIFI_Standard',
    'X_ZTE-COM_WirelessStandard',
    'X_HW_AssociatedDeviceMode',
    'X_HW_AssociatedDeviceStandard',
    'X_HW_WLAN_ClientMode',
    'AssociatedDeviceMode',
    'AssociatedDeviceStandard',
    'OperatingStandard',
    'Standard',
  ],
  rate: [
    'X_ZTE-COM_WLAN_ClientDataRate',
    'X_ZTE-COM_ClientDataRate',
    'X_HW_AssociatedDeviceRate',
    'X_HW_AssociatedDeviceDataRate',
    'X_HW_WLAN_ClientDataRate',
    'AssociatedDeviceRate',
    'LastDataTransmitRate',
    'X_ZTE-COM_WLAN_ClientTxRate',
    'X_ZTE-COM_TXRate',
    'X_ZTE-COM_WLAN_ClientRxRate',
    'X_ZTE-COM_RXRate',
    'X_ZTE-COM_DataRate',
    'X_ZTE-COM_Rate',
    'Rate',
  ],
  auth: [
    'AssociatedDeviceAuthenticationState',
    'AuthenticationState',
    'X_ZTE-COM_AuthenticationState',
    'AuthState',
  ],
};

function leafFromPath(path) {
  const text = String(path ?? '').trim().replace(/\.+$/, '');
  if (!text) return '';
  return text.split('.').pop().trim();
}

function wifiLeafAliases(profile, profileKey, defaults) {
  const configured = Array.isArray(profile?.[profileKey])
    ? profile[profileKey].map(leafFromPath).filter(Boolean)
    : [];
  const seen = new Set(configured.map((name) => name.toLowerCase()));
  const merged = [...configured];
  for (const name of defaults) {
    const lower = name.toLowerCase();
    if (seen.has(lower)) continue;
    seen.add(lower);
    merged.push(name);
  }
  return merged;
}

export function getWifiSummary(params, profile = null) {
  const aliases = {
    wlanStandard: wifiLeafAliases(profile, 'wlan_standard_paths', DEFAULT_WIFI_LEAF_PATHS.wlanStandard),
    mac: wifiLeafAliases(profile, 'associated_mac_paths', DEFAULT_WIFI_LEAF_PATHS.mac),
    ip: wifiLeafAliases(profile, 'associated_ip_paths', DEFAULT_WIFI_LEAF_PATHS.ip),
    name: wifiLeafAliases(profile, 'associated_name_paths', DEFAULT_WIFI_LEAF_PATHS.name),
    rssi: wifiLeafAliases(profile, 'associated_rssi_paths', DEFAULT_WIFI_LEAF_PATHS.rssi),
    snr: wifiLeafAliases(profile, 'associated_snr_paths', DEFAULT_WIFI_LEAF_PATHS.snr),
    noise: wifiLeafAliases(profile, 'associated_noise_paths', DEFAULT_WIFI_LEAF_PATHS.noise),
    radio: wifiLeafAliases(profile, 'associated_radio_paths', DEFAULT_WIFI_LEAF_PATHS.radio),
    mode: wifiLeafAliases(profile, 'associated_mode_paths', DEFAULT_WIFI_LEAF_PATHS.mode),
    rate: wifiLeafAliases(profile, 'associated_rate_paths', DEFAULT_WIFI_LEAF_PATHS.rate),
    auth: wifiLeafAliases(profile, 'associated_auth_paths', DEFAULT_WIFI_LEAF_PATHS.auth),
  };

  const wlanMap = {};
  const assocMap = {};
  const hostMap = {};

  params.forEach((param) => {
    const wlanMatch = param.path.match(/^(InternetGatewayDevice\.LANDevice\.1\.WLANConfiguration\.(\d+))\.(.+)$/);
    if (wlanMatch) {
      const idx = parseInt(wlanMatch[2], 10);
      wlanMap[idx] = wlanMap[idx] || { base: wlanMatch[1], idx, leaves: {} };
      wlanMap[idx].leaves[wlanMatch[3]] = param.value;
    }

    const assocMatch = param.path.match(/WLANConfiguration\.(\d+)\.AssociatedDevice\.(\d+)\.(.+)$/);
    if (assocMatch) {
      const key = `${assocMatch[1]}.${assocMatch[2]}`;
      assocMap[key] = assocMap[key] || {
        wlan: parseInt(assocMatch[1], 10),
        idx: parseInt(assocMatch[2], 10),
        leaves: {},
      };
      assocMap[key].leaves[assocMatch[3]] = param.value;
    }

    const hostMatch = param.path.match(/Hosts\.Host\.(\d+)\.(.+)$/);
    if (hostMatch) {
      hostMap[hostMatch[1]] = hostMap[hostMatch[1]] || { idx: parseInt(hostMatch[1], 10) };
      hostMap[hostMatch[1]][hostMatch[2]] = param.value;
    }
  });

  const wlans = Object.values(wlanMap)
    .map((wlan) => ({
      ...wlan,
      band: getWlanBand(wlan.leaves, wlan.idx),
      enabled: isEnabled(wlan.leaves.Enable),
      ssid: wlan.leaves.SSID || '',
      standard: pickLeafValue(wlan.leaves, aliases.wlanStandard),
    }))
    .sort((a, b) => a.idx - b.idx);

  const hostByMac = {};
  Object.values(hostMap).forEach((host) => {
    if (host.MACAddress && host.HostName) {
      hostByMac[String(host.MACAddress).toUpperCase()] = host.HostName;
    }
  });

  const wlanByIdx = Object.fromEntries(wlans.map((wlan) => [wlan.idx, wlan]));
  const associated = Object.values(assocMap)
    .map((item) => {
      const leaves = item.leaves;
      const wlan = wlanByIdx[item.wlan];
      // Older ZTE (e.g., F660) uses different casing/vendor leaf names than
      // newer ZTE (F670L), so match names case-insensitively and accept aliases.
      const pickLeaf = (names) => pickLeafValue(leaves, names);

      const mac = pickLeaf(aliases.mac) || '-';
      const hostName = hostByMac[String(mac).toUpperCase()] || '';
      const name = pickLeaf(aliases.name) || hostName || '';
      const rssi = pickLeaf(aliases.rssi);
      const noise = pickLeaf(aliases.noise);
      let snr = pickLeaf(aliases.snr);
      if (!snr && rssi && noise) {
        const rssiNum = toNumber(rssi);
        const noiseNum = toNumber(noise);
        if (rssiNum !== null && noiseNum !== null && rssiNum > noiseNum) {
          snr = String(Math.round(rssiNum - noiseNum));
        }
      }
      const radio = pickLeaf(aliases.radio) || (wlan ? wlan.band : '');
      const auth = pickLeaf(aliases.auth);
      const isConnected = auth === ''
        || auth === '1'
        || String(auth).toLowerCase() === 'true';
      // F660 does not expose per-client ClientMode; fall back to the WLAN slot's
      // Standard value (e.g. "b,g,n" -> 11n, "a,n,ac" -> 11ac).
      const mode = pickLeaf(aliases.mode) || (wlan ? wlan.standard : '');
      return {
        ...item,
        mac,
        ip: pickLeaf(aliases.ip),
        name,
        hostName,
        rssi,
        snr,
        radio: radio || '2.4GHz',
        mode: normalizeClientMode(mode),
        rate: pickLeaf(aliases.rate),
        auth,
        isConnected,
        ssid: wlan ? wlan.ssid : '',
      };
    })
    .sort((a, b) => a.wlan - b.wlan || a.idx - b.idx);

  const activeWlans = wlans.filter((wlan) => wlan.enabled && wlan.ssid);

  // Sebagian ONT (mis. ZTE F663NV3a) tidak membuka subtree
  // WLANConfiguration.N.AssociatedDevice.* dan hanya melaporkan TotalAssociations.
  // Daftar client WiFi yang sebenarnya tersedia di Hosts.Host.* dengan
  // InterfaceType 802.11 + Active=1, jadi pakai itu sebagai fallback.
  const loneActiveWlan = activeWlans.length === 1 ? activeWlans[0] : null;
  const activeBands = [...new Set(activeWlans.map((wlan) => wlan.band).filter(Boolean))];
  const onlyActiveBand = activeBands.length === 1 ? activeBands[0] : '';
  const seenMac = new Set(
    associated
      .map((client) => String(client.mac || '').toUpperCase())
      .filter((mac) => mac && mac !== '-'),
  );
  const hasAssociatedDevices = associated.some((client) => client.mac && client.mac !== '-');
  // Hosts.* hanya fallback bila subtree AssociatedDevice benar-benar tidak tersedia.
  // Jika AssociatedDevice sudah ada, daftar itu yang jadi sumber client WiFi aktif;
  // Hosts bisa berisi lease lama/nonaktif yang membuat jumlah client menggelembung.
  const wifiHosts = hasAssociatedDevices
    ? []
    : Object.values(hostMap)
      .filter((host) => isWifiHost(host) && isActiveHost(host))
      .sort((a, b) => a.idx - b.idx);

  wifiHosts.forEach((host) => {
    const mac = String(host.MACAddress || '-');
    const macKey = mac.toUpperCase();
    if (mac !== '-' && seenMac.has(macKey)) return;
    if (mac !== '-') seenMac.add(macKey);

    associated.push({
      wlan: loneActiveWlan ? loneActiveWlan.idx : null,
      idx: host.idx,
      fromHost: true,
      mac,
      ip: host.IPAddress || '',
      name: host.HostName || '',
      hostName: host.HostName || '',
      rssi: '',
      snr: '',
      radio: loneActiveWlan ? loneActiveWlan.band : onlyActiveBand,
      mode: '',
      rate: '',
      auth: '1',
      isConnected: true,
      ssid: loneActiveWlan ? loneActiveWlan.ssid : '',
    });
  });

  const clientsByBand = { '2.4GHz': 0, '5GHz': 0, unknown: 0 };
  associated.forEach((client) => {
    if (!client.radio) {
      clientsByBand.unknown += 1;
      return;
    }
    const band = shortBand(client.radio) === '5G' ? '5GHz' : '2.4GHz';
    clientsByBand[band] += 1;
  });

  return {
    wlans,
    associated,
    activeWlans,
    clientsByBand,
    activeClientCount: associated.length,
  };
}

export function bandBreakdownHtml(clientsByBand) {
  const count24 = Number(clientsByBand?.['2.4GHz'] || 0);
  const count5 = Number(clientsByBand?.['5GHz'] || 0);
  const unknown = Number(clientsByBand?.unknown || 0);

  const item = (label, count) => `
    <span class="band-item">
      <span class="band-label">${label}:</span>
      <strong class="band-count">${count}</strong>
      <span class="band-unit">${t('client')}</span>
    </span>`;

  return `<span class="band-breakdown">${item('2.4 GHz', count24)}${item('5 GHz', count5)}${unknown > 0 ? item(t('Tanpa band'), unknown) : ''}</span>`;
}
