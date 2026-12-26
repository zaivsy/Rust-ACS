import { esc } from '../../../core/utils.js';
import { icon } from '../../../core/icons.js';
import { t } from '../../../core/i18n.js';
import {
  collectPortMappings,
  collectWanSlots,
  isPortMappingEnabled,
  pickLeaf,
} from '../derive.js';

const DEFAULT_WAN_MODES = {
  WANPPPConnection: ['IP_Routed', 'PPPoE_Routed', 'PPPoE_Bridged', 'IP_Bridged'],
  WANIPConnection: ['IP_Routed', 'PPPoE_Routed', 'PPPoE_Bridged', 'IP_Bridged'],
};

function collectWanModes(params) {
  const modes = { WANPPPConnection: [], WANIPConnection: [] };
  params.forEach((param) => {
    if (!param.path.endsWith('.PossibleConnectionTypes')) return;
    const match = param.path.match(
      /^InternetGatewayDevice\.WANDevice\.\d+\.WANConnectionDevice\.\d+\.(WANPPPConnection|WANIPConnection)\.\d+\.PossibleConnectionTypes$/,
    );
    if (!match) return;
    const slotType = match[1];
    String(param.value ?? '')
      .split(/[,;\s]+/)
      .map((token) => token.trim())
      .filter((token) => Boolean(token) && /routed|bridged/i.test(token))
      .forEach((token) => {
        if (!modes[slotType].some((item) => item.toLowerCase() === token.toLowerCase())) {
          modes[slotType].push(token);
        }
      });
  });

  // Include an already functioning Nokia bridge even if the
  // firmware omitted it from PossibleConnectionTypes.
  const values = new Map(
    params.map(p => [p.path, p.value])
  );


  const nokiaBridgeVerified = [
    'InternetGatewayDevice.DeviceInfo.ModelName',
    'InternetGatewayDevice.DeviceInfo.ProductClass',
    'DeviceID.ProductClass'
  ].some(path =>
    String(values.get(path)).toUpperCase() === 'G-240W-L'
  ) && String(values.get(
    'InternetGatewayDevice.DeviceInfo.SoftwareVersion'
  )) === '3FE46606CGBA08';

  const nokiaBridgeObserved = params.some(p => {

    if (!/^InternetGatewayDevice\.WANDevice\.1\.WANConnectionDevice\.\d+\.WANPPPConnection\.\d+\.ConnectionType$/.test(p.path)) {
      return false;
    }

    const base = p.path.replace(/\.ConnectionType$/, '');

    return String(p.value).toUpperCase() === 'PPPOE_BRIDGED'
      && String(values.get(base + '.ConnectionStatus'))
          .toUpperCase() === 'CONNECTED'
      && String(values.get(base + '.X_D0542D_ServiceList'))
          .toUpperCase() === 'OTHER'
      && values.has(base + '.X_ALU-COM_LanInterface');
  });

  if (
    (nokiaBridgeObserved || nokiaBridgeVerified)
    && modes.WANPPPConnection.length
    && !modes.WANPPPConnection.some(
      mode => mode.toLowerCase() === 'pppoe_bridged'
    )
  ) {
    modes.WANPPPConnection.push('PPPoE_Bridged');
  }

  const result = {};
  Object.keys(DEFAULT_WAN_MODES).forEach((slotType) => {
    result[slotType] = modes[slotType].length ? modes[slotType] : [...DEFAULT_WAN_MODES[slotType]];
  });
  return result;
}

function wanModeLabel(mode) {
  if (mode === 'IP_Routed') return t('IP_Routed (PPPoE/Route standar)');
  if (mode === 'PPPoE_Routed') return t('PPPoE_Routed (FiberHome)');
  if (mode === 'PPPoE_Bridged') return t('PPPoE_Bridged (Bridge PPP)');
  if (mode === 'IP_Bridged') return t('IP_Bridged (Bridge IP)');
  return mode;
}

function collectBindOptions(params) {
  const lanRoots = new Map();
  const wlanRoots = new Map();
  const ssidNames = new Map();
  const pickRoot = (map, idx, root) => {
    // Prefer root yang benar-benar ada di parameter perangkat; utamakan LANDevice.1.
    const prev = map.get(idx);
    if (!prev || (root.endsWith('LANDevice.1') && !prev.endsWith('LANDevice.1'))) {
      map.set(idx, root);
    }
  };

  params.forEach((param) => {
    const path = param.path || '';
    const lanMatch = path.match(/^(InternetGatewayDevice\.(?:LANDevice\.1|LANInterfaces))\.LANEthernetInterfaceConfig\.(\d+)\./);
    if (lanMatch) {
      pickRoot(lanRoots, parseInt(lanMatch[2], 10), lanMatch[1]);
    }
    const wlanMatch = path.match(/^(InternetGatewayDevice\.(?:LANDevice\.1|LANInterfaces))\.WLANConfiguration\.(\d+)\.(.+)$/);
    if (wlanMatch) {
      const idx = parseInt(wlanMatch[2], 10);
      pickRoot(wlanRoots, idx, wlanMatch[1]);
      if (wlanMatch[3] === 'SSID') {
        ssidNames.set(`${wlanMatch[1]}.WLANConfiguration.${idx}`, param.value);
      }
    }
    // Huawei tidak selalu mengekspos LANEthernetInterfaceConfig; binding per-port
    // tersedia di X_HW_LANBIND.LanNEnable / SSIDNEnable.
    const hwLan = path.match(/\.X_HW_LANBIND\.Lan(\d+)Enable$/);
    if (hwLan) {
      const idx = parseInt(hwLan[1], 10);
      if (!lanRoots.has(idx)) lanRoots.set(idx, 'InternetGatewayDevice.LANDevice.1');
    }
    const hwSsid = path.match(/\.X_HW_LANBIND\.SSID(\d+)Enable$/);
    if (hwSsid) {
      const idx = parseInt(hwSsid[1], 10);
      if (!wlanRoots.has(idx)) wlanRoots.set(idx, 'InternetGatewayDevice.LANDevice.1');
    }
  });

  const lans = [...lanRoots.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([idx, root]) => ({
      idx,
      label: `LAN ${idx}`,
      value: `${root}.LANEthernetInterfaceConfig.${idx}`,
    }));
  const wlans = [...wlanRoots.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([idx, root]) => {
      const ssid = ssidNames.get(`${root}.WLANConfiguration.${idx}`) || '';
      return {
        idx,
        label: ssid ? `SSID ${idx} · ${ssid}` : `SSID ${idx}`,
        value: `${root}.WLANConfiguration.${idx}`,
      };
    });
  return { lans, wlans };
}

function huaweiBindSummary(wan) {
  const enabled = [];
  Object.entries(wan.leaves).forEach(([key, value]) => {
    const raw = String(value ?? '').trim().toLowerCase();
    if (!['1', 'true', 'yes'].includes(raw)) return;
    const lan = key.match(/^X_HW_LANBIND\.Lan(\d+)Enable$/);
    if (lan) enabled.push(`LAN ${lan[1]}`);
    const ssid = key.match(/^X_HW_LANBIND\.SSID(\d+)Enable$/);
    if (ssid) enabled.push(`SSID ${ssid[1]}`);
  });
  return enabled.join(', ');
}

function collectZtePortBindings(params) {
  const instances = new Map();
  params.forEach((param) => {
    const match = (param.path || '').match(
      /^InternetGatewayDevice\.X_ZTE-COM_PortBinding\.(\d+)\.(WANInterface|LANInterface)$/,
    );
    if (!match) return;
    const instance = match[1];
    const entry = instances.get(instance) || { instance };
    if (match[2] === 'WANInterface') {
      entry.wanInterface = String(param.value ?? '').trim();
    } else {
      entry.lanInterface = String(param.value ?? '').trim();
      entry.lanPath = param.path;
    }
    instances.set(instance, entry);
  });

  const bindings = new Map();
  [...instances.values()]
    .sort((a, b) => parseInt(a.instance, 10) - parseInt(b.instance, 10))
    .forEach((entry) => {
      const wan = (entry.wanInterface || '').replace(/\.+$/, '');
      const lanRaw = entry.lanInterface || '';
      if (!wan || !lanRaw) return;
      const lans = lanRaw
        .split(',')
        .map((part) => part.trim())
        .filter(Boolean);
      if (!lans.length) return;
      const list = bindings.get(wan) || [];
      list.push({
        instance: entry.instance,
        lanPath: entry.lanPath,
        lanValue: lanRaw,
        lans,
      });
      bindings.set(wan, list);
    });
  return bindings;
}

export function renderWanTab({ device, params, editCell, editButton, tasks = [] }) {
  const wans = collectWanSlots(params);
  const portMappings = collectPortMappings(params);
  const { lans: lanOptions, wlans: wlanOptions } = collectBindOptions(params);
  const ztePortBindings = collectZtePortBindings(params);
  const interfaceLabels = new Map(
    [...lanOptions, ...wlanOptions].map((opt) => [opt.value, opt.label]),
  );
  const wanModes = collectWanModes(params);
  const defaultModeOptions = wanModes.WANPPPConnection
    .map((mode) => `<option value="${esc(mode)}">${esc(wanModeLabel(mode))}</option>`)
    .join('');

  const wanService = (wan) => {
    for (const key of ['X_D0542D_ServiceList', 'X_CMCC_ServiceList', 'X_ZTE-COM_ServiceList', 'X_HW_SERVICELIST', 'X_FH_ServiceList', 'X_CT-COM_ServiceList', 'X_TDTC_ServiceList', 'Name']) {
      if (wan.leaves[key]) return String(wan.leaves[key]);
    }
    const dynamicKey = Object.keys(wan.leaves).find((key) => /servicelist$/i.test(key));
    return dynamicKey ? String(wan.leaves[dynamicKey]) : '';
  };
  const wanRank = (wan) => {
    const svc = wanService(wan).toUpperCase();
    const ip = wan.leaves.ExternalIPAddress || '';
    const status = (wan.leaves.ConnectionStatus || '').toLowerCase();
    let score = 0;
    if (svc.includes('INTERNET')) score += 8;
    if (svc.includes('TR069') && !svc.includes('INTERNET')) score -= 6;
    if (wan.kind === 'WANPPPConnection') score += 4;
    if (status === 'connected') score += 2;
    if (ip && ip !== '0.0.0.0') score += 1;
    return score;
  };
  const sortedWans = [...wans].sort((a, b) => wanRank(b) - wanRank(a) || a.base.localeCompare(b.base));

  const bindCheckboxes = [
    ...lanOptions.map((opt) => `
      <label class="checkbox-row">
        <input type="checkbox" class="aw-bind" value="${esc(opt.value)}">
        ${esc(opt.label)}
      </label>`),
    ...wlanOptions.map((opt) => `
      <label class="checkbox-row">
        <input type="checkbox" class="aw-bind" value="${esc(opt.value)}">
        ${esc(opt.label)}
      </label>`),
  ].join('');

  const rows = wans.map((wan) => {
    let [svcKey, svcValue] = pickLeaf(wan, [
      'X_D0542D_ServiceList', 'X_CMCC_ServiceList', 'X_ZTE-COM_ServiceList', 'X_HW_SERVICELIST',
      'X_FH_ServiceList', 'X_CT-COM_ServiceList', 'X_TDTC_ServiceList', 'Name',
    ]);
    if (wan.leaves[svcKey] === undefined) {
      const dynamicSvcKey = Object.keys(wan.leaves).find((key) => /servicelist$/i.test(key));
      if (dynamicSvcKey) {
        svcKey = dynamicSvcKey;
        svcValue = wan.leaves[dynamicSvcKey];
      }
    }
    const [vlanKey, vlanValue] = pickLeaf(wan, [
      'X_CMCC_VLANIDMark', 'X_ZTE-COM_VLANID', 'X_ZTE-COM_VlanID', 'X_HW_VLAN',
      'X_FH_VLAN', 'X_CT-COM_VlanID', 'X_ALU_COM_VlanID', 'X_TDTC_VLAN', 'VLANID',
    ]);
    const [dhcpKey, dhcpValue] = pickLeaf(wan, [
      'X_CT-COM_LanInterface-DHCPEnable', 'X_TDTC_LanInterface-DHCPEnable',
      'X_ZTE-COM_LanInterface-DHCPEnable', 'X_CMCC_LanInterface-DHCPEnable',
      'X_HW_DHCPEnable', 'X_FH_DHCPEnable',
    ]);
    const [bindKey, bindValue] = pickLeaf(wan, [
      'X_ALU-COM_LanInterface', 'X_CMCC_LanInterface', 'X_ZTE-COM_LanInterface', 'X_HW_LanInterface',
      'X_FH_LanInterface', 'X_CT-COM_LanInterface', 'X_TDTC_LanInterfaceBind',
      'X_TDTC_LanInterface',
    ]);
    const nokiaBinding = Object.hasOwn(
      wan.leaves, 'X_ALU-COM_LanInterface'
    );

    const nokiaBindingLabel = nokiaBinding
      ? String(wan.leaves['X_ALU-COM_LanInterface'] ?? '')
          .split(',')
          .map(value => value.trim())
          .filter(Boolean)
          .map(value => interfaceLabels.get(value) || value)
          .join(', ')
      : '';

    const hwBindSummary = bindValue ? '' : huaweiBindSummary(wan);
    const zteBindEntries = bindValue ? [] : (ztePortBindings.get(wan.base) || []);

    const shortSlot = wan.base.replace('InternetGatewayDevice.WANDevice.1.', '');
    const status = wan.leaves.ConnectionStatus || '-';
    const isPpp = wan.kind === 'WANPPPConnection';

    return `
      <tr>
        <td>
          <button
            type="button"
            class="btn btn-danger btn-sm"
            title="${t('Hapus WAN')}"
            data-action="delete-wan"
            data-id="${esc(device.id)}"
            data-object="${esc(wan.base + '.')}">
            ${icon('trash', 'icon-sm')}
          </button>
        </td>
        <td class="mono"><strong>${esc(shortSlot)}</strong></td>
        <td>
          ${status === 'Connected'
            ? `<span class="tag tag-on">${t('Connected')}</span>`
            : `<span class="tag tag-warn">${esc(status)}</span>`}
        </td>
        <td>${editCell(wan.base + '.Enable', wan.leaves.Enable)}</td>
        <td>${editCell(wan.base + '.ConnectionType', wan.leaves.ConnectionType)}</td>
        <td>${svcKey === 'X_D0542D_ServiceList' ? esc(svcValue || '-') : editCell(wan.base + '.' + svcKey, svcValue)}</td>
        <td>${wan.parentVlan ? esc(String(wan.parentVlan.value)) : editCell(wan.base + '.' + vlanKey, vlanValue)}</td>
        <td>${dhcpValue !== '' ? editCell(wan.base + '.' + dhcpKey, dhcpValue) : '-'}</td>
        <td>${isPpp ? editCell(wan.base + '.Username', wan.leaves.Username) : '-'}</td>
        <td>${isPpp ? editCell(wan.base + '.Password', wan.leaves.Password ? '••••••' : '') : '-'}</td>
        <td class="mono">${esc(wan.leaves.ExternalIPAddress || '-')}</td>
        <td class="mono">${esc(wan.leaves.MACAddress || '-')}</td>
        <td>${nokiaBinding ? esc(nokiaBindingLabel || '-') : bindValue
          ? editCell(wan.base + '.' + bindKey, bindValue)
          : (hwBindSummary
            ? `<span class="mono">${esc(hwBindSummary)}</span>`
            : (zteBindEntries.length
              ? zteBindEntries
                  .map((entry) => {
                    const label = entry.lans
                      .map((iface) => interfaceLabels.get(iface) || iface)
                      .join(', ');
                    return `<span class="edit-cell">${editButton(entry.lanPath, entry.lanValue)}<span class="mono">${esc(label)}</span></span>`;
                  })
                  .join('<br>')
              : '-'))}</td>
      </tr>`;
  }).join('');

  const wanOptions = sortedWans.length > 0
    ? sortedWans.map((wan) => {
        const shortSlot = wan.base.replace('InternetGatewayDevice.WANDevice.1.', '');
        const status = wan.leaves.ConnectionStatus || '-';
        const ip = wan.leaves.ExternalIPAddress || '';
        const svc = wanService(wan);
        return `<option value="${esc(wan.base)}">${esc(shortSlot)} · ${esc(status)}${svc ? ` · ${esc(svc)}` : ''}${ip ? ` · ${esc(ip)}` : ''}</option>`;
      }).join('')
    : '<option value="InternetGatewayDevice.WANDevice.1.WANConnectionDevice.1.WANPPPConnection.1">WANPPPConnection 1</option>';

  const lastMappingTask = tasks.find((task) => (task.payload || '').includes('PortMapping'));
  const mappingTaskNotice = lastMappingTask && ['pending', 'running', 'failed'].includes(lastMappingTask.status)
    ? `<div class="row-wrap mb-10">
        <span class="muted fs-115">${t('Task Port Forwarding terakhir:')}</span>
        <span class="tag ${lastMappingTask.status === 'failed' ? 'tag-off' : 'tag-warn'}">${esc(lastMappingTask.status)}</span>
        ${lastMappingTask.result ? `<span class="muted fs-115 wrap-anywhere">${esc(lastMappingTask.result)}</span>` : ''}
      </div>`
    : '';

  const activeMappings = portMappings.filter(isPortMappingEnabled);
  const mappingRows = portMappings.map((mapping) => {
    const leaves = mapping.leaves;
    const enabled = isPortMappingEnabled(mapping);
    const name = leaves['X_ZTE-COM_Name'] || leaves.PortMappingDescription || t('Mapping {index}', { index: mapping.idx });
    const externalEnd = leaves.ExternalPortEndRange;
    const externalPort = externalEnd && externalEnd !== leaves.ExternalPort
      ? `${leaves.ExternalPort || '-'}-${externalEnd}`
      : (leaves.ExternalPort || '-');
    const internalEnd = leaves['X_ZTE-COM_InternalPortEndRange'];
    const internalPort = internalEnd && internalEnd !== leaves.InternalPort
      ? `${leaves.InternalPort || '-'}-${internalEnd}`
      : (leaves.InternalPort || '-');

    const objectPath = `${mapping.wanBase}.PortMapping.${mapping.idx}.`;
    const extEndRaw = leaves.ExternalPortEndRange && leaves.ExternalPortEndRange !== leaves.ExternalPort
      ? leaves.ExternalPortEndRange
      : '';
    const intEndRaw = internalEnd && internalEnd !== leaves.InternalPort ? internalEnd : '';

    return `
      <tr>
        <td><strong>${esc(name)}</strong></td>
        <td class="mono">${esc(mapping.wanBase.replace(/^InternetGatewayDevice\.WANDevice\.\d+\./, ''))}</td>
        <td class="mono">${esc(leaves.PortMappingProtocol || '-')}</td>
        <td class="mono">${esc(externalPort)}</td>
        <td class="mono">${esc(leaves.InternalClient || '-')}:${esc(internalPort)}</td>
        <td>
          ${enabled
            ? `<span class="tag tag-on">${t('Aktif')}</span>`
            : `<span class="tag tag-warn">${t('Nonaktif')}</span>`}
        </td>
        <td>
          <div class="row row-actions">
            <button
              type="button"
              class="btn btn-ghost btn-sm"
              title="${t('Edit port forwarding')}"
              data-action="edit-port-mapping"
              data-id="${esc(device.id)}"
              data-object="${esc(objectPath)}"
              data-wan="${esc(mapping.wanBase)}"
              data-name="${esc(name)}"
              data-proto="${esc(leaves.PortMappingProtocol || 'TCP')}"
              data-ext="${esc(leaves.ExternalPort || '')}"
              data-ext-end="${esc(extEndRaw)}"
              data-int="${esc(leaves.InternalPort || '')}"
              data-int-end="${esc(intEndRaw)}"
              data-client="${esc(leaves.InternalClient || '')}"
              data-remote="${esc(leaves.RemoteHost || '')}"
              data-enabled="${enabled ? '1' : '0'}">
              ${icon('edit', 'icon-sm')}
            </button>
            <button
              type="button"
              class="btn btn-ghost btn-sm btn-danger-ghost"
              title="${t('Hapus port forwarding')}"
              data-action="delete-port-mapping"
              data-id="${esc(device.id)}"
              data-object="${esc(objectPath)}"
              data-label="${esc(name)}">
              ${icon('trash', 'icon-sm')}
            </button>
          </div>
        </td>
      </tr>`;
  }).join('');

  return `
    <div class="row-between gap-bottom">
      <strong>${t('Konfigurasi WAN ({count} slot)', { count: wans.length })}</strong>
      <div class="row-wrap">
        <button type="button" class="btn btn-sm" data-action="toggle-panel" data-target="addWanBox">
          ${icon('plus', 'icon-sm')} ${t('Tambah WAN')}
        </button>
        <button type="button" class="btn btn-ghost btn-sm" data-action="refresh-device" data-id="${esc(device.id)}">
          ${icon('refresh', 'icon-sm')} ${t('Refresh WAN')}
        </button>
      </div>
    </div>

    <div class="subpanel" id="addWanBox" hidden>
      <div class="row-between gap-bottom">
        <h4>${t('Tambah konfigurasi WAN baru')}</h4>
        <div class="row-wrap">
          <button type="button" class="chip" data-action="apply-wan-preset" data-preset="pppoe">${t('PPPoE Routed')}</button>
          <button type="button" class="chip" data-action="apply-wan-preset" data-preset="fh">${t('FiberHome PPPoE')}</button>
          <button type="button" class="chip" data-action="apply-wan-preset" data-preset="bridge_ppp">${t('Bridge (WAN PPP)')}</button>
          <button type="button" class="chip" data-action="apply-wan-preset" data-preset="bridge_ip">${t('Bridge (WAN IP)')}</button>
        </div>
      </div>

      <div class="form-grid gap-bottom">
        <div class="field">
          <label for="aw_slot_type">${t('Tipe slot WAN')}</label>
          <select id="aw_slot_type" data-change="sync-wan-modes" data-wan-modes="${esc(JSON.stringify(wanModes))}">
            <option value="WANPPPConnection">${t('WANPPPConnection (PPP)')}</option>
            <option value="WANIPConnection">${t('WANIPConnection (IP)')}</option>
          </select>
        </div>
        <div class="field">
          <label for="aw_mode">${t('Connection Mode')}</label>
          <select id="aw_mode">${defaultModeOptions}</select>
        </div>
        <div class="field">
          <label for="aw_svc">${t('Service List')}</label>
          <select id="aw_svc">
            <option value="INTERNET">INTERNET</option>
            <option value="TR069_INTERNET">TR069_INTERNET</option>
            <option value="INTERNET_TR069_VOIP">INTERNET_TR069_VOIP</option>
            <option value="VOIP_INTERNET">VOIP_INTERNET</option>
            <option value="Other">${t('Other')}</option>
          </select>
        </div>
        <div class="field">
          <label>${t('WANConnDev / Slot Index')}</label>
          <div class="row">
            <input id="aw_wcd" type="number" value="1">
            <input id="aw_idx" type="number" value="${wans.length + 1}">
          </div>
        </div>
        <div class="field">
          <label for="aw_vlan">${t('VLAN ID (opsional)')}</label>
          <input id="aw_vlan" class="mono" placeholder="${t('mis. 100')}">
        </div>
        <div class="field">
          <label for="aw_dhcp">${t('DHCP Service (Bridge/LAN)')}</label>
          <select id="aw_dhcp">
            <option value="">${t('Default modem')}</option>
            <option value="false">${t('Nonaktif (Bridge / Hotspot)')}</option>
            <option value="true">${t('Aktif (DHCP dari modem)')}</option>
          </select>
        </div>
        <div class="field">
          <label for="aw_user">${t('PPPoE Username')}</label>
          <input id="aw_user" class="mono" placeholder="${t('user@isp')}">
        </div>
        <div class="field">
          <label for="aw_pass">${t('PPPoE Password')}</label>
          <input id="aw_pass" class="mono" placeholder="${t('password')}">
        </div>
        <div class="field field-stack">
          <label class="checkbox-row">
            <input type="checkbox" id="aw_create" checked>
            ${t('Kirim RPC AddObject')}
          </label>
        </div>
      </div>

      <div class="field mb-10">
        <label>${t('Bind LAN & WLAN interface')}</label>
        <div class="bind-group">${bindCheckboxes || `<span class="muted fs-115">${t('Belum ada antarmuka LAN/WLAN terbaca. Refresh perangkat terlebih dahulu.')}</span>`}</div>
      </div>

      <div class="row">
        <button type="button" class="btn btn-sm" data-action="submit-add-wan" data-id="${esc(device.id)}">
          ${t('Kirim Add WAN & Summon')}
        </button>
        <button type="button" class="btn btn-ghost btn-sm" data-action="toggle-panel" data-target="addWanBox">
          ${t('Batal')}
        </button>
      </div>
    </div>

    <div class="table-wrap gap-bottom">
      <table>
        <thead>
          <tr>
            <th>${t('Hapus')}</th>
            <th>${t('Slot WAN')}</th>
            <th>${t('Status')}</th>
            <th>${t('Enable')}</th>
            <th>${t('Conn Mode')}</th>
            <th>${t('Service List')}</th>
            <th>${t('VLAN ID')}</th>
            <th>${t('DHCP')}</th>
            <th>${t('PPPoE Username')}</th>
            <th>${t('PPPoE Password')}</th>
            <th>${t('External IP')}</th>
            <th>${t('MAC')}</th>
            <th>${t('Port Binding')}</th>
          </tr>
        </thead>
        <tbody>
          ${wans.length === 0
            ? `<tr><td colspan="13" class="empty-state">${t('Belum ada slot WAN terbaca. Tambahkan WAN atau refresh perangkat.')}</td></tr>`
            : rows}
        </tbody>
      </table>
    </div>

    <div class="row-between gap-bottom">
      <h4 class="mb-0">${t('Port forwarding ({active} aktif / {total} entri)', { active: activeMappings.length, total: portMappings.length })}</h4>
      <button type="button" class="btn btn-sm" data-action="open-add-port-mapping">
        ${icon('plus', 'icon-sm')} ${t('Tambah Port Forwarding')}
      </button>
    </div>
    ${mappingTaskNotice}

    <div class="subpanel" id="addPortForwardBox" hidden>
      <div class="row-between gap-bottom">
        <h4 id="pf_panel_title">${t('Tambah aturan port forwarding')}</h4>
      </div>
      <input type="hidden" id="pf_edit_object" value="">
      <div class="form-grid gap-bottom">
        <div class="field">
          <label for="pf_wan">${t('Slot WAN tujuan')}</label>
          <select id="pf_wan">${wanOptions}</select>
          <p class="field-hint">${t('Pilih WAN yang dipakai internet (biasanya PPPoE dengan Service INTERNET).')}</p>
        </div>
        <div class="field">
          <label for="pf_name">${t('Nama / deskripsi')}</label>
          <input id="pf_name" placeholder="${t('mis. CCTV, Server, Game')}">
        </div>
        <div class="field">
          <label for="pf_proto">${t('Protokol')}</label>
          <select id="pf_proto">
            <option value="TCP">TCP</option>
            <option value="UDP">UDP</option>
            <option value="TCP/UDP">TCP/UDP</option>
          </select>
        </div>
        <div class="field">
          <label for="pf_client">${t('IP tujuan internal')}</label>
          <input id="pf_client" class="mono" placeholder="${t('mis. 192.168.1.10')}">
        </div>
        <div class="field">
          <label>${t('Port eksternal (awal–akhir)')}</label>
          <div class="row">
            <input id="pf_ext" type="number" min="1" max="65535" placeholder="${t('8080')}">
            <input id="pf_ext_end" type="number" min="1" max="65535" placeholder="${t('opsional')}">
          </div>
        </div>
        <div class="field">
          <label>${t('Port internal (awal–akhir)')}</label>
          <div class="row">
            <input id="pf_int" type="number" min="1" max="65535" placeholder="${t('80')}">
            <input id="pf_int_end" type="number" min="1" max="65535" placeholder="${t('opsional')}">
          </div>
        </div>
        <div class="field">
          <label for="pf_remote">${t('Remote host (opsional)')}</label>
          <input id="pf_remote" class="mono" placeholder="${t('Kosong = semua')}">
        </div>
        <div class="field field-stack">
          <label class="checkbox-row">
            <input type="checkbox" id="pf_enabled" checked>
            ${t('Langsung aktifkan aturan')}
          </label>
        </div>
      </div>
      <div class="row">
        <button type="button" id="pf_submit_btn" class="btn btn-sm" data-action="submit-add-port-mapping" data-id="${esc(device.id)}">
          ${t('Kirim Add Port Forwarding & Summon')}
        </button>
        <button type="button" class="btn btn-ghost btn-sm" data-action="toggle-panel" data-target="addPortForwardBox">
          ${t('Batal')}
        </button>
      </div>
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>${t('Nama')}</th>
            <th>${t('Slot WAN')}</th>
            <th>${t('Protokol')}</th>
            <th>${t('Port Eksternal')}</th>
            <th>${t('Target Internal')}</th>
            <th>${t('Status')}</th>
            <th>${t('Aksi')}</th>
          </tr>
        </thead>
        <tbody>
          ${portMappings.length === 0
            ? `<tr><td colspan="7" class="empty-state">${t('Belum ada aturan port forwarding pada perangkat ini.')}</td></tr>`
            : mappingRows}
        </tbody>
      </table>
    </div>`;
}
