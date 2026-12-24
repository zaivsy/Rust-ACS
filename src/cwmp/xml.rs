use quick_xml::events::Event;
use quick_xml::Reader;
use std::collections::HashMap;

#[derive(Debug, Clone, Default)]
pub struct CwmpInform {
    pub cwmp_id: String,
    pub manufacturer: String,
    pub oui: String,
    pub product_class: String,
    pub serial_number: String,
    pub events: Vec<String>,
    pub params: HashMap<String, (String, String)>, // path -> (value, xsd_type)
}

#[derive(Debug, Clone, Default)]
pub struct ParameterInfo {
    pub name: String,
    pub writable: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ParameterAttribute {
    pub name: String,
    pub notification: i32,
    pub notification_change: bool,
    pub access_list: Vec<String>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub enum CwmpMessage {
    Empty,
    Malformed {
        cwmp_id: String,
    },
    Inform(CwmpInform),
    GetParameterValuesResponse {
        cwmp_id: String,
        params: HashMap<String, (String, String)>,
    },
    GetParameterNamesResponse {
        cwmp_id: String,
        params: Vec<ParameterInfo>,
    },
    GetParameterAttributesResponse {
        cwmp_id: String,
        params: Vec<ParameterAttribute>,
    },
    GetRPCMethodsResponse {
        cwmp_id: String,
        methods: Vec<String>,
    },
    ScheduleInformResponse {
        cwmp_id: String,
    },
    SetParameterValuesResponse {
        cwmp_id: String,
        status: i32,
    },
    SetParameterAttributesResponse {
        cwmp_id: String,
        status: i32,
    },
    TransferComplete {
        cwmp_id: String,
        command_key: String,
        fault_code: String,
        fault_string: String,
    },
    RebootResponse {
        cwmp_id: String,
    },
    AddObjectResponse {
        cwmp_id: String,
        instance_number: u32,
        status: i32,
    },
    DeleteObjectResponse {
        cwmp_id: String,
        status: i32,
    },
    DownloadResponse {
        cwmp_id: String,
        status: i32,
    },
    ScheduleDownloadResponse {
        cwmp_id: String,
    },
    CancelTransferResponse {
        cwmp_id: String,
        status: i32,
    },
    FactoryResetResponse {
        cwmp_id: String,
    },
    Fault {
        cwmp_id: String,
        code: String,
        message: String,
    },
    Unknown {
        cwmp_id: String,
        method: String,
    },
}

fn local_name(name: &[u8]) -> String {
    let s = String::from_utf8_lossy(name);
    match s.rsplit_once(':') {
        Some((_, loc)) => loc.to_string(),
        None => s.to_string(),
    }
}

/// Tolerant TR-069 SOAP/XML parser supporting ZTE, Huawei, Nokia, FiberHome, CIOT, TR-098 & TR-181 quirks
pub fn parse_cwmp_xml(xml: &str) -> CwmpMessage {
    let trimmed = xml.trim();
    if trimmed.is_empty() {
        return CwmpMessage::Empty;
    }

    let mut reader = Reader::from_str(trimmed);
    reader.config_mut().trim_text(true);

    let mut cwmp_id = "1".to_string();
    let mut method = String::new();
    let mut inform = CwmpInform::default();
    let mut params: HashMap<String, (String, String)> = HashMap::new();
    let mut fault_code = String::new();
    let mut fault_msg = String::new();
    let mut spv_status = 0i32;
    let mut add_instance = 0u32;
    let mut command_key = String::new();

    let mut stack: Vec<String> = Vec::new();
    let mut cur_param_name = String::new();
    let mut cur_param_val = String::new();
    let mut cur_param_type = "xsd:string".to_string();
    let mut in_pvs = false;
    let mut parse_failed = false;

    let mut param_infos: Vec<ParameterInfo> = Vec::new();
    let mut cur_info = ParameterInfo::default();
    let mut in_info = false;

    let mut param_attrs: Vec<ParameterAttribute> = Vec::new();
    let mut cur_attr = ParameterAttribute::default();
    let mut in_attr = false;
    let mut attr_access_item = String::new();
    let mut rpc_methods: Vec<String> = Vec::new();
    let mut in_method_list = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let loc = local_name(e.name().as_ref());
                if stack.last().map(|s| s.as_str()) == Some("Body") && method.is_empty() {
                    method = loc.clone();
                }
                if loc == "ParameterValueStruct" {
                    in_pvs = true;
                    cur_param_name.clear();
                    cur_param_val.clear();
                    cur_param_type = "xsd:string".to_string();
                } else if loc == "ParameterInfoStruct" {
                    in_info = true;
                    cur_info = ParameterInfo::default();
                } else if loc == "ParameterAttributeStruct" {
                    in_attr = true;
                    cur_attr = ParameterAttribute::default();
                } else if loc == "MethodList" {
                    in_method_list = true;
                } else if in_attr && loc == "string" {
                    attr_access_item.clear();
                } else if in_pvs && loc == "Value" {
                    for attr in e.attributes().flatten() {
                        let k = local_name(attr.key.as_ref());
                        if k == "type" {
                            cur_param_type = String::from_utf8_lossy(&attr.value).to_string();
                        }
                    }
                }
                stack.push(loc);
            }
            Ok(Event::End(e)) => {
                let loc = local_name(e.name().as_ref());
                if loc == "ParameterValueStruct" && in_pvs {
                    if !cur_param_name.is_empty() {
                        params.insert(
                            cur_param_name.clone(),
                            (cur_param_val.clone(), cur_param_type.clone()),
                        );
                    }
                    in_pvs = false;
                } else if loc == "ParameterInfoStruct" && in_info {
                    if !cur_info.name.is_empty() {
                        param_infos.push(cur_info.clone());
                    }
                    in_info = false;
                } else if loc == "ParameterAttributeStruct" && in_attr {
                    if !cur_attr.name.is_empty() {
                        param_attrs.push(cur_attr.clone());
                    }
                    in_attr = false;
                } else if loc == "MethodList" {
                    in_method_list = false;
                } else if in_attr && loc == "string" {
                    if !attr_access_item.is_empty() {
                        cur_attr.access_list.push(attr_access_item.clone());
                    }
                    attr_access_item.clear();
                }
                stack.pop();
            }
            Ok(Event::Empty(e)) => {
                // CPEs frequently encode empty response elements as self-closing
                // tags (e.g. <cwmp:RebootResponse/> or <cwmp:ScheduleInformResponse/>).
                let loc = local_name(e.name().as_ref());
                if stack.last().map(|s| s.as_str()) == Some("Body") && method.is_empty() {
                    method = loc.clone();
                }
                if in_pvs && loc == "Value" {
                    for attr in e.attributes().flatten() {
                        let k = local_name(attr.key.as_ref());
                        if k == "type" {
                            cur_param_type = String::from_utf8_lossy(&attr.value).to_string();
                        }
                    }
                }
            }
            Ok(Event::Text(e)) => {
                let text = e
                    .xml10_content()
                    .ok()
                    .and_then(|c| quick_xml::escape::unescape(c.as_ref()).ok().map(|s| s.into_owned()))
                    .unwrap_or_default();
                if text.is_empty() {
                    continue;
                }
                let cur = stack.last().map(|s| s.as_str()).unwrap_or("");
                let parent = if stack.len() >= 2 {
                    stack[stack.len() - 2].as_str()
                } else {
                    ""
                };

                if cur == "ID" && parent == "Header" {
                    cwmp_id = text;
                } else if in_pvs && cur == "Name" {
                    cur_param_name = text.trim().to_string();
                } else if in_pvs && cur == "Value" {
                    cur_param_val = text;
                } else if in_info && cur == "Name" {
                    cur_info.name = text.trim().to_string();
                } else if in_info && cur == "Writable" {
                    let t = text.trim();
                    cur_info.writable = t == "1" || t.eq_ignore_ascii_case("true");
                } else if in_attr && cur == "Name" {
                    cur_attr.name = text.trim().to_string();
                } else if in_attr && cur == "Notification" {
                    cur_attr.notification = text.trim().parse().unwrap_or(0);
                } else if in_attr && cur == "NotificationChange" {
                    let t = text.trim();
                    cur_attr.notification_change = t == "1" || t.eq_ignore_ascii_case("true");
                } else if in_attr && cur == "string" {
                    attr_access_item = text.trim().to_string();
                } else if in_method_list && cur == "string" {
                    rpc_methods.push(text.trim().to_string());
                } else if parent == "DeviceId" {
                    match cur {
                        "Manufacturer" => inform.manufacturer = text,
                        "OUI" => inform.oui = text,
                        "ProductClass" => inform.product_class = text,
                        "SerialNumber" => inform.serial_number = text,
                        _ => {}
                    }
                } else if cur == "EventCode" {
                    inform.events.push(text);
                } else if cur == "FaultCode" || cur == "faultcode" {
                    fault_code = text;
                } else if cur == "FaultString" || cur == "faultstring" {
                    fault_msg = text;
                } else if cur == "CommandKey" && method == "TransferComplete" {
                    command_key = text.trim().to_string();
                } else if cur == "Status"
                    && matches!(
                        method.as_str(),
                        "SetParameterValuesResponse"
                            | "SetParameterAttributesResponse"
                            | "AddObjectResponse"
                            | "DeleteObjectResponse"
                            | "DownloadResponse"
                            | "CancelTransferResponse"
                    )
                {
                    spv_status = text.parse().unwrap_or(0);
                } else if cur == "InstanceNumber" && method == "AddObjectResponse" {
                    add_instance = text.parse().unwrap_or(0);
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => {
                parse_failed = true;
                break;
            }
            _ => {}
        }
    }

    if parse_failed {
        return CwmpMessage::Malformed { cwmp_id };
    }

    match method.as_str() {
        "Inform" => {
            inform.cwmp_id = cwmp_id;
            inform.params = params;
            CwmpMessage::Inform(inform)
        }
        "GetParameterValuesResponse" => CwmpMessage::GetParameterValuesResponse { cwmp_id, params },
        "GetParameterNamesResponse" => CwmpMessage::GetParameterNamesResponse {
            cwmp_id,
            params: param_infos,
        },
        "GetParameterAttributesResponse" => CwmpMessage::GetParameterAttributesResponse {
            cwmp_id,
            params: param_attrs,
        },
        "GetRPCMethodsResponse" => CwmpMessage::GetRPCMethodsResponse {
            cwmp_id,
            methods: rpc_methods,
        },
        "ScheduleInformResponse" => CwmpMessage::ScheduleInformResponse { cwmp_id },
        "SetParameterValuesResponse" => CwmpMessage::SetParameterValuesResponse {
            cwmp_id,
            status: spv_status,
        },
        "SetParameterAttributesResponse" => CwmpMessage::SetParameterAttributesResponse {
            cwmp_id,
            status: spv_status,
        },
        "TransferComplete" => CwmpMessage::TransferComplete {
            cwmp_id,
            command_key,
            fault_code,
            fault_string: fault_msg,
        },
        "RebootResponse" => CwmpMessage::RebootResponse { cwmp_id },
        "AddObjectResponse" => CwmpMessage::AddObjectResponse {
            cwmp_id,
            instance_number: add_instance,
            status: spv_status,
        },
        "DeleteObjectResponse" => CwmpMessage::DeleteObjectResponse {
            cwmp_id,
            status: spv_status,
        },
        "DownloadResponse" => CwmpMessage::DownloadResponse {
            cwmp_id,
            status: spv_status,
        },
        "ScheduleDownloadResponse" => CwmpMessage::ScheduleDownloadResponse { cwmp_id },
        "CancelTransferResponse" => CwmpMessage::CancelTransferResponse {
            cwmp_id,
            status: spv_status,
        },
        "FactoryResetResponse" => CwmpMessage::FactoryResetResponse { cwmp_id },
        "Fault" => CwmpMessage::Fault {
            cwmp_id,
            code: fault_code,
            message: fault_msg,
        },
        "" => CwmpMessage::Empty,
        _ => CwmpMessage::Unknown { cwmp_id, method },
    }
}

#[derive(Debug, Clone, Default)]
pub struct ParameterFault {
    pub name: String,
    pub code: String,
    pub message: String,
}

/// Parse per-parameter faults inside `<SetParameterValuesFault>` blocks.
/// Returns one entry per rejected parameter so the ACS can learn which
/// parameter names are unsupported by a specific ONT.
pub fn parse_set_parameter_faults(xml: &str) -> Vec<ParameterFault> {
    let mut reader = Reader::from_str(xml.trim());
    reader.config_mut().trim_text(true);

    let mut stack: Vec<String> = Vec::new();
    let mut out = Vec::new();
    let mut in_spv = false;
    let mut current = ParameterFault::default();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let loc = local_name(e.name().as_ref());
                if loc == "SetParameterValuesFault" {
                    in_spv = true;
                    current = ParameterFault::default();
                }
                stack.push(loc);
            }
            Ok(Event::End(e)) => {
                let loc = local_name(e.name().as_ref());
                if loc == "SetParameterValuesFault" && in_spv {
                    if !current.name.is_empty() || !current.code.is_empty() || !current.message.is_empty() {
                        out.push(current.clone());
                    }
                    in_spv = false;
                }
                stack.pop();
            }
            Ok(Event::Text(e)) => {
                if !in_spv {
                    continue;
                }
                let text = e
                    .xml10_content()
                    .ok()
                    .and_then(|c| quick_xml::escape::unescape(c.as_ref()).ok().map(|s| s.into_owned()))
                    .unwrap_or_default();
                if text.trim().is_empty() {
                    continue;
                }
                match stack.last().map(|s| s.as_str()).unwrap_or("") {
                    "ParameterName" => current.name = text.trim().to_string(),
                    "FaultCode" => current.code = text.trim().to_string(),
                    "FaultString" => current.message = text.trim().to_string(),
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(_) => break,
            _ => {}
        }
    }

    out
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn build_inform_response(cwmp_id: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:soap-enc="http://schemas.xmlsoap.org/soap/encoding/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soap-env:Header>
    <cwmp:ID soap-env:mustUnderstand="1">{}</cwmp:ID>
  </soap-env:Header>
  <soap-env:Body>
    <cwmp:InformResponse>
      <MaxEnvelopes>1</MaxEnvelopes>
    </cwmp:InformResponse>
  </soap-env:Body>
</soap-env:Envelope>"#,
        xml_escape(cwmp_id)
    )
}

pub fn build_get_parameter_values(cwmp_id: &str, paths: &[String]) -> String {
    let mut items = String::new();
    for p in paths {
        items.push_str(&format!("        <string>{}</string>\n", xml_escape(p)));
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:soap-enc="http://schemas.xmlsoap.org/soap/encoding/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soap-env:Header>
    <cwmp:ID soap-env:mustUnderstand="1">{}</cwmp:ID>
  </soap-env:Header>
  <soap-env:Body>
    <cwmp:GetParameterValues>
      <ParameterNames soap-enc:arrayType="xsd:string[{}]">
{}      </ParameterNames>
    </cwmp:GetParameterValues>
  </soap-env:Body>
</soap-env:Envelope>"#,
        xml_escape(cwmp_id),
        paths.len(),
        items
    )
}

pub struct ParameterAttributeUpdate {
    pub name: String,
    pub notification_change: bool,
    pub notification: i32,
    pub access_list: Vec<String>,
}

pub fn build_get_parameter_names(cwmp_id: &str, parameter_path: &str, next_level: bool) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soap-env:Header>
    <cwmp:ID soap-env:mustUnderstand="1">{}</cwmp:ID>
  </soap-env:Header>
  <soap-env:Body>
    <cwmp:GetParameterNames>
      <ParameterPath>{}</ParameterPath>
      <NextLevel>{}</NextLevel>
    </cwmp:GetParameterNames>
  </soap-env:Body>
</soap-env:Envelope>"#,
        xml_escape(cwmp_id),
        xml_escape(parameter_path),
        if next_level { "1" } else { "0" }
    )
}

pub fn build_get_parameter_attributes(cwmp_id: &str, parameter_names: &[String]) -> String {
    let mut items = String::new();
    for name in parameter_names {
        items.push_str(&format!("        <string>{}</string>\n", xml_escape(name)));
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:soap-enc="http://schemas.xmlsoap.org/soap/encoding/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soap-env:Header>
    <cwmp:ID soap-env:mustUnderstand="1">{}</cwmp:ID>
  </soap-env:Header>
  <soap-env:Body>
    <cwmp:GetParameterAttributes>
      <ParameterNames soap-enc:arrayType="xsd:string[{}]">
{}      </ParameterNames>
    </cwmp:GetParameterAttributes>
  </soap-env:Body>
</soap-env:Envelope>"#,
        xml_escape(cwmp_id),
        parameter_names.len(),
        items
    )
}

pub fn build_set_parameter_attributes(
    cwmp_id: &str,
    updates: &[ParameterAttributeUpdate],
    parameter_key: &str,
) -> String {
    let mut items = String::new();
    for update in updates {
        let mut access_items = String::new();
        for item in &update.access_list {
            access_items.push_str(&format!(
                "              <string>{}</string>\n",
                xml_escape(item)
            ));
        }
        items.push_str(&format!(
            "        <ParameterAttributeStruct>\n          <Name>{}</Name>\n          <NotificationChange>{}</NotificationChange>\n          <Notification>{}</Notification>\n          <AccessList soap-enc:arrayType=\"xsd:string[{}]\">\n{}          </AccessList>\n        </ParameterAttributeStruct>\n",
            xml_escape(&update.name),
            if update.notification_change { "1" } else { "0" },
            update.notification,
            update.access_list.len(),
            access_items
        ));
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:soap-enc="http://schemas.xmlsoap.org/soap/encoding/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soap-env:Header>
    <cwmp:ID soap-env:mustUnderstand="1">{}</cwmp:ID>
  </soap-env:Header>
  <soap-env:Body>
    <cwmp:SetParameterAttributes>
      <ParameterList soap-enc:arrayType="cwmp:ParameterAttributeStruct[{}]">
{}      </ParameterList>
      <ParameterKey>{}</ParameterKey>
    </cwmp:SetParameterAttributes>
  </soap-env:Body>
</soap-env:Envelope>"#,
        xml_escape(cwmp_id),
        updates.len(),
        items,
        xml_escape(parameter_key)
    )
}

pub fn build_get_rpc_methods(cwmp_id: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soap-env:Header>
    <cwmp:ID soap-env:mustUnderstand="1">{}</cwmp:ID>
  </soap-env:Header>
  <soap-env:Body>
    <cwmp:GetRPCMethods/>
  </soap-env:Body>
</soap-env:Envelope>"#,
        xml_escape(cwmp_id)
    )
}

pub fn build_schedule_inform(cwmp_id: &str, delay_seconds: u32, command_key: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soap-env:Header>
    <cwmp:ID soap-env:mustUnderstand="1">{}</cwmp:ID>
  </soap-env:Header>
  <soap-env:Body>
    <cwmp:ScheduleInform>
      <DelaySeconds>{}</DelaySeconds>
      <CommandKey>{}</CommandKey>
    </cwmp:ScheduleInform>
  </soap-env:Body>
</soap-env:Envelope>"#,
        xml_escape(cwmp_id),
        delay_seconds,
        xml_escape(command_key)
    )
}

pub fn build_transfer_complete_response(cwmp_id: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soap-env:Header>
    <cwmp:ID soap-env:mustUnderstand="1">{}</cwmp:ID>
  </soap-env:Header>
  <soap-env:Body>
    <cwmp:TransferCompleteResponse/>
  </soap-env:Body>
</soap-env:Envelope>"#,
        xml_escape(cwmp_id)
    )
}

pub fn build_set_parameter_values(
    cwmp_id: &str,
    updates: &[(String, String, String)],
    parameter_key: &str,
) -> String {
    let mut items = String::new();
    for (name, val, xsd_type) in updates {
        let t = if xsd_type.is_empty() { "xsd:string" } else { xsd_type };
        items.push_str(&format!(
            "        <ParameterValueStruct>\n          <Name>{}</Name>\n          <Value xsi:type=\"{}\">{}</Value>\n        </ParameterValueStruct>\n",
            xml_escape(name),
            xml_escape(t),
            xml_escape(val)
        ));
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:soap-enc="http://schemas.xmlsoap.org/soap/encoding/" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soap-env:Header>
    <cwmp:ID soap-env:mustUnderstand="1">{}</cwmp:ID>
  </soap-env:Header>
  <soap-env:Body>
    <cwmp:SetParameterValues>
      <ParameterList soap-enc:arrayType="cwmp:ParameterValueStruct[{}]">
{}      </ParameterList>
      <ParameterKey>{}</ParameterKey>
    </cwmp:SetParameterValues>
  </soap-env:Body>
</soap-env:Envelope>"#,
        xml_escape(cwmp_id),
        updates.len(),
        items,
        xml_escape(parameter_key)
    )
}

pub fn build_reboot(cwmp_id: &str, command_key: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soap-env:Header>
    <cwmp:ID soap-env:mustUnderstand="1">{}</cwmp:ID>
  </soap-env:Header>
  <soap-env:Body>
    <cwmp:Reboot>
      <CommandKey>{}</CommandKey>
    </cwmp:Reboot>
  </soap-env:Body>
</soap-env:Envelope>"#,
        xml_escape(cwmp_id),
        xml_escape(command_key)
    )
}

pub fn build_add_object(cwmp_id: &str, object_name: &str, parameter_key: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soap-env:Header>
    <cwmp:ID soap-env:mustUnderstand="1">{}</cwmp:ID>
  </soap-env:Header>
  <soap-env:Body>
    <cwmp:AddObject>
      <ObjectName>{}</ObjectName>
      <ParameterKey>{}</ParameterKey>
    </cwmp:AddObject>
  </soap-env:Body>
</soap-env:Envelope>"#,
        xml_escape(cwmp_id),
        xml_escape(object_name),
        xml_escape(parameter_key)
    )
}

pub fn build_delete_object(cwmp_id: &str, object_name: &str, parameter_key: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soap-env:Header>
    <cwmp:ID soap-env:mustUnderstand="1">{}</cwmp:ID>
  </soap-env:Header>
  <soap-env:Body>
    <cwmp:DeleteObject>
      <ObjectName>{}</ObjectName>
      <ParameterKey>{}</ParameterKey>
    </cwmp:DeleteObject>
  </soap-env:Body>
</soap-env:Envelope>"#,
        xml_escape(cwmp_id),
        xml_escape(object_name),
        xml_escape(parameter_key)
    )
}

pub fn build_download(
    cwmp_id: &str,
    file_type: &str,
    url: &str,
    file_size: u64,
    command_key: &str,
) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soap-env:Header>
    <cwmp:ID soap-env:mustUnderstand="1">{}</cwmp:ID>
  </soap-env:Header>
  <soap-env:Body>
    <cwmp:Download>
      <CommandKey>{}</CommandKey>
      <FileType>{}</FileType>
      <URL>{}</URL>
      <Username></Username>
      <Password></Password>
      <FileSize>{}</FileSize>
      <TargetFileName></TargetFileName>
      <DelaySeconds>0</DelaySeconds>
      <SuccessURL></SuccessURL>
      <FailureURL></FailureURL>
    </cwmp:Download>
  </soap-env:Body>
</soap-env:Envelope>"#,
        xml_escape(cwmp_id),
        xml_escape(command_key),
        xml_escape(file_type),
        xml_escape(url),
        file_size
    )
}

pub fn build_schedule_download(
    cwmp_id: &str,
    file_type: &str,
    url: &str,
    file_size: u64,
    delay_seconds: u32,
    command_key: &str,
) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soap-env:Header>
    <cwmp:ID soap-env:mustUnderstand="1">{}</cwmp:ID>
  </soap-env:Header>
  <soap-env:Body>
    <cwmp:ScheduleDownload>
      <CommandKey>{}</CommandKey>
      <FileType>{}</FileType>
      <URL>{}</URL>
      <Username></Username>
      <Password></Password>
      <FileSize>{}</FileSize>
      <TargetFileName></TargetFileName>
      <DelaySeconds>{}</DelaySeconds>
      <SuccessURL></SuccessURL>
      <FailureURL></FailureURL>
    </cwmp:ScheduleDownload>
  </soap-env:Body>
</soap-env:Envelope>"#,
        xml_escape(cwmp_id),
        xml_escape(command_key),
        xml_escape(file_type),
        xml_escape(url),
        file_size,
        delay_seconds
    )
}

pub fn build_cancel_transfer(cwmp_id: &str, command_key: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soap-env:Header>
    <cwmp:ID soap-env:mustUnderstand="1">{}</cwmp:ID>
  </soap-env:Header>
  <soap-env:Body>
    <cwmp:CancelTransfer>
      <CommandKey>{}</CommandKey>
    </cwmp:CancelTransfer>
  </soap-env:Body>
</soap-env:Envelope>"#,
        xml_escape(cwmp_id),
        xml_escape(command_key)
    )
}

pub fn build_soap_fault(cwmp_id: &str, code: &str, message: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soap-env:Header>
    <cwmp:ID soap-env:mustUnderstand="1">{}</cwmp:ID>
  </soap-env:Header>
  <soap-env:Body>
    <soap-env:Fault>
      <faultcode>Client</faultcode>
      <faultstring>CWMP fault</faultstring>
      <detail>
        <cwmp:Fault>
          <FaultCode>{}</FaultCode>
          <FaultString>{}</FaultString>
        </cwmp:Fault>
      </detail>
    </soap-env:Fault>
  </soap-env:Body>
</soap-env:Envelope>"#,
        xml_escape(cwmp_id),
        xml_escape(code),
        xml_escape(message)
    )
}

pub fn build_factory_reset(cwmp_id: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/" xmlns:cwmp="urn:dslforum-org:cwmp-1-0">
  <soap-env:Header>
    <cwmp:ID soap-env:mustUnderstand="1">{}</cwmp:ID>
  </soap-env:Header>
  <soap-env:Body>
    <cwmp:FactoryReset/>
  </soap-env:Body>
</soap-env:Envelope>"#,
        xml_escape(cwmp_id)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_set_parameter_value_faults() {
        let xml = r#"<SOAP-ENV:Envelope><SOAP-ENV:Body><SOAP-ENV:Fault><detail><cwmp:Fault>
            <FaultCode>9003</FaultCode>
            <FaultString>Invalid arguments</FaultString>
            <SetParameterValuesFault>
                <ParameterName>InternetGatewayDevice.LANDevice.1.WLANConfiguration.1.X_HW_WPAKey</ParameterName>
                <FaultCode>9005</FaultCode>
                <FaultString>Invalid parameter name</FaultString>
            </SetParameterValuesFault>
            <SetParameterValuesFault>
                <ParameterName>InternetGatewayDevice.UserInterface.X_ZTE-COM_WebUserInfo.</ParameterName>
                <FaultCode>9002</FaultCode>
                <FaultString>Internal error</FaultString>
            </SetParameterValuesFault>
        </cwmp:Fault></detail></SOAP-ENV:Fault></SOAP-ENV:Body></SOAP-ENV:Envelope>"#;

        let faults = parse_set_parameter_faults(xml);
        assert_eq!(faults.len(), 2);
        assert_eq!(
            faults[0].name,
            "InternetGatewayDevice.LANDevice.1.WLANConfiguration.1.X_HW_WPAKey"
        );
        assert_eq!(faults[0].code, "9005");
        assert_eq!(faults[0].message, "Invalid parameter name");
        assert_eq!(faults[1].code, "9002");
    }

    #[test]
    fn malformed_xml_is_reported_instead_of_empty() {
        let msg = parse_cwmp_xml("<soap:Envelope><soap:Body><cwmp:Inform></soap:Body>");
        assert!(matches!(msg, CwmpMessage::Malformed { .. }));
    }

    #[test]
    fn soap_fault_contains_cwmp_fault_code() {
        let xml = build_soap_fault("id-1", "9000", "Method not supported");
        assert!(xml.contains("<cwmp:ID soap-env:mustUnderstand=\"1\">id-1</cwmp:ID>"));
        assert!(xml.contains("<FaultCode>9000</FaultCode>"));
        assert!(xml.contains("<FaultString>Method not supported</FaultString>"));
    }

    #[test]
    fn builds_parameter_names_and_attributes_requests() {
        let names = build_get_parameter_names("1", "InternetGatewayDevice.WANDevice.", true);
        assert!(names.contains("<ParameterPath>InternetGatewayDevice.WANDevice.</ParameterPath>"));
        assert!(names.contains("<NextLevel>1</NextLevel>"));

        let attrs = build_get_parameter_attributes("2", &["InternetGatewayDevice.DeviceInfo.".into()]);
        assert!(attrs.contains("cwmp:GetParameterAttributes"));
        assert!(attrs.contains("InternetGatewayDevice.DeviceInfo."));

        let set = build_set_parameter_attributes(
            "3",
            &[ParameterAttributeUpdate {
                name: "InternetGatewayDevice.ManagementServer.PeriodicInformEnable".into(),
                notification_change: true,
                notification: 2,
                access_list: vec!["acs".into()],
            }],
            "attr-key",
        );
        assert!(set.contains("<ParameterKey>attr-key</ParameterKey>"));
        assert!(set.contains("<Notification>2</Notification>"));
        assert!(set.contains("<string>acs</string>"));

        let tc = build_transfer_complete_response("4");
        assert!(tc.contains("<cwmp:TransferCompleteResponse/>"));

        let rpc = build_get_rpc_methods("5");
        assert!(rpc.contains("<cwmp:GetRPCMethods/>"));
        let sched = build_schedule_inform("6", 30, "sched-key");
        assert!(sched.contains("<DelaySeconds>30</DelaySeconds>"));
        assert!(sched.contains("<CommandKey>sched-key</CommandKey>"));
        let sched_dl = build_schedule_download(
            "7",
            "1 Firmware Upgrade Image",
            "http://acs/acs-files/tok",
            123,
            120,
            "dl-key",
        );
        assert!(sched_dl.contains("<cwmp:ScheduleDownload>"));
        assert!(sched_dl.contains("<DelaySeconds>120</DelaySeconds>"));
        assert!(sched_dl.contains("<CommandKey>dl-key</CommandKey>"));
        let cancel = build_cancel_transfer("8", "dl-key");
        assert!(cancel.contains("<cwmp:CancelTransfer>"));
        assert!(cancel.contains("<CommandKey>dl-key</CommandKey>"));
    }

    #[test]
    fn parses_get_parameter_names_and_attributes_responses() {
        let names_xml = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Header><cwmp:ID xmlns:cwmp="urn:dslforum-org:cwmp-1-0">7</cwmp:ID></soap:Header><soap:Body><cwmp:GetParameterNamesResponse xmlns:cwmp="urn:dslforum-org:cwmp-1-0"><ParameterList><ParameterInfoStruct><Name>Device.DeviceInfo.SerialNumber</Name><Writable>0</Writable></ParameterInfoStruct><ParameterInfoStruct><Name>Device.DeviceInfo.Description</Name><Writable>1</Writable></ParameterInfoStruct></ParameterList></cwmp:GetParameterNamesResponse></soap:Body></soap:Envelope>"#;
        match parse_cwmp_xml(names_xml) {
            CwmpMessage::GetParameterNamesResponse { cwmp_id, params } => {
                assert_eq!(cwmp_id, "7");
                assert_eq!(params.len(), 2);
                assert_eq!(params[0].name, "Device.DeviceInfo.SerialNumber");
                assert!(!params[0].writable);
                assert!(params[1].writable);
            }
            other => panic!("unexpected: {:?}", other),
        }

        let attrs_xml = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><cwmp:GetParameterAttributesResponse xmlns:cwmp="urn:dslforum-org:cwmp-1-0"><ParameterList><ParameterAttributeStruct><Name>Device.ManagementServer.PeriodicInformInterval</Name><Notification>2</Notification><NotificationChange>1</NotificationChange><AccessList><string>acs</string></AccessList></ParameterAttributeStruct></ParameterList></cwmp:GetParameterAttributesResponse></soap:Body></soap:Envelope>"#;
        match parse_cwmp_xml(attrs_xml) {
            CwmpMessage::GetParameterAttributesResponse { params, .. } => {
                assert_eq!(params.len(), 1);
                assert_eq!(params[0].notification, 2);
                assert!(params[0].notification_change);
                assert_eq!(params[0].access_list, vec!["acs".to_string()]);
            }
            other => panic!("unexpected: {:?}", other),
        }

        let set_attrs_xml = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><cwmp:SetParameterAttributesResponse xmlns:cwmp="urn:dslforum-org:cwmp-1-0"><Status>0</Status></cwmp:SetParameterAttributesResponse></soap:Body></soap:Envelope>"#;
        assert!(matches!(
            parse_cwmp_xml(set_attrs_xml),
            CwmpMessage::SetParameterAttributesResponse { status: 0, .. }
        ));
    }

    #[test]
    fn parses_get_rpc_methods_and_schedule_inform_responses() {
        let rpc_xml = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><cwmp:GetRPCMethodsResponse xmlns:cwmp="urn:dslforum-org:cwmp-1-0"><MethodList><string>Inform</string><string>GetParameterValues</string><string>SetParameterValues</string></MethodList></cwmp:GetRPCMethodsResponse></soap:Body></soap:Envelope>"#;
        match parse_cwmp_xml(rpc_xml) {
            CwmpMessage::GetRPCMethodsResponse { methods, .. } => {
                assert_eq!(methods, vec!["Inform", "GetParameterValues", "SetParameterValues"]);
            }
            other => panic!("unexpected: {:?}", other),
        }

        let sched_xml = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><cwmp:ScheduleInformResponse xmlns:cwmp="urn:dslforum-org:cwmp-1-0"/></soap:Body></soap:Envelope>"#;
        assert!(matches!(
            parse_cwmp_xml(sched_xml),
            CwmpMessage::ScheduleInformResponse { .. }
        ));

        let sched_dl_xml = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><cwmp:ScheduleDownloadResponse xmlns:cwmp="urn:dslforum-org:cwmp-1-0"/></soap:Body></soap:Envelope>"#;
        assert!(matches!(
            parse_cwmp_xml(sched_dl_xml),
            CwmpMessage::ScheduleDownloadResponse { .. }
        ));

        let cancel_xml = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><cwmp:CancelTransferResponse xmlns:cwmp="urn:dslforum-org:cwmp-1-0"><Status>0</Status></cwmp:CancelTransferResponse></soap:Body></soap:Envelope>"#;
        assert!(matches!(
            parse_cwmp_xml(cancel_xml),
            CwmpMessage::CancelTransferResponse { status: 0, .. }
        ));
    }

    #[test]
    fn parses_transfer_complete_success_and_fault() {
        let ok_xml = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Header><cwmp:ID xmlns:cwmp="urn:dslforum-org:cwmp-1-0">9</cwmp:ID></soap:Header><soap:Body><cwmp:TransferComplete xmlns:cwmp="urn:dslforum-org:cwmp-1-0"><CommandKey>rustacs-abc</CommandKey><FaultStruct><FaultCode>0</FaultCode><FaultString></FaultString></FaultStruct><TransferCompleteTime>2026-12-18T00:00:00Z</TransferCompleteTime></cwmp:TransferComplete></soap:Body></soap:Envelope>"#;
        match parse_cwmp_xml(ok_xml) {
            CwmpMessage::TransferComplete { cwmp_id, command_key, fault_code, .. } => {
                assert_eq!(cwmp_id, "9");
                assert_eq!(command_key, "rustacs-abc");
                assert_eq!(fault_code, "0");
            }
            other => panic!("unexpected: {:?}", other),
        }

        let fail_xml = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><cwmp:TransferComplete xmlns:cwmp="urn:dslforum-org:cwmp-1-0"><CommandKey>k</CommandKey><FaultStruct><FaultCode>9012</FaultCode><FaultString>Download failed</FaultString></FaultStruct></cwmp:TransferComplete></soap:Body></soap:Envelope>"#;
        match parse_cwmp_xml(fail_xml) {
            CwmpMessage::TransferComplete { fault_code, fault_string, .. } => {
                assert_eq!(fault_code, "9012");
                assert_eq!(fault_string, "Download failed");
            }
            other => panic!("unexpected: {:?}", other),
        }
    }

    #[test]
    fn builders_use_supplied_parameter_and_command_keys() {
        let spv = build_set_parameter_values(
            "1",
            &[(
                "InternetGatewayDevice.Test".into(),
                "value".into(),
                "xsd:string".into(),
            )],
            "key-123",
        );
        assert!(spv.contains("<ParameterKey>key-123</ParameterKey>"));
        assert!(build_reboot("1", "cmd-1").contains("<CommandKey>cmd-1</CommandKey>"));
        assert!(build_download("1", "1 Firmware Upgrade Image", "http://x/fw", 10, "cmd-2")
            .contains("<CommandKey>cmd-2</CommandKey>"));
    }
}


fn f670_xml_chars_valid(s: &str) -> bool {
    s.chars().all(|c| matches!(
        c as u32,
        0x9 | 0xa | 0xd |
        0x20..=0xd7ff |
        0xe000..=0xfffd |
        0x10000..=0x10ffff
    ))
}

fn f670_plain_value_valid(raw: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(raw) else {
        return false;
    };

    if !f670_xml_chars_valid(text) {
        return false;
    }

    quick_xml::escape::unescape(text)
        .map(|v| f670_xml_chars_valid(v.as_ref()))
        .unwrap_or(false)
}

fn f670_xml_structure_valid(raw: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(raw) else {
        return false;
    };

    if !f670_xml_chars_valid(text) {
        return false;
    }

    let mut reader = Reader::from_str(text);
    let mut depth = 0usize;
    let mut roots = 0usize;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if e.attributes().any(|a| a.is_err()) {
                    return false;
                }
                if depth == 0 {
                    roots += 1;
                }
                depth += 1;
            }
            Ok(Event::Empty(e)) => {
                if e.attributes().any(|a| a.is_err()) {
                    return false;
                }
                if depth == 0 {
                    roots += 1;
                }
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            Ok(Event::Text(e)) => {
                if !f670_plain_value_valid(e.as_ref()) {
                    return false;
                }
            }
            Ok(Event::GeneralRef(e)) => {
                let Ok(name) = std::str::from_utf8(e.as_ref()) else {
                    return false;
                };
                let reference = format!("&{};", name);
                if !f670_plain_value_valid(reference.as_bytes()) {
                    return false;
                }
            }
            Ok(Event::DocType(_)) => return false,
            Ok(Event::Eof) => return depth == 0 && roots == 1,
            Err(_) => return false,
            _ => {}
        }
    }
}

pub fn f670_inform_candidate(raw: &[u8]) -> bool {
    static PATTERN: std::sync::OnceLock<regex::bytes::Regex> =
        std::sync::OnceLock::new();

    PATTERN.get_or_init(|| {
        regex::bytes::Regex::new(
            r"(?-u)<(?:[A-Za-z_][A-Za-z0-9_.-]*:)?Inform(?:\s|>)"
        ).unwrap()
    }).is_match(raw)
}

pub fn recover_f670_inform_utf8(
    raw: &[u8],
) -> Result<(String, usize), &'static str> {
    static BLOCK: std::sync::OnceLock<regex::bytes::Regex> =
        std::sync::OnceLock::new();
    static INNER: std::sync::OnceLock<regex::bytes::Regex> =
        std::sync::OnceLock::new();
    static MARKUP: std::sync::OnceLock<regex::bytes::Regex> =
        std::sync::OnceLock::new();

    let block_re = BLOCK.get_or_init(|| {
        regex::bytes::Regex::new(concat!(
            r"(?s-u)<(?P<open>(?:[\w.-]+:)?ParameterValueStruct)\b[^<>]*>",
            r"(?P<inner>.*?)",
            r"</(?P<close>(?:[\w.-]+:)?ParameterValueStruct)>"
        )).unwrap()
    });

    let inner_re = INNER.get_or_init(|| {
        regex::bytes::Regex::new(concat!(
            r"(?s-u)\A\s*<Name>[\w.:-]+</Name>",
            r"\s*<Value\b[^<>]*>(?P<value>.*?)</Value>\s*\z"
        )).unwrap()
    });

    let markup_re = MARKUP.get_or_init(|| {
        regex::bytes::Regex::new(
            r"(?-u)<(?:[!?/]|[A-Za-z_:][A-Za-z0-9_.:-]*[\x09\x0a\x0d\x20/>])"
        ).unwrap()
    });

    let mut clean = Vec::with_capacity(raw.len());
    let mut cursor = 0usize;
    let mut count = 0usize;

    for cap in block_re.captures_iter(raw) {
        let block = cap.get(0).ok_or("missing parameter block")?;
        let contents = cap.name("inner").ok_or("missing inner block")?;

        if cap.name("open").map(|m| m.as_bytes())
            != cap.name("close").map(|m| m.as_bytes())
        {
            return Err("mismatched parameter tags");
        }

        let Some(inner_cap) = inner_re.captures(contents.as_bytes())
        else {
            continue;
        };

        let val = inner_cap.name("value").ok_or("missing value")?;
        let value = val.as_bytes();

        if !value.contains(&b'<') && f670_plain_value_valid(value) {
            continue;
        }

        // Preserve valid XML markup. Never discard malformed
        // nested markup or structural boundaries.
        if markup_re.is_match(value) {
            if f670_xml_structure_valid(block.as_bytes()) {
                continue;
            }

            return Err("unsafe markup inside parameter value");
        }

        let value_start = contents.start() + val.start();
        let value_end = contents.start() + val.end();

        let mut structure = Vec::new();
        structure.extend_from_slice(&raw[block.start()..value_start]);
        structure.extend_from_slice(&raw[value_end..block.end()]);

        if !f670_xml_structure_valid(&structure) {
            return Err("unsafe parameter structure");
        }

        clean.extend_from_slice(&raw[cursor..block.start()]);
        cursor = block.end();
        count += 1;
    }

    clean.extend_from_slice(&raw[cursor..]);

    if !f670_xml_structure_valid(&clean) {
        return Err("XML still malformed after sanitization");
    }

    let text = String::from_utf8(clean)
        .map_err(|_| "remaining invalid UTF-8")?;

    Ok((text, count))
}

#[cfg(test)]
mod zaivnet_utf8_recovery_tests {
    use super::*;

    #[test]
    fn removes_only_corrupted_parameter() {
        let raw = b"<Inform>\
<ParameterValueStruct><Name>Bad</Name><Value>\xff&amp;tail</Value></ParameterValueStruct>\
<ParameterValueStruct><Name>Good</Name><Value>123</Value></ParameterValueStruct>\
</Inform>";

        let (clean, count) = recover_f670_inform_utf8(raw).unwrap();

        assert_eq!(count, 1);
        assert!(!clean.contains("<Name>Bad</Name>"));
        assert!(clean.contains("<Name>Good</Name>"));
        assert!(clean.contains("<Value>123</Value>"));
    }

    #[test]
    fn rejects_corrupted_device_identity() {
        let raw = b"<Inform><DeviceId>\
<SerialNumber>\xff</SerialNumber>\
</DeviceId></Inform>";

        assert!(recover_f670_inform_utf8(raw).is_err());
    }

    #[test]
    fn rejects_corrupted_parameter_name() {
        let raw = b"<Inform><ParameterValueStruct>\
<Name>\xff</Name><Value>123</Value>\
</ParameterValueStruct></Inform>";

        assert!(recover_f670_inform_utf8(raw).is_err());
    }
}

#[cfg(test)]
mod zaivnet_xml_v3_tests {
    use super::*;

    #[test]
    fn removes_control_bytes_and_bare_ampersands() {
        let raw = b"<Inform>\
<ParameterValueStruct><Name>A</Name><Value>abc\x00</Value></ParameterValueStruct>\
<ParameterValueStruct><Name>B</Name><Value>abc&broken</Value></ParameterValueStruct>\
<ParameterValueStruct><Name>C</Name><Value>valid&amp;text</Value></ParameterValueStruct>\
</Inform>";

        let (clean, count) = recover_f670_inform_utf8(raw).unwrap();

        assert_eq!(count, 2);
        assert!(!clean.contains("<Name>A</Name>"));
        assert!(!clean.contains("<Name>B</Name>"));
        assert!(clean.contains("<Value>valid&amp;text</Value>"));
    }

    #[test]
    fn rejects_control_bytes_outside_parameter() {
        let raw = b"<Inform><SerialNumber>\x00</SerialNumber></Inform>";
        assert!(recover_f670_inform_utf8(raw).is_err());
    }
}


#[cfg(test)]
mod zaivnet_xml_v4_tests {
    use super::*;

    #[test]
    fn removes_literal_less_than_in_corrupted_value() {
        let raw = b"<Inform>\
<ParameterValueStruct><Name>Bad</Name><Value>\xff<\x01</Value></ParameterValueStruct>\
<ParameterValueStruct><Name>Good</Name><Value>123</Value></ParameterValueStruct>\
</Inform>";

        let (clean, count) = recover_f670_inform_utf8(raw).unwrap();

        assert_eq!(count, 1);
        assert!(!clean.contains("<Name>Bad</Name>"));
        assert!(clean.contains("<Name>Good</Name>"));
        assert!(clean.contains("<Value>123</Value>"));
    }

    #[test]
    fn preserves_escaped_less_than() {
        let raw = b"<Inform>\
<ParameterValueStruct><Name>Good</Name><Value>a&lt;b</Value></ParameterValueStruct>\
</Inform>";

        let (clean, count) = recover_f670_inform_utf8(raw).unwrap();

        assert_eq!(count, 0);
        assert!(clean.contains("a&lt;b"));
    }

    #[test]
    fn rejects_corrupted_structural_markup() {
        let raw = b"<Inform>\
<ParameterValueStruct><Name>Bad</Name><Value>\xff</DeviceId></Value></ParameterValueStruct>\
</Inform>";

        assert!(recover_f670_inform_utf8(raw).is_err());
    }

    #[test]
    fn preserves_empty_value_and_recovers_next_parameter() {
        let raw = b"<Inform>\
<ParameterValueStruct><Name>Empty</Name><Value/></ParameterValueStruct>\
<ParameterValueStruct><Name>Bad</Name><Value>\xff<\x01</Value></ParameterValueStruct>\
</Inform>";

        let (clean, count) = recover_f670_inform_utf8(raw).unwrap();

        assert_eq!(count, 1);
        assert!(clean.contains("<Name>Empty</Name>"));
        assert!(!clean.contains("<Name>Bad</Name>"));
    }
}
