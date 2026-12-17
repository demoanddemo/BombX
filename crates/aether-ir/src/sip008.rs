//! SIP008 JSON subscription parser (SPEC §5.1).

use std::collections::HashSet;

use aether_runtime::{ProtocolConfig, TransportConfig};
use serde_json::Value;

use crate::{
    model::{
        DetectedFormat, IrError, IrNode, ParseOutcome, ParseWarning, ParseWarningCode, ProfileIR,
        WarningScope,
    },
    region::extract_region_tag,
    util::{is_supported_ss_method, is_valid_host},
};

/// Parses a SIP008 JSON object (`{ "servers": [ ... ] }`).
pub fn parse_sip008(root: &Value) -> Result<ParseOutcome, IrError> {
    let Some(servers) = root.get("servers").and_then(Value::as_array) else {
        return Err(IrError::ParseFailed(
            "SIP008 document missing 'servers' array".to_string(),
        ));
    };

    let mut nodes = Vec::new();
    let mut warnings = Vec::new();
    let mut seen = HashSet::new();

    for (idx, item) in servers.iter().enumerate() {
        let index = idx as u32;
        let Some(obj) = item.as_object() else {
            warnings.push(ParseWarning {
                scope: WarningScope::Node,
                index,
                raw_name: None,
                code: ParseWarningCode::InvalidJson,
                detail: "SIP008 server entry must be an object".to_string(),
            });
            continue;
        };

        let raw_name = obj
            .get("remarks")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(str::to_string);

        let Some(server_val) = obj.get("server") else {
            warnings.push(ParseWarning {
                scope: WarningScope::Node,
                index,
                raw_name,
                code: ParseWarningCode::MissingField,
                detail: "SIP008 entry missing 'server'".to_string(),
            });
            continue;
        };
        let Some(server) = server_val.as_str().map(str::trim) else {
            warnings.push(ParseWarning {
                scope: WarningScope::Node,
                index,
                raw_name,
                code: ParseWarningCode::InvalidAddress,
                detail: "SIP008 'server' must be a string".to_string(),
            });
            continue;
        };
        if !is_valid_host(server) {
            warnings.push(ParseWarning {
                scope: WarningScope::Node,
                index,
                raw_name,
                code: ParseWarningCode::InvalidAddress,
                detail: "SIP008 invalid 'server' address".to_string(),
            });
            continue;
        }

        let Some(port_val) = obj.get("server_port") else {
            warnings.push(ParseWarning {
                scope: WarningScope::Node,
                index,
                raw_name,
                code: ParseWarningCode::MissingField,
                detail: "SIP008 entry missing 'server_port'".to_string(),
            });
            continue;
        };
        let Some(port) = port_val
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .filter(|&p| p > 0)
        else {
            warnings.push(ParseWarning {
                scope: WarningScope::Node,
                index,
                raw_name,
                code: ParseWarningCode::InvalidPort,
                detail: "SIP008 invalid 'server_port'".to_string(),
            });
            continue;
        };

        let Some(password) = obj
            .get("password")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            warnings.push(ParseWarning {
                scope: WarningScope::Node,
                index,
                raw_name,
                code: ParseWarningCode::MissingField,
                detail: "SIP008 entry missing 'password'".to_string(),
            });
            continue;
        };

        let Some(method) = obj
            .get("method")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            warnings.push(ParseWarning {
                scope: WarningScope::Node,
                index,
                raw_name,
                code: ParseWarningCode::MissingField,
                detail: "SIP008 entry missing 'method'".to_string(),
            });
            continue;
        };

        if !is_supported_ss_method(method) {
            warnings.push(ParseWarning {
                scope: WarningScope::Node,
                index,
                raw_name,
                code: ParseWarningCode::UnsupportedOption,
                detail: format!("unsupported shadowsocks cipher '{method}'"),
            });
            continue;
        }

        let plugin = obj
            .get("plugin")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let plugin_opts = obj
            .get("plugin_opts")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map_or_else(|| format!("sip008-{index}"), str::to_string);
        let name = raw_name.unwrap_or_else(|| format!("{server}:{port}"));
        let region_tag = extract_region_tag(&name);

        let node = IrNode {
            id,
            name,
            server: server.to_string(),
            port,
            region_tag,
            detour: None,
            protocol: ProtocolConfig::Shadowsocks {
                method: method.to_string(),
                password: password.to_string(),
                plugin,
                plugin_opts,
            },
            transport: TransportConfig::Tcp,
            tls: None,
            udp_enabled: true,
        };

        let key = node.dedup_key();
        if seen.insert(key) {
            nodes.push(node);
        } else {
            warnings.push(ParseWarning {
                scope: WarningScope::Node,
                index,
                raw_name: Some(node.name),
                code: ParseWarningCode::DuplicateNode,
                detail: "duplicate node skipped".to_string(),
            });
        }
    }

    Ok(ParseOutcome {
        detected_format: DetectedFormat::Sip008,
        profile: ProfileIR {
            profile_id: String::new(),
            nodes,
            groups: Vec::new(),
            rules: Vec::new(),
            dns: Default::default(),
        },
        warnings,
        extras: crate::model::ImportExtras::default(),
    })
}
