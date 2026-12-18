//! Built-in AI Configuration Assistant (PRD Phase P3).
//!
//! Pure-Rust (control-plane only):
//! - BYOK OpenAI-compatible HTTPS/HTTP client (`tokio-rustls` + `webpki-roots`, no `reqwest`)
//! - Default credential redaction via `aether_storage::LogRedactor` before any prompt leaves device
//! - Natural-language rule editing with structured diff preview & rollback snapshot support
//! - Offline/local deterministic fallback when no API key is configured
//! - Failed-connection & routing root-cause diagnosis.

use std::sync::Arc;
use std::time::{Duration, Instant};

use aether_storage::{LogRedactor, Storage};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::secret_store::{self, SecretItem};
use crate::{
    AetherError, AiConfigView, AiConnectionTestResult, AiDiagnosisReport, AiRuleProposal, ErrorCode,
};

const AI_BASE_URL_KEY: &str = "ai_base_url";
const AI_MODEL_KEY: &str = "ai_model";
const AI_API_KEY_KEY: &str = "ai_api_key";
const AI_REDACT_KEY: &str = "ai_redact_credentials";
pub const AI_ROLLBACK_RULE_IDS_KEY: &str = "ai_last_added_rule_ids";

const DEFAULT_BASE_URL: &str = "https://api.openai.com/v1";
const DEFAULT_MODEL: &str = "gpt-4o-mini";

pub fn mask_api_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 8 {
        return "****".to_string();
    }
    let head: String = chars.iter().take(4).collect();
    let tail: String = chars.iter().skip(chars.len().saturating_sub(4)).collect();
    format!("{head}****{tail}")
}

/// Moves an older AI API key from SQLite `settings` into the Keychain (F5).
/// Leaves the SQLite copy alone if the Keychain is unavailable or unsupported.
pub fn migrate_sqlite_api_key(store: &Storage) {
    let Ok(Some(raw)) = store.get_setting(AI_API_KEY_KEY) else {
        return;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        let _ = store.delete_setting(AI_API_KEY_KEY);
        return;
    }
    let secrets = secret_store::platform_store();
    if secrets.store(SecretItem::AiApiKey, trimmed).is_ok() {
        let _ = store.delete_setting(AI_API_KEY_KEY);
    }
}

pub fn load_ai_config(store: Option<&Storage>) -> AiConfigView {
    let base_url = store
        .and_then(|s| s.get_setting(AI_BASE_URL_KEY).ok().flatten())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_string());
    let model = store
        .and_then(|s| s.get_setting(AI_MODEL_KEY).ok().flatten())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_MODEL.to_string());
    let raw_key = load_raw_api_key(store).unwrap_or_default();
    let redact_credentials = store
        .and_then(|s| s.get_setting(AI_REDACT_KEY).ok().flatten())
        .map(|v| v != "false" && v != "0")
        .unwrap_or(true);

    AiConfigView {
        base_url,
        model,
        api_key_set: !raw_key.trim().is_empty(),
        api_key_masked: mask_api_key(&raw_key),
        redact_credentials,
    }
}

pub fn load_raw_api_key(store: Option<&Storage>) -> Option<String> {
    let secrets = secret_store::platform_store();
    if let Ok(Some(k)) = secrets.load(SecretItem::AiApiKey) {
        let trimmed = k.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    store
        .and_then(|s| s.get_setting(AI_API_KEY_KEY).ok().flatten())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn save_ai_config(
    store: &Storage,
    base_url: &str,
    model: &str,
    api_key: Option<&str>,
    redact_credentials: bool,
) -> Result<AiConfigView, AetherError> {
    let clean_url = base_url.trim().trim_end_matches('/');
    let clean_model = model.trim();
    if clean_url.is_empty() || clean_model.is_empty() {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "base_url and model must not be empty",
            false,
        ));
    }
    store
        .set_setting(AI_BASE_URL_KEY, clean_url)
        .map_err(|e| AetherError::new(ErrorCode::StorageError, e.to_string(), true))?;
    store
        .set_setting(AI_MODEL_KEY, clean_model)
        .map_err(|e| AetherError::new(ErrorCode::StorageError, e.to_string(), true))?;
    store
        .set_setting(
            AI_REDACT_KEY,
            if redact_credentials { "true" } else { "false" },
        )
        .map_err(|e| AetherError::new(ErrorCode::StorageError, e.to_string(), true))?;
    if let Some(key) = api_key {
        let trimmed = key.trim();
        let secrets = secret_store::platform_store();
        if trimmed.is_empty() {
            // Empty string explicitly clears the stored key from both stores.
            match secrets.delete(SecretItem::AiApiKey) {
                Ok(()) => {}
                Err(e) if e.code == ErrorCode::Unsupported => {}
                Err(e) => return Err(e),
            }
            let _ = store.delete_setting(AI_API_KEY_KEY);
        } else {
            match secrets.store(SecretItem::AiApiKey, trimmed) {
                Ok(()) => {
                    let _ = store.delete_setting(AI_API_KEY_KEY);
                }
                Err(e) if e.code == ErrorCode::Unsupported => {
                    store.set_setting(AI_API_KEY_KEY, trimmed).map_err(|se| {
                        AetherError::new(ErrorCode::StorageError, se.to_string(), true)
                    })?;
                }
                Err(e) => return Err(e),
            }
        }
    }
    Ok(load_ai_config(Some(store)))
}

/// Sends one minimal request to verify the AI model endpoint and credentials (F5).
pub fn test_ai_connection(
    store: Option<&Storage>,
    base_url: &str,
    model: &str,
    api_key: Option<&str>,
) -> AiConnectionTestResult {
    let clean_url = base_url.trim().trim_end_matches('/');
    let clean_model = model.trim();
    if clean_url.is_empty() || clean_model.is_empty() {
        return AiConnectionTestResult {
            ok: false,
            latency_ms: 0,
            message: "Base URL 和模型名称不能为空".to_string(),
        };
    }
    let resolved_key = api_key
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| load_raw_api_key(store))
        .unwrap_or_default();

    let is_local_http = clean_url.starts_with("http://127.0.0.1")
        || clean_url.starts_with("http://localhost")
        || clean_url.starts_with("http://[::1]");
    if resolved_key.is_empty() && !is_local_http {
        return AiConnectionTestResult {
            ok: false,
            latency_ms: 0,
            message: "尚未填写或保存 API Key".to_string(),
        };
    }

    let start = Instant::now();
    match call_openai_compatible(clean_url, &resolved_key, clean_model, "Reply OK.", "ping") {
        Ok(_) => AiConnectionTestResult {
            ok: true,
            latency_ms: u32::try_from(start.elapsed().as_millis())
                .unwrap_or(u32::MAX)
                .max(1),
            message: "正常连通".to_string(),
        },
        Err(err) => {
            let mut msg = LogRedactor::redact(&err.message);
            if !resolved_key.is_empty() {
                msg = msg.replace(&resolved_key, "[REDACTED]");
            }
            AiConnectionTestResult {
                ok: false,
                latency_ms: u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX),
                message: msg,
            }
        }
    }
}

/// Redacts secrets from context before sending to any external LLM.
pub fn redact_context(raw: &str, redact_enabled: bool, extra_secrets: &[String]) -> String {
    if !redact_enabled {
        return raw.to_string();
    }
    let mut out = LogRedactor::redact(raw);
    for s in extra_secrets {
        if s.len() >= 4 {
            out = out.replace(s, "[REDACTED]");
        }
    }
    out
}

/// Extract valid Surge/Clash rule lines (`DOMAIN-SUFFIX,...`, `DOMAIN,...`,
/// `DOMAIN-KEYWORD,...`, `IP-CIDR,...`) from LLM output.
pub fn extract_rule_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let cleaned = raw_line
            .trim()
            .trim_start_matches('-')
            .trim_start_matches('+')
            .trim_start_matches('*')
            .trim()
            .trim_matches('`')
            .trim();
        let upper = cleaned.to_ascii_uppercase();
        let is_rule = upper.starts_with("DOMAIN-SUFFIX,")
            || upper.starts_with("DOMAIN,")
            || upper.starts_with("DOMAIN-KEYWORD,")
            || upper.starts_with("IP-CIDR,")
            || upper.starts_with("IP-CIDR6,");
        if is_rule {
            let parts: Vec<&str> = cleaned.split(',').map(str::trim).collect();
            if parts.len() >= 3 && !parts[1].is_empty() && !parts[2].is_empty() {
                let normalized = format!(
                    "{},{},{}",
                    parts[0].to_ascii_uppercase(),
                    parts[1],
                    parts[2]
                );
                if !out.contains(&normalized) {
                    out.push(normalized);
                }
            }
        }
    }
    out
}

/// Deterministic offline natural-language rule parser used when no API key is set
/// (or as a fallback if the remote LLM is unreachable).
pub fn propose_rules_locally(
    instruction: &str,
    available_groups: &[String],
    redacted_context: &str,
) -> AiRuleProposal {
    let lower = instruction.to_ascii_lowercase();

    // Determine target policy from intent keywords.
    let target = if lower.contains("屏蔽")
        || lower.contains("拦截")
        || lower.contains("拒绝")
        || lower.contains("去广告")
        || lower.contains("reject")
        || lower.contains("block")
    {
        "REJECT".to_string()
    } else if lower.contains("直连") || lower.contains("direct") || lower.contains("不走代理")
    {
        "DIRECT".to_string()
    } else {
        // Check if user explicitly named one of their existing proxy groups.
        available_groups
            .iter()
            .find(|g| lower.contains(&g.to_ascii_lowercase()))
            .cloned()
            .unwrap_or_else(|| "PROXY".to_string())
    };

    // Extract domain-like tokens and CIDR tokens from instruction.
    let mut rules: Vec<String> = Vec::new();
    for raw_tok in instruction.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ',' | '，' | '、' | ';' | '；' | '"' | '\'' | '(' | ')' | '（' | '）' | '`'
            )
    }) {
        let tok = raw_tok
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .trim_matches('.');
        if tok.is_empty() {
            continue;
        }
        // Check IP-CIDR
        if raw_tok.contains('/')
            && raw_tok
                .split('/')
                .next()
                .is_some_and(|ip| ip.parse::<std::net::IpAddr>().is_ok())
        {
            let rule = format!("IP-CIDR,{},{target}", raw_tok.trim());
            if !rules.contains(&rule) {
                rules.push(rule);
            }
            continue;
        }
        // Domain-like token: contains '.' and only valid hostname ASCII chars.
        if tok.contains('.')
            && tok.len() >= 4
            && tok
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            && tok.bytes().any(|b| b.is_ascii_alphabetic())
        {
            let rule = format!("DOMAIN-SUFFIX,{},{target}", tok.to_ascii_lowercase());
            if !rules.contains(&rule) {
                rules.push(rule);
            }
        }
    }

    let diff_preview = if rules.is_empty() {
        "（未从指令中识别出域名或 IP-CIDR，请在指令中包含具体域名，例如：「把 claude.ai 和 openai.com 走代理」）".to_string()
    } else {
        rules
            .iter()
            .map(|r| format!("+ {r}"))
            .collect::<Vec<_>>()
            .join("\n")
    };

    let explanation = if rules.is_empty() {
        "本地离线解析模式：未能提取出目标域名或网段。你可以配置 BYOK API Key 启用大模型语义理解，或在描述中直接写出域名（如 claude.ai）。".to_string()
    } else {
        format!(
            "本地离线解析模式：已将识别到的 {} 个目标生成高优先级分流规则，指向「{}」。确认 Diff 后点击「应用变更」，随时可一键回滚。",
            rules.len(),
            target
        )
    };

    AiRuleProposal {
        used_llm: false,
        explanation,
        added_rules: rules,
        diff_preview,
        redacted_prompt_preview: redacted_context.to_string(),
    }
}

/// Calls an OpenAI-compatible `/chat/completions` endpoint over pure-Rust TLS/TCP.
fn call_openai_compatible(
    base_url: &str,
    api_key: &str,
    model: &str,
    system_prompt: &str,
    user_prompt: &str,
) -> Result<String, AetherError> {
    let full_url = if base_url.ends_with("/chat/completions") {
        base_url.to_string()
    } else {
        format!("{}/chat/completions", base_url.trim_end_matches('/'))
    };

    let (is_https, rest) = if let Some(r) = full_url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = full_url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "AI base_url must start with https:// or http://",
            false,
        ));
    };

    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/v1/chat/completions"),
    };
    let (host, port): (&str, u16) = match host_port.rsplit_once(':') {
        Some((h, p)) => (
            h,
            p.parse::<u16>().unwrap_or(if is_https { 443 } else { 80 }),
        ),
        None => (host_port, if is_https { 443 } else { 80 }),
    };

    let payload = serde_json::json!({
        "model": model,
        "temperature": 0.2,
        "messages": [
            { "role": "system", "content": system_prompt },
            { "role": "user", "content": user_prompt }
        ]
    });
    let body_bytes = payload.to_string().into_bytes();

    let auth_header = if api_key.trim().is_empty() {
        String::new()
    } else {
        format!("Authorization: Bearer {api_key}\r\n")
    };
    let mut req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         {auth_header}\
         Content-Type: application/json\r\n\
         Accept: application/json\r\n\
         User-Agent: BombX-AI-Assistant/1.0\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body_bytes.len()
    )
    .into_bytes();
    req.extend_from_slice(&body_bytes);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;

    let raw_resp: Vec<u8> = rt.block_on(async move {
        let addr = format!("{host}:{port}");
        let tcp = tokio::time::timeout(Duration::from_secs(12), TcpStream::connect(&addr))
            .await
            .map_err(|_| {
                AetherError::new(ErrorCode::InternalError, "AI API connect timeout", true)
            })?
            .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;

        let mut buf = Vec::new();
        if is_https {
            let mut root_store = rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let sni = ServerName::try_from(host.to_string()).map_err(|_| {
                AetherError::new(ErrorCode::InvalidArgument, "invalid AI API hostname", false)
            })?;
            let mut stream =
                tokio::time::timeout(Duration::from_secs(12), connector.connect(sni, tcp))
                    .await
                    .map_err(|_| {
                        AetherError::new(ErrorCode::InternalError, "AI API TLS timeout", true)
                    })?
                    .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;
            stream
                .write_all(&req)
                .await
                .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;
            tokio::time::timeout(Duration::from_secs(30), stream.read_to_end(&mut buf))
                .await
                .map_err(|_| {
                    AetherError::new(ErrorCode::InternalError, "AI API read timeout", true)
                })?
                .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;
        } else {
            let mut stream = tcp;
            stream
                .write_all(&req)
                .await
                .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;
            tokio::time::timeout(Duration::from_secs(30), stream.read_to_end(&mut buf))
                .await
                .map_err(|_| {
                    AetherError::new(ErrorCode::InternalError, "AI API read timeout", true)
                })?
                .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;
        }
        Ok::<Vec<u8>, AetherError>(buf)
    })?;

    let resp_text = String::from_utf8_lossy(&raw_resp);
    let Some((headers, body_part)) = resp_text.split_once("\r\n\r\n") else {
        return Err(AetherError::new(
            ErrorCode::InternalError,
            "malformed HTTP response from AI API",
            true,
        ));
    };
    let status_line = headers.lines().next().unwrap_or("");
    let body = if headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked(body_part)
    } else {
        body_part.to_string()
    };

    if !status_line.contains(" 200 ") && !status_line.contains(" 201 ") {
        let snippet: String = body.chars().take(240).collect();
        return Err(AetherError::new(
            ErrorCode::InternalError,
            format!("AI API returned {status_line}: {snippet}"),
            true,
        ));
    }

    let parsed: serde_json::Value = serde_json::from_str(&body).map_err(|e| {
        AetherError::new(
            ErrorCode::ParseFailed,
            format!("invalid AI JSON response: {e}"),
            true,
        )
    })?;
    let content = parsed
        .get("choices")
        .and_then(|c| c.get(0))
        .and_then(|c| c.get("message"))
        .and_then(|m| m.get("content"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            AetherError::new(
                ErrorCode::ParseFailed,
                "AI response missing choices[0].message.content",
                true,
            )
        })?;
    Ok(content.to_string())
}

fn decode_chunked(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while let Some((size_line, after_size)) = rest.split_once("\r\n") {
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(len) = usize::from_str_radix(hex, 16) else {
            break;
        };
        if len == 0 {
            break;
        }
        if after_size.len() < len {
            out.push_str(after_size);
            break;
        }
        out.push_str(&after_size[..len]);
        rest = after_size[len..].strip_prefix("\r\n").unwrap_or("");
    }
    out
}

pub fn propose_rule_edit(
    config: &AiConfigView,
    raw_api_key: Option<&str>,
    instruction: &str,
    available_groups: &[String],
    redacted_context: &str,
) -> Result<AiRuleProposal, AetherError> {
    if instruction.trim().is_empty() {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "instruction must not be empty",
            false,
        ));
    }

    let Some(api_key) = raw_api_key else {
        return Ok(propose_rules_locally(
            instruction,
            available_groups,
            redacted_context,
        ));
    };

    let system_prompt = "You are BombX's built-in proxy rule assistant. \
        Given the user's natural-language request and their redacted proxy group list, \
        respond in Chinese with a concise 1-2 sentence explanation followed by valid Surge/Shadowrocket rule lines \
        (using DOMAIN-SUFFIX, DOMAIN, DOMAIN-KEYWORD, or IP-CIDR, one per line). \
        Only use existing groups, PROXY, DIRECT, or REJECT as targets.";

    let user_prompt =
        format!("当前配置上下文（已脱敏）：\n{redacted_context}\n\n用户需求：\n{instruction}");

    let reply = call_openai_compatible(
        &config.base_url,
        api_key,
        &config.model,
        system_prompt,
        &user_prompt,
    )?;

    let added_rules = extract_rule_lines(&reply);
    let diff_preview = if added_rules.is_empty() {
        reply.clone()
    } else {
        added_rules
            .iter()
            .map(|r| format!("+ {r}"))
            .collect::<Vec<_>>()
            .join("\n")
    };

    Ok(AiRuleProposal {
        used_llm: true,
        explanation: reply,
        added_rules,
        diff_preview,
        redacted_prompt_preview: redacted_context.to_string(),
    })
}

#[allow(clippy::too_many_arguments)]
pub fn diagnose_issue(
    config: &AiConfigView,
    raw_api_key: Option<&str>,
    symptom: &str,
    target_host: Option<&str>,
    redacted_context: &str,
    local_root_cause: &str,
    local_steps: Vec<String>,
    local_suggested_rule: Option<String>,
) -> Result<AiDiagnosisReport, AetherError> {
    if let Some(api_key) = raw_api_key {
        let system_prompt = "You are BombX's network diagnostics expert. \
            Analyze the redacted routing context and user symptom. \
            Respond concisely in Chinese with: (1) likely root cause, (2) 2-3 actionable fix steps, \
            and (3) if helpful, one Surge rule line (DOMAIN-SUFFIX,...,PROXY/DIRECT/REJECT).";
        let host_line = target_host.unwrap_or("未指定");
        let user_prompt = format!(
            "问题现象：{symptom}\n目标站点：{host_line}\n脱敏诊断上下文：\n{redacted_context}"
        );
        if let Ok(reply) = call_openai_compatible(
            &config.base_url,
            api_key,
            &config.model,
            system_prompt,
            &user_prompt,
        ) {
            let extracted = extract_rule_lines(&reply).into_iter().next();
            let steps: Vec<String> = reply
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .take(6)
                .map(ToOwned::to_owned)
                .collect();
            return Ok(AiDiagnosisReport {
                used_llm: true,
                summary: format!("AI 模型（{}）已完成深度诊断", config.model),
                root_cause: reply,
                suggested_steps: if steps.is_empty() { local_steps } else { steps },
                suggested_rule: extracted.or(local_suggested_rule),
                redacted_context_preview: redacted_context.to_string(),
            });
        }
    }

    Ok(AiDiagnosisReport {
        used_llm: false,
        summary: "本地智能诊断引擎分析完成（配置 BYOK API Key 可启用云端大模型深度分析）"
            .to_string(),
        root_cause: local_root_cause.to_string(),
        suggested_steps: local_steps,
        suggested_rule: local_suggested_rule,
        redacted_context_preview: redacted_context.to_string(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn masks_and_redacts_secrets_from_prompt() {
        assert_eq!(mask_api_key("sk-1234567890abcdef"), "sk-1****cdef");
        let raw =
            "password=super-secret-pass uuid=550e8400-e29b-41d4-a716-446655440000 group=Proxy";
        let out = redact_context(raw, true, &["super-secret-pass".to_string()]);
        assert!(!out.contains("super-secret-pass"));
        assert!(!out.contains("550e8400-e29b-41d4-a716-446655440000"));
        assert!(out.contains("group=Proxy"));
    }

    #[test]
    fn local_nl_rule_parser_handles_chinese_and_english_intents() {
        let groups = vec!["Proxy".to_string(), "JP-Auto".to_string()];
        let prop = propose_rules_locally("把 claude.ai 和 anthropic.com 走代理", &groups, "ctx");
        assert!(!prop.used_llm);
        assert_eq!(
            prop.added_rules,
            vec![
                "DOMAIN-SUFFIX,claude.ai,PROXY".to_string(),
                "DOMAIN-SUFFIX,anthropic.com,PROXY".to_string()
            ]
        );

        let direct = propose_rules_locally("让 bilibili.com 直连", &groups, "ctx");
        assert_eq!(
            direct.added_rules,
            vec!["DOMAIN-SUFFIX,bilibili.com,DIRECT".to_string()]
        );

        let block = propose_rules_locally("屏蔽 ads.tracker.net", &groups, "ctx");
        assert_eq!(
            block.added_rules,
            vec!["DOMAIN-SUFFIX,ads.tracker.net,REJECT".to_string()]
        );
    }

    #[test]
    fn extracts_rules_from_llm_markdown_reply() {
        let reply = "好的，已为您生成以下规则：\n```conf\n- DOMAIN-SUFFIX,openai.com,PROXY\n+ DOMAIN,api.github.com,DIRECT\n```\n";
        let rules = extract_rule_lines(reply);
        assert_eq!(
            rules,
            vec![
                "DOMAIN-SUFFIX,openai.com,PROXY".to_string(),
                "DOMAIN,api.github.com,DIRECT".to_string()
            ]
        );
    }
}
