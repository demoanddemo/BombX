//! Helpers shared by the Quantumult X and Loon parsers (M4.14).

use std::collections::{HashMap, HashSet};

use aether_runtime::{BuiltInTarget, GroupMember, GroupStrategy};

use crate::model::{
    IrGroup, IrNode, ParseWarning, ParseWarningCode, SkippedSection, WarningScope,
    parse_builtin_target,
};

/// One `[section]` of an INI-style document: lower-cased name and its
/// non-empty, non-comment lines in order.
pub(crate) struct ConfSection<'a> {
    pub name: String,
    pub lines: Vec<&'a str>,
}

/// Splits an INI-style document into sections. Lines before the first
/// header are dropped. Comments start with `#`, `;` or `//`.
pub(crate) fn split_sections(input: &str) -> Vec<ConfSection<'_>> {
    let mut out: Vec<ConfSection<'_>> = Vec::new();
    for raw in input.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with("//")
        {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && !line.contains('=') {
            let name = line
                .get(1..line.len().saturating_sub(1))
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            out.push(ConfSection {
                name,
                lines: Vec::new(),
            });
            continue;
        }
        if let Some(sec) = out.last_mut() {
            sec.lines.push(line);
        }
    }
    out
}

/// Records a skipped section (merging repeats of the same name).
pub(crate) fn note_skipped(skipped: &mut Vec<SkippedSection>, display: &str, lines: usize) {
    let lines = u32::try_from(lines).unwrap_or(u32::MAX);
    if let Some(s) = skipped.iter_mut().find(|s| s.name == display) {
        s.lines = s.lines.saturating_add(lines);
    } else {
        skipped.push(SkippedSection {
            name: display.to_string(),
            lines,
        });
    }
}

/// Splits on commas outside double quotes and brackets; trims each item and
/// strips one pair of surrounding double quotes.
pub(crate) fn split_quoted(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut depth: u32 = 0;
    for ch in s.chars() {
        match ch {
            '"' => {
                in_quote = !in_quote;
                cur.push(ch);
            }
            '[' | '{' if !in_quote => {
                depth += 1;
                cur.push(ch);
            }
            ']' | '}' if !in_quote => {
                depth = depth.saturating_sub(1);
                cur.push(ch);
            }
            ',' if !in_quote && depth == 0 => {
                out.push(unquote(&cur));
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        out.push(unquote(&cur));
    }
    out
}

pub(crate) fn unquote(s: &str) -> String {
    let t = s.trim();
    t.strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .unwrap_or(t)
        .to_string()
}

pub(crate) fn truthy(v: &str) -> bool {
    v.eq_ignore_ascii_case("true") || v == "1"
}

/// Built-in policy names of QX / Loon: `direct`, `reject` and the QX
/// `reject-200`, `reject-img`, `reject-dict`, `reject-array`, `reject-drop`.
pub(crate) fn builtin(name: &str) -> Option<BuiltInTarget> {
    let lower = name.trim().to_ascii_lowercase();
    if lower == "reject-drop" {
        return Some(BuiltInTarget::RejectDrop);
    }
    if lower.starts_with("reject-") {
        return Some(BuiltInTarget::Reject);
    }
    parse_builtin_target(&lower)
}

/// Case-insensitive regex (plain substring if the pattern is not a valid
/// regex).
pub(crate) fn name_matcher(pattern: &str) -> impl Fn(&str) -> bool + use<> {
    let re = regex_lite::RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .ok();
    let plain = pattern.to_lowercase();
    move |name: &str| match &re {
        Some(re) => re.is_match(name),
        None => name.to_lowercase().contains(&plain),
    }
}

/// Appends `node` unless it duplicates an earlier node; repeated names get a
/// ` 2`, ` 3`, ... suffix so names stay unique (group members refer to names).
pub(crate) fn push_node(
    nodes: &mut Vec<IrNode>,
    seen: &mut HashSet<(aether_runtime::ProtocolKind, String, u16, String)>,
    names: &mut HashSet<String>,
    warnings: &mut Vec<ParseWarning>,
    mut node: IrNode,
    index: u32,
) -> Option<String> {
    if !seen.insert(node.dedup_key()) {
        warnings.push(ParseWarning {
            scope: WarningScope::Node,
            index,
            raw_name: Some(node.name),
            code: ParseWarningCode::DuplicateNode,
            detail: "duplicate node skipped".to_string(),
        });
        return None;
    }
    if names.contains(&node.name) {
        let base = node.name.clone();
        let mut n = 2u32;
        while names.contains(&format!("{base} {n}")) {
            n += 1;
        }
        node.name = format!("{base} {n}");
    }
    node.id = node.name.clone();
    names.insert(node.name.clone());
    let name = node.name.clone();
    nodes.push(node);
    Some(name)
}

/// A group before its members are resolved.
pub(crate) struct RawGroup {
    pub index: u32,
    pub name: String,
    pub strategy: GroupStrategy,
    pub members: Vec<String>,
    /// Node names added by tag filters, already resolved.
    pub extra_nodes: Vec<String>,
    pub test_url: Option<String>,
    pub interval_secs: Option<u32>,
}

/// Resolves member names to nodes, sibling groups or built-ins. `expand`
/// maps a name (a Loon remote filter or remote node list) to node names.
pub(crate) fn resolve_groups(
    raw: Vec<RawGroup>,
    nodes: &[IrNode],
    expand: &HashMap<String, Vec<String>>,
    warnings: &mut Vec<ParseWarning>,
) -> Vec<IrGroup> {
    let node_names: HashSet<&str> = nodes.iter().map(|n| n.name.as_str()).collect();
    let group_names: HashSet<String> = raw.iter().map(|g| g.name.clone()).collect();
    let mut out = Vec::with_capacity(raw.len());
    for g in raw {
        let mut members: Vec<GroupMember> = Vec::new();
        let mut push = |m: GroupMember| {
            if !members.contains(&m) {
                members.push(m);
            }
        };
        for m in &g.members {
            if let Some(b) = builtin(m) {
                push(GroupMember::BuiltIn(b));
            } else if group_names.contains(m) {
                push(GroupMember::Group(m.clone()));
            } else if node_names.contains(m.as_str()) {
                push(GroupMember::Node(m.clone()));
            } else if let Some(list) = expand.get(m) {
                for n in list {
                    push(GroupMember::Node(n.clone()));
                }
            } else {
                warnings.push(ParseWarning {
                    scope: WarningScope::Group,
                    index: g.index,
                    raw_name: Some(g.name.clone()),
                    code: ParseWarningCode::UnknownGroupMember,
                    detail: format!("group member '{m}' does not exist"),
                });
            }
        }
        for n in &g.extra_nodes {
            push(GroupMember::Node(n.clone()));
        }
        out.push(IrGroup {
            id: g.name.clone(),
            name: g.name,
            strategy: g.strategy,
            members,
            test_url: g.test_url,
            interval_secs: g.interval_secs,
            smart: None,
        });
    }
    out
}

/// Parses one line of a dialect's node syntax; `None` = not a node line.
pub(crate) type LocalLineParser = dyn Fn(&str, u32) -> Option<Result<IrNode, ParseWarning>>;

/// Parses a remote node list. `local_line` parses one line of the dialect's
/// own node syntax (QX remote resources are bare `[server_local]` lines);
/// anything else goes through [`crate::parse_subscription`].
pub(crate) fn parse_remote_nodes(body: &str, local_line: &LocalLineParser) -> Vec<IrNode> {
    let mut own = Vec::new();
    let mut any_own = false;
    for (i, line) in body.lines().map(str::trim).enumerate() {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(res) = local_line(line, u32::try_from(i).unwrap_or(u32::MAX)) {
            any_own = true;
            if let Ok(n) = res {
                own.push(n);
            }
        }
    }
    if any_own {
        return own;
    }
    crate::parse_subscription(body)
        .map(|o| o.profile.nodes)
        .unwrap_or_default()
}
