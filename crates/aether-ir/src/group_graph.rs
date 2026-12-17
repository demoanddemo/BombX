//! Policy-group graph checks (M4.13 T6, ADR-0018 §6): empty groups, members
//! that point nowhere, and groups that reference each other in a cycle.
//!
//! A cycle is only fatal when no group in it can reach a usable exit (a node
//! or a built-in target): the data plane would then silently fall back to the
//! first node of the profile. Cycles with a way out keep working, so they are
//! reported, not rejected (provisional, Q23). A group naming itself (for
//! example the Shadowrocket `PROXY` alias inside a group called `Proxy`) is
//! skipped by the data plane and ignored here.

use std::collections::HashSet;

use aether_runtime::GroupMember;

use crate::model::{IrGroup, IrNode};

/// Result of [`analyze_groups`]. Names are group names as written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupGraphReport {
    /// Groups with no members at all.
    pub empty: Vec<String>,
    /// `(group, member)` pairs where the member is neither a node nor a group.
    pub missing: Vec<(String, String)>,
    /// Cycles (two or more groups) that still have a usable exit.
    pub cycles: Vec<Vec<String>>,
    /// Cycles in which no group can reach a node or built-in target.
    pub dead_cycles: Vec<Vec<String>>,
}

fn find_group(groups: &[IrGroup], key: &str) -> Option<usize> {
    groups
        .iter()
        .position(|g| g.id.eq_ignore_ascii_case(key) || g.name.eq_ignore_ascii_case(key))
}

fn node_exists(nodes: &[IrNode], key: &str) -> bool {
    nodes.iter().any(|n| n.id == key || n.name == key)
}

/// Checks the group membership graph of one profile.
#[must_use]
pub fn analyze_groups(groups: &[IrGroup], nodes: &[IrNode]) -> GroupGraphReport {
    let mut report = GroupGraphReport::default();
    let n = groups.len();

    // Edges between distinct groups, plus whether a group has a direct exit.
    let mut edges: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut direct_exit = vec![false; n];
    for (i, g) in groups.iter().enumerate() {
        if g.members.is_empty() {
            report.empty.push(g.name.clone());
        }
        for m in &g.members {
            match m {
                GroupMember::BuiltIn(_) => {
                    if let Some(slot) = direct_exit.get_mut(i) {
                        *slot = true;
                    }
                }
                GroupMember::Node(key) => {
                    if node_exists(nodes, key) {
                        if let Some(slot) = direct_exit.get_mut(i) {
                            *slot = true;
                        }
                    } else if let Some(j) = find_group(groups, key) {
                        // Some parsers store a group name under `Node`.
                        if j != i
                            && let Some(e) = edges.get_mut(i)
                        {
                            e.push(j);
                        }
                    } else {
                        report.missing.push((g.name.clone(), key.clone()));
                    }
                }
                GroupMember::Group(key) => match find_group(groups, key) {
                    Some(j) if j == i => {}
                    Some(j) => {
                        if let Some(e) = edges.get_mut(i) {
                            e.push(j);
                        }
                    }
                    None if node_exists(nodes, key) => {
                        if let Some(slot) = direct_exit.get_mut(i) {
                            *slot = true;
                        }
                    }
                    None => report.missing.push((g.name.clone(), key.clone())),
                },
            }
        }
    }

    // Viable = can reach a direct exit (fixpoint over the edges).
    let mut viable = direct_exit.clone();
    loop {
        let mut changed = false;
        for i in 0..n {
            if viable.get(i).copied().unwrap_or(true) {
                continue;
            }
            let reaches = edges
                .get(i)
                .is_some_and(|e| e.iter().any(|&j| viable.get(j).copied().unwrap_or(false)));
            if reaches && let Some(slot) = viable.get_mut(i) {
                *slot = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Reachability per group (groups are few; O(n·e) is fine).
    let reach: Vec<HashSet<usize>> = (0..n)
        .map(|start| {
            let mut seen = HashSet::new();
            let mut stack: Vec<usize> = edges.get(start).cloned().unwrap_or_default();
            while let Some(j) = stack.pop() {
                if seen.insert(j)
                    && let Some(e) = edges.get(j)
                {
                    stack.extend(e.iter().copied());
                }
            }
            seen
        })
        .collect();

    let mut assigned = vec![false; n];
    for i in 0..n {
        if assigned.get(i).copied().unwrap_or(true) {
            continue;
        }
        let Some(ri) = reach.get(i) else { continue };
        if !ri.contains(&i) {
            continue;
        }
        let members: Vec<usize> = (0..n)
            .filter(|&j| {
                j == i || (ri.contains(&j) && reach.get(j).is_some_and(|rj| rj.contains(&i)))
            })
            .collect();
        if members.len() < 2 {
            continue;
        }
        for &j in &members {
            if let Some(slot) = assigned.get_mut(j) {
                *slot = true;
            }
        }
        let names: Vec<String> = members
            .iter()
            .filter_map(|&j| groups.get(j).map(|g| g.name.clone()))
            .collect();
        if members
            .iter()
            .any(|&j| viable.get(j).copied().unwrap_or(false))
        {
            report.cycles.push(names);
        } else {
            report.dead_cycles.push(names);
        }
    }
    report
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use aether_runtime::{BuiltInTarget, GroupStrategy};

    fn group(name: &str, members: Vec<GroupMember>) -> IrGroup {
        IrGroup {
            id: name.to_string(),
            name: name.to_string(),
            strategy: GroupStrategy::Manual,
            members,
            test_url: None,
            interval_secs: None,
            smart: None,
        }
    }

    fn g(name: &str) -> GroupMember {
        GroupMember::Group(name.to_string())
    }

    #[test]
    fn clean_profile_has_no_issues() {
        let groups = vec![
            group(
                "Proxy",
                vec![g("Auto"), GroupMember::BuiltIn(BuiltInTarget::Direct)],
            ),
            group("Auto", vec![GroupMember::BuiltIn(BuiltInTarget::Direct)]),
        ];
        assert_eq!(analyze_groups(&groups, &[]), GroupGraphReport::default());
    }

    #[test]
    fn empty_and_missing_members_are_reported() {
        let groups = vec![group("A", vec![]), group("B", vec![g("Nowhere")])];
        let r = analyze_groups(&groups, &[]);
        assert_eq!(r.empty, vec!["A".to_string()]);
        assert_eq!(r.missing, vec![("B".to_string(), "Nowhere".to_string())]);
        assert!(r.cycles.is_empty() && r.dead_cycles.is_empty());
    }

    #[test]
    fn self_reference_is_ignored() {
        let groups = vec![group(
            "Proxy",
            vec![g("PROXY"), GroupMember::BuiltIn(BuiltInTarget::Direct)],
        )];
        assert_eq!(analyze_groups(&groups, &[]), GroupGraphReport::default());
    }

    #[test]
    fn cycle_with_exit_is_a_warning_and_dead_cycle_is_fatal() {
        let live = vec![
            group(
                "A",
                vec![g("B"), GroupMember::BuiltIn(BuiltInTarget::Direct)],
            ),
            group("B", vec![g("A")]),
        ];
        let r = analyze_groups(&live, &[]);
        assert_eq!(r.cycles, vec![vec!["A".to_string(), "B".to_string()]]);
        assert!(r.dead_cycles.is_empty());

        let dead = vec![
            group("A", vec![g("B")]),
            group("B", vec![g("C")]),
            group("C", vec![g("A")]),
            group("D", vec![g("A")]),
        ];
        let r = analyze_groups(&dead, &[]);
        assert_eq!(
            r.dead_cycles,
            vec![vec!["A".to_string(), "B".to_string(), "C".to_string()]]
        );
        assert!(r.cycles.is_empty());
    }
}
