//! A card, a line, its context menu and the start of a gesture carry the same
//! semantic identities. A label can appear on both sides of the graph.
use super::{
    OverflowNode, OverflowNodeKind, Target, TopologyGraph, TopologyInteractiveAction, TopologyNode,
};
use crate::source::packet_filter::{
    FilterCondition, FilterPredicate, FilterRelation, PacketFilterSet,
};
use protocol_analyzer_paged_history::membership::Group;
use protocol_analyzer_paged_history::topology::Mode as TopologyMode;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Intent {
    Toggle,
    Neighbours,
    Exclude,
    Scope,
    Inspect(usize),
    Connections,
    Pin(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subject {
    pub node: Group,
    pub peer: Option<Group>,
}

fn identity(key: &str, process: bool, left: bool) -> Option<Group> {
    if process {
        return Some(Group::Application(key.to_owned()));
    }
    if left {
        return Some(Group::First(key.parse().ok()?));
    }
    if let Some((a, b)) = key.split_once(" ↔ ") {
        return Some(Group::Pair(a.parse().ok()?, b.parse().ok()?));
    }
    Some(Group::Second(key.parse().ok()?))
}
fn same_axis(a: &Group, b: &Group) -> bool {
    use Group::*;
    matches!(
        (a, b),
        (
            Application(_) | First(_) | MissingFirst,
            Application(_) | First(_) | MissingFirst
        ) | (
            Second(_) | Pair(..) | MissingSecond,
            Second(_) | Pair(..) | MissingSecond
        ) | (Protocol(_), Protocol(_))
    )
}

impl Subject {
    pub(super) fn at(graph: &TopologyGraph, target: Target) -> Option<Self> {
        if graph.page.is_none() || graph.display_mode != TopologyMode::Application {
            return None;
        }
        let group = |node: &TopologyNode, first| identity(&node.key, node.is_process, first);
        if let Target::Edge(i) = target {
            let edge = graph.edges.get(i)?;
            return Some(Self {
                node: group(graph.left_nodes.get(edge.left)?, true)?,
                peer: Some(group(graph.right_nodes.get(edge.right)?, false)?),
            });
        }
        Some(Self {
            node: group(target.node(graph)?, matches!(target, Target::Left(_)))?,
            peer: None,
        })
    }

    pub(super) fn other(graph: &TopologyGraph, node: &OverflowNode) -> Option<Self> {
        if graph.page.is_none() || graph.display_mode != TopologyMode::Application {
            return None;
        }
        Some(Self {
            node: identity(
                &node.key,
                node.is_process(),
                !matches!(node.kind, OverflowNodeKind::RemoteHost),
            )?,
            peer: None,
        })
    }

    pub(super) fn select(self, intent: Intent) -> TopologyInteractiveAction {
        TopologyInteractiveAction::Projected(self, intent)
    }
    pub(crate) fn filter(&self) -> Result<PacketFilterSet, String> {
        let mut filter = PacketFilterSet::default();
        for group in std::iter::once(&self.node).chain(self.peer.as_ref()) {
            filter = filter.intersect(&PacketFilterSet::from_rows(vec![vec![condition(
                group, false,
            )]])?);
        }
        Ok(filter)
    }
    /// A second card in the same column broadens that column. An opposite
    /// column narrows the scope. Negated conditions always form an intersection.
    pub(crate) fn toggle(&self, filter: &PacketFilterSet, excluded: bool) -> PacketFilterSet {
        let term = condition(&self.node, excluded);
        let mut removed = false;
        let mut groups: Vec<_> = filter.groups().collect();
        for rows in &mut groups {
            let owned = if excluded {
                rows.len() == 1
            } else {
                axis(rows, &self.node)
            };
            if owned {
                let before = rows.len();
                rows.retain(|row| row.as_slice() != std::slice::from_ref(&term));
                removed |= rows.len() != before;
            }
        }
        if !removed {
            // Replacing the polarity must not create A and not-A.
            for rows in &mut groups {
                let owned = if excluded {
                    axis(rows, &self.node)
                } else {
                    rows.len() == 1
                };
                if owned {
                    rows.retain(|row| row.as_slice() != [condition(&self.node, !excluded)]);
                }
            }
            if let Some(rows) = groups
                .iter_mut()
                .find(|rows| !excluded && axis(rows, &self.node))
            {
                rows.push(vec![term]);
            } else {
                groups.push(vec![vec![term]]);
            }
        }
        let mut out = PacketFilterSet::default();
        for rows in groups.into_iter().filter(|rows| !rows.is_empty()) {
            let Ok(group) = PacketFilterSet::from_rows(rows) else {
                return filter.clone();
            };
            out = out.intersect(&group);
        }
        out
    }
}

fn condition(group: &Group, exclude: bool) -> FilterCondition {
    FilterCondition {
        predicate: FilterPredicate::Projected(group.clone()),
        relation: if exclude {
            FilterRelation::IsNot
        } else {
            FilterRelation::Is
        },
    }
}
fn axis(rows: &[Vec<FilterCondition>], group: &Group) -> bool {
    !rows.is_empty()
        && rows.iter().all(|row| {
            matches!(row.as_slice(),[FilterCondition{
        predicate:FilterPredicate::Projected(g),relation:FilterRelation::Is
    }] if same_axis(g,group))
        })
}
impl TopologyGraph {
    pub(in super::super) fn mark_projected(&mut self, filters: &PacketFilterSet) {
        if self.display_mode != TopologyMode::Application {
            return;
        }
        let terms = filters
            .groups()
            .flatten()
            .flatten()
            .filter_map(|t| match t {
                FilterCondition {
                    predicate: FilterPredicate::Projected(g),
                    relation: FilterRelation::Is,
                } => Some(g),
                _ => None,
            })
            .collect::<std::collections::HashSet<_>>();
        if terms.is_empty() {
            return;
        }
        for (first, nodes) in [(true, &mut self.left_nodes), (false, &mut self.right_nodes)] {
            for node in nodes {
                node.selected |= identity(&node.key, node.is_process, first)
                    .is_some_and(|key| terms.contains(&key));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    fn addr(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }
    fn subject(node: Group) -> Subject {
        Subject { node, peer: None }
    }
    fn matches(set: &PacketFilterSet, src: u8, dst: u8, app: Option<&str>) -> bool {
        set.groups().all(|rows| {
            rows.iter().any(|row| {
                row.iter().all(|cond| {
                    let FilterPredicate::Projected(group) = &cond.predicate else {
                        panic!()
                    };
                    group.matches((Some(addr(src)), Some(addr(dst))), app, None, "TCP")
                        == (cond.relation == FilterRelation::Is)
                })
            })
        })
    }
    #[test]
    fn either_column_can_take_several_nodes_without_admitting_the_opposite_endpoint() {
        let a = subject(Group::First(addr(3)));
        let b = subject(Group::First(addr(4)));
        let c = subject(Group::Second(addr(5)));
        let scope = a.toggle(&PacketFilterSet::default(), false);
        assert!(matches(&scope, 3, 4, None));
        assert!(!matches(&scope, 2, 3, None));
        let scope = c.toggle(&b.toggle(&scope, false), false);
        assert!(matches(&scope, 3, 5, None));
        assert!(matches(&scope, 5, 4, None));
        assert!(!matches(&scope, 2, 5, None));
        assert!(!matches(&scope, 3, 4, None));
        let narrowed = b.toggle(&scope, true);
        assert!(matches(&narrowed, 3, 5, None));
        assert!(!matches(&narrowed, 5, 4, None));
        assert_eq!(b.toggle(&narrowed, false), scope);
        assert!(c
            .toggle(&a.toggle(&b.toggle(&scope, false), false), false)
            .is_empty());
    }

    #[test]
    fn visible_pair_filters_keep_roles_even_when_both_addresses_are_known() {
        let link = Subject {
            node: Group::First(addr(1)),
            peer: Some(Group::Second(addr(2))),
        };
        let exact = link.filter().unwrap();
        assert!(matches(&exact, 1, 2, None));
        assert!(matches(&exact, 2, 1, None));
        assert!(!matches(&exact, 1, 2, Some("Browser")));
        let pair = Subject {
            node: Group::Application("Browser".into()),
            peer: Some(Group::Pair(addr(1), addr(2))),
        };
        let pair = pair.filter().unwrap();
        assert!(matches(&pair, 2, 1, Some("Browser")));
        assert!(!matches(&pair, 1, 2, Some("Proxy")));
        assert!(!matches(&pair, 1, 3, Some("Browser")));
    }
}
