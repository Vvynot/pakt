//! A label is not a filter. Keep the side and the identity that produced
//! an aggregate, including the case where local direction is not observed.
use super::OwnedValue;
use crate::comparison::{Dimension, Subject};
use crate::sqlite::Result;
use protocol_analyzer_core::PacketDirection;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Group {
    Application(String),
    First(IpAddr),
    Second(IpAddr),
    Pair(IpAddr, IpAddr),
    MissingFirst,
    MissingSecond,
    Protocol(String),
}
impl Group {
    pub fn at(d: Dimension, subject: &Subject) -> Option<Self> {
        Some(match (d, subject) {
            (Dimension::Subject, Subject::Application(name)) => Self::Application(name.clone()),
            (Dimension::Subject, Subject::Endpoint(a)) => Self::First(a.parse().ok()?),
            (Dimension::Peer, Subject::Endpoint(addr)) => {
                if let Some((a, b)) = addr.split_once(" ↔ ") {
                    Self::Pair(a.parse().ok()?, b.parse().ok()?)
                } else {
                    Self::Second(addr.parse().ok()?)
                }
            }
            (Dimension::Subject, Subject::Unattributed) => Self::MissingFirst,
            (Dimension::Peer, Subject::Unattributed) => Self::MissingSecond,
            (Dimension::Protocol, Subject::Protocol(name)) => Self::Protocol(name.clone()),
            _ => return None,
        })
    }
    pub fn valid(&self) -> bool {
        match self {
            Self::Application(s) | Self::Protocol(s) => {
                !s.trim().is_empty() && s.len() <= 4096 && !s.contains('\0')
            }
            Self::Pair(a, b) => a <= b && a.is_ipv4() == b.is_ipv4(),
            _ => true,
        }
    }
    pub fn label(&self) -> String {
        match self {
            Self::Application(s) => format!("应用 {s}"),
            Self::First(ip) => format!("A 端 {ip}"),
            Self::Second(ip) => format!("B 端 {ip}"),
            Self::Pair(a, b) => format!("{a} ↔ {b}"),
            Self::MissingFirst => "A 端地址缺失".into(),
            Self::MissingSecond => "B 端地址缺失".into(),
            Self::Protocol(p) => format!("协议 {p}"),
        }
    }
    pub fn matches(
        &self,
        addresses: (Option<IpAddr>, Option<IpAddr>),
        process: Option<&str>,
        direction: Option<PacketDirection>,
        protocol: &str,
    ) -> bool {
        let (a, b, app, pair) = parts(addresses, process, direction);
        match self {
            Self::Application(name) => app == Some(name.as_str()),
            Self::First(ip) => app.is_none() && a == Some(*ip),
            Self::Second(ip) => !pair && b == Some(*ip),
            Self::Pair(x, y) => pair && a == Some(*x) && b == Some(*y),
            Self::MissingFirst => a.is_none(),
            Self::MissingSecond => b.is_none(),
            Self::Protocol(p) => p == protocol,
        }
    }
    pub(super) fn predicate(&self, values: &mut Vec<OwnedValue>) -> Result<String> {
        if !self.valid() {
            return Err("invalid projected identity".into());
        }
        let address = |ip: IpAddr| {
            OwnedValue::Blob(match ip {
                IpAddr::V4(a) => a.octets().to_vec(),
                IpAddr::V6(a) => a.octets().to_vec(),
            })
        };
        let ip_sql = "(SELECT addr_id FROM addresses WHERE address=?)";
        Ok(match self {
            Self::First(a) => {
                values.push(address(*a));
                format!("(frames.node_a IS NOT NULL AND frames.node_a={ip_sql})")
            }
            Self::Second(b) => {
                values.push(address(*b));
                format!("(frames.node_b IS NOT NULL AND frames.node_b={ip_sql})")
            }
            Self::Application(s) => {
                values.push(OwnedValue::Text(s.clone()));
                "(frames.node_a IS NOT NULL AND frames.node_a=(SELECT -id FROM subjects WHERE name=?))".into()
            }
            Self::Pair(a, b) => {
                values.extend([address(*a), address(*b)]);
                format!("(frames.node_b IS NOT NULL AND frames.node_b=(SELECT -id FROM peer_pairs WHERE a={ip_sql} AND b={ip_sql}))")
            }
            Self::MissingFirst => "frames.node_a IS NULL".into(),
            Self::MissingSecond => "frames.node_b IS NULL".into(),
            Self::Protocol(p) => {
                values.push(OwnedValue::Text(p.clone()));
                "(frames.protocol IS ?)".into()
            }
        })
    }
}

/// Mirrors Writer's signed node dictionary. No application, host or
/// directional evidence is inferred from local address ranges.
fn parts(
    (src, dst): (Option<IpAddr>, Option<IpAddr>),
    process: Option<&str>,
    direction: Option<PacketDirection>,
) -> (Option<IpAddr>, Option<IpAddr>, Option<&str>, bool) {
    let reverse = match direction {
        Some(PacketDirection::Inbound) => true,
        Some(PacketDirection::Outbound) => false,
        None => src > dst,
    };
    let app = process.filter(|p| src.is_some() && dst.is_some() && !p.trim().is_empty());
    let (a, b) = if reverse { (dst, src) } else { (src, dst) };
    (a, b, app, app.is_some() && direction.is_none())
}
pub fn classify(
    dimension: Dimension,
    addresses: (Option<IpAddr>, Option<IpAddr>),
    process: Option<&str>,
    direction: Option<PacketDirection>,
    protocol: &str,
) -> Subject {
    let (a, b, app, pair) = parts(addresses, process, direction);
    match (dimension, a, b, app) {
        (Dimension::Protocol, ..) => Subject::Protocol(protocol.to_owned()),
        (Dimension::Subject, _, _, Some(name)) => Subject::Application(name.to_owned()),
        (Dimension::Subject, Some(a), _, _) => Subject::Endpoint(a.to_string()),
        (Dimension::Peer, Some(a), Some(b), _) if pair => Subject::Endpoint(format!("{a} ↔ {b}")),
        (Dimension::Peer, _, Some(b), _) => Subject::Endpoint(b.to_string()),
        _ => Subject::Unattributed,
    }
}
