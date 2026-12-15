//! SQL for observed facts. All user-supplied values are bound parameters.
//! In particular, "not port 80" requires a port. Plain boolean NOT retains its
//! original complement semantics for non-UI callers.
use super::{Fact, OwnedValue, ProcessIdentity, QueryExpr, Result, Side};
use protocol_analyzer_core::TransportFlowKey;
use std::net::IpAddr;

fn sides(side: Side, src: &str, dst: &str) -> String {
    match side {
        Side::Source => src.into(),
        Side::Destination => dst.into(),
        Side::Either => format!("({src} AND {dst})"),
    }
}

pub(super) fn known(field: Fact) -> String {
    match field {
        Fact::Protocol => "(frames.protocol!='Malformed/partial' AND frames.protocol NOT LIKE 'LINKTYPE %')".into(),
        Fact::IcmpV4 => "frames.icmp_v4 IS NOT NULL".into(),
        Fact::Address { side, mac: false } => sides(side, "frames.src_ip IS NOT NULL", "frames.dst_ip IS NOT NULL"),
        Fact::Address { side, mac: true } => format!("(frames.mac_sides & {0})={0}", side as i64),
        Fact::Port(side) => sides(side, "frames.src_port IS NOT NULL", "frames.dst_port IS NOT NULL"),
        Fact::ProcessId => "EXISTS(SELECT 1 FROM frame_extra fx WHERE fx.id=frames.id AND fx.process_pid IS NOT NULL)".into(),
        Fact::ProcessName => "EXISTS(SELECT 1 FROM frame_extra fx WHERE fx.id=frames.id AND fx.process_name IS NOT NULL)".into(),
        Fact::Direction => "EXISTS(SELECT 1 FROM frame_extra fx WHERE fx.id=frames.id AND fx.direction IS NOT NULL)".into(),
    }
}

pub(super) fn known_predicate(term: &QueryExpr, values: &mut Vec<OwnedValue>) -> String {
    known(match term {
        QueryExpr::Protocol(_) => Fact::Protocol,
        QueryExpr::IcmpV4(_) => Fact::IcmpV4,
        QueryExpr::ProcessName(_) => Fact::ProcessName,
        QueryExpr::ProcessId(_) => Fact::ProcessId,
        QueryExpr::Direction(_) => Fact::Direction,
        QueryExpr::Address { address, side }
        | QueryExpr::AddressRange {
            low: address, side, ..
        } => Fact::Address {
            side: *side,
            mac: address.len() == 6,
        },
        QueryExpr::Port { side, .. } => Fact::Port(*side),
        QueryExpr::Flow(k) => {
            values.extend([
                OwnedValue::Int(k.section.into()),
                OwnedValue::Int(k.interface.into()),
                OwnedValue::Text(k.protocol.label().into()),
            ]);
            return "(frames.section!=? OR frames.interface!=? OR (frames.protocol IN ('TCP','UDP') AND frames.protocol!=?) OR frames.full_transport OR (frames.src_ip IS NOT NULL AND frames.dst_ip IS NOT NULL AND frames.src_port IS NOT NULL AND frames.dst_port IS NOT NULL))".into();
        }
        _ => return "1".into(),
    })
}

pub(super) fn application(
    effective: bool,
    expected: Option<&ProcessIdentity>,
    values: &mut Vec<OwnedValue>,
) -> Result<String> {
    let column = if effective { "effective" } else { "process" };
    let Some(expected) = expected else {
        return Ok(format!("NOT EXISTS(SELECT 1 FROM frame_extra fx WHERE fx.id=frames.id AND (fx.{column}_pid IS NOT NULL OR fx.{column}_name IS NOT NULL))"));
    };
    let mut tests = vec!["fx.id=frames.id".to_owned()];
    if let Some(pid) = expected.pid {
        values.push(OwnedValue::Int(pid.into()));
        tests.push(format!("fx.{column}_pid=?"));
    } else {
        tests.push(format!("fx.{column}_pid IS NULL"));
    }
    if let Some(name) = &expected.name {
        if name.len() > 4096 {
            return Err("process label too long".into());
        }
        values.push(OwnedValue::Text(name.clone()));
        tests.push(format!("fx.{column}_name=?"));
    } else {
        tests.push(format!("fx.{column}_name IS NULL"));
    }
    if expected.name.is_none() && expected.pid.is_none() {
        return Ok("0".into());
    }
    Ok(format!(
        "EXISTS(SELECT 1 FROM frame_extra fx WHERE {})",
        tests.join(" AND ")
    ))
}

pub(super) fn display_process(name: Option<&str>, values: &mut Vec<OwnedValue>) -> Result<String> {
    let selected = "(SELECT CASE WHEN length(trim(fx.process_name))>0 THEN fx.process_name WHEN length(trim(fx.effective_name))>0 THEN fx.effective_name END FROM frame_extra fx WHERE fx.id=frames.id)";
    if let Some(name) = name {
        if name.len() > 4096 {
            return Err("process label too long".into());
        }
        values.push(OwnedValue::Text(name.into()));
        Ok(format!("({selected} IS ?)"))
    } else {
        Ok(format!("({selected} IS NULL)"))
    }
}

pub(super) fn display_host(address: &[u8], values: &mut Vec<OwnedValue>) -> Result<String> {
    if !matches!(address.len(), 4 | 16) {
        return Err("expected IP address".into());
    }
    values.push(OwnedValue::Blob(address.to_vec()));
    Ok("EXISTS(SELECT 1 FROM addresses a WHERE a.address=? AND a.addr_id IN (frames.src_ip,frames.dst_ip))".into())
}

pub(super) fn flow(key: &TransportFlowKey, values: &mut Vec<OwnedValue>) -> Result<String> {
    let ip = |addr: IpAddr| {
        OwnedValue::Blob(match addr {
            IpAddr::V4(v) => v.octets().to_vec(),
            IpAddr::V6(v) => v.octets().to_vec(),
        })
    };
    values.extend([
        OwnedValue::Int(key.section.into()),
        OwnedValue::Int(key.interface.into()),
        OwnedValue::Text(key.protocol.label().into()),
    ]);
    let mut directions = Vec::new();
    for (src, dst) in [(key.a, key.b), (key.b, key.a)] {
        values.extend([
            OwnedValue::Int(src.port().into()),
            OwnedValue::Int(dst.port().into()),
            ip(src.ip()),
            ip(dst.ip()),
        ]);
        directions.push("(frames.src_port=? AND frames.dst_port=? AND frames.src_ip=(SELECT addr_id FROM addresses WHERE address=?) AND frames.dst_ip=(SELECT addr_id FROM addresses WHERE address=?))");
    }
    let domain = match key.vlan {
        None => "",
        Some(stack) if stack.is_empty() => {
            "AND NOT EXISTS(SELECT 1 FROM frame_vlan WHERE id=frames.id)"
        }
        Some(stack) => {
            values.push(OwnedValue::Blob(stack.to_bytes()));
            "AND EXISTS(SELECT 1 FROM frame_vlan WHERE id=frames.id AND vids=?)"
        }
    };
    Ok(format!("(frames.section=? AND frames.interface=? AND frames.protocol=? AND frames.full_transport AND COALESCE(({}),0) {domain})", directions.join(" OR ")))
}
