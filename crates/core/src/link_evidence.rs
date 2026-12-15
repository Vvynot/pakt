//! Link scopes and directly observed addresses shared by the stream and the Inspector.
use crate::{ProtocolKind, ProtocolLayer};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
pub fn quoted_layer(layers: &[ProtocolLayer], index: usize) -> bool {
    if index >= layers.len() {
        return false;
    }
    let mut index = index;
    while let Some(parent) = layers[index].parent.filter(|&parent| parent < index) {
        if matches!(
            layers[parent].protocol,
            ProtocolKind::Icmpv4 | ProtocolKind::Icmpv6
        ) {
            return true;
        }
        index = parent;
    }
    false
}

#[derive(Clone, Copy, Debug)]
pub struct IcmpEchoInfo {
    pub is_v6: bool,
    pub is_reply: bool,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub id: u16,
    pub seq: u16,
    pub payload: (usize, usize),
}

pub fn frame_vlan_ids(raw: &[u8], layers: &[ProtocolLayer]) -> Vec<u16> {
    layers
        .iter()
        .enumerate()
        .filter(|(idx, layer)| layer.protocol == ProtocolKind::Vlan && !quoted_layer(layers, *idx))
        .filter_map(|(_, layer)| {
            let bytes = raw.get(layer.offset..layer.offset.checked_add(2)?)?;
            Some(u16::from_be_bytes([bytes[0], bytes[1]]) & 0x0fff)
        })
        .collect()
}

pub fn inspect_icmp_echo(raw: &[u8], layers: &[ProtocolLayer]) -> Option<IcmpEchoInfo> {
    let (_, icmp_layer) = layers.iter().enumerate().find(|(idx, layer)| {
        !quoted_layer(layers, *idx)
            && matches!(layer.protocol, ProtocolKind::Icmpv4 | ProtocolKind::Icmpv6)
    })?;
    let ip_layer = icmp_layer.parent.and_then(|p| layers.get(p))?;
    let icmp = raw.get(icmp_layer.offset..icmp_layer.offset.checked_add(8)?)?;
    let (is_v6, src, dst, total) = match ip_layer.protocol {
        ProtocolKind::Ipv4 => {
            let ip = raw.get(ip_layer.offset..ip_layer.offset.checked_add(20)?)?;
            let frag = u16::from_be_bytes([ip[6], ip[7]]);
            let ihl = usize::from(ip[0] & 15) * 4;
            if ip[0] >> 4 != 4
                || ihl < 20
                || ip[9] != 1
                || ip_layer.offset.checked_add(ihl)? != icmp_layer.offset
                || (frag & 0x3fff) != 0
            {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]));
            (
                false,
                src,
                dst,
                usize::from(u16::from_be_bytes([ip[2], ip[3]])),
            )
        }
        ProtocolKind::Ipv6 => {
            let ip = raw.get(ip_layer.offset..ip_layer.offset.checked_add(40)?)?;
            let total = 40 + usize::from(u16::from_be_bytes([ip[4], ip[5]]));
            let ip_packet = raw.get(ip_layer.offset..ip_layer.offset.checked_add(total)?)?;
            let walk = crate::packet_decode::walk_ipv6_extensions(ip_packet)?;
            if ip[0] >> 4 != 6
                || walk.is_fragmented
                || walk.truncated
                || walk.next_header != 58
                || ip_layer.offset.checked_add(walk.payload_offset)? != icmp_layer.offset
            {
                return None;
            }
            let src_bytes: [u8; 16] = ip[8..24].try_into().ok()?;
            let dst_bytes: [u8; 16] = ip[24..40].try_into().ok()?;
            (
                true,
                IpAddr::V6(Ipv6Addr::from(src_bytes)),
                IpAddr::V6(Ipv6Addr::from(dst_bytes)),
                total,
            )
        }
        _ => return None,
    };
    let payload = (
        icmp_layer.offset.checked_add(8)?,
        ip_layer.offset.checked_add(total)?,
    );
    raw.get(payload.0..payload.1)?;
    let icmp_type = icmp[0];
    let icmp_code = icmp[1];
    if icmp_code != 0 {
        return None;
    }
    let is_reply = match (is_v6, icmp_type) {
        (false, 8) | (true, 128) => false,
        (false, 0) | (true, 129) => true,
        _ => return None,
    };
    let id = u16::from_be_bytes([icmp[4], icmp[5]]);
    let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    Some(IcmpEchoInfo {
        is_v6,
        is_reply,
        src,
        dst,
        id,
        seq,
        payload,
    })
}

pub fn inspect_arp_ipv4(raw: &[u8], layers: &[ProtocolLayer]) -> Option<([u8; 6], Ipv4Addr)> {
    let arp_layer = layers
        .iter()
        .find(|layer| layer.protocol == ProtocolKind::Arp)?;
    let arp = raw.get(arp_layer.offset..arp_layer.offset.checked_add(28)?)?;
    let htype = u16::from_be_bytes([arp[0], arp[1]]);
    let ptype = u16::from_be_bytes([arp[2], arp[3]]);
    let hlen = arp[4];
    let plen = arp[5];
    let op = u16::from_be_bytes([arp[6], arp[7]]);
    if htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4 || (op != 1 && op != 2) {
        return None;
    }
    let mac: [u8; 6] = arp[8..14].try_into().ok()?;
    let ip = Ipv4Addr::new(arp[14], arp[15], arp[16], arp[17]);
    // Ignore RFC 5227 ARP probes (0.0.0.0) and zero/broadcast MACs.
    if ip.is_unspecified() || mac == [0; 6] || mac == [0xff; 6] {
        return None;
    }
    Some((mac, ip))
}
