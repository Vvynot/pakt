//! Complete, directly observed transport headers for flow and DNS inspection.
use crate::{ProtocolKind, ProtocolLayer, VlanStack};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

impl TransportProtocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct TransportFlowKey {
    pub section: u32,
    pub interface: u32,
    pub protocol: TransportProtocol,
    pub a: SocketAddr,
    pub b: SocketAddr,
    /// None exists only for saved rules from older versions that did not
    /// distinguish link domains. New observations always carry Some.
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub vlan: Option<VlanStack>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportData<'a> {
    Tcp { flags: u8 },
    Udp { payload: &'a [u8] },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservedTransport<'a> {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub data: TransportData<'a>,
    pub vlan: VlanStack,
}

impl ObservedTransport<'_> {
    pub fn flow_key(self, section: u32, interface: u32) -> TransportFlowKey {
        let (a, b) = if self.source <= self.destination {
            (self.source, self.destination)
        } else {
            (self.destination, self.source)
        };
        let protocol = match self.data {
            TransportData::Tcp { .. } => TransportProtocol::Tcp,
            TransportData::Udp { .. } => TransportProtocol::Udp,
        };
        TransportFlowKey {
            section,
            vlan:Some(self.vlan),
            interface,
            protocol,
            a,
            b,
        }
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

/// Inspect the first network header. Require a complete IP packet and direct,
/// unfragmented TCP or UDP (walking standard IPv6 extension headers up to a
/// bounded limit). Jumbograms and non-atomic fragments remain outside this
/// evidence path. Capture padding after the declared IP end is ignored.
pub fn inspect_transport(linktype: u32, raw: &[u8]) -> Option<ObservedTransport<'_>> {
    inspect_transport_with_payload(linktype, raw).map(|(t,_)|t)
}

/// Like `inspect_transport`, also returning the bounded TCP or UDP payload.
pub fn inspect_transport_with_payload(
    linktype: u32,
    raw: &[u8],
) -> Option<(ObservedTransport<'_>, &[u8])> {
    let (et, _, bytes, vlans) =
        crate::packet_decode::locate_ip_packet_with_offset(linktype, raw)?;
    inspect_ip(bytes, et == 0x0800, VlanStack(vlans))
}

/// Reuse layers already obtained with `inspect_frame_layers` for these bytes.
pub fn inspect_transport_layers<'a>(
    raw: &'a [u8],
    layers: &[ProtocolLayer],
) -> Option<ObservedTransport<'a>> {
    inspect_transport_layers_with_payload(raw, layers).map(|(transport, _)| transport)
}

/// Reuse inspected layers and return the bounded transport payload with the headers.
pub fn inspect_transport_layers_with_payload<'a>(
    raw: &'a [u8],
    layers: &[ProtocolLayer],
) -> Option<(ObservedTransport<'a>, &'a [u8])> {
    let ip = layers
        .iter()
        .find(|layer| matches!(layer.protocol, ProtocolKind::Ipv4 | ProtocolKind::Ipv6))?;
    inspect_ip(raw.get(ip.offset..)?,ip.protocol==ProtocolKind::Ipv4,VlanStack::before_ip(raw,layers)?)
}

fn inspect_ip(bytes:&[u8],ipv4:bool,vlan:VlanStack)->Option<(ObservedTransport<'_>,&[u8])>{
    let (source, destination, protocol, header_len, total_len) =
        if ipv4 {
            if bytes.len() < 20 || bytes[0] >> 4 != 4 || read_u16(bytes, 6) & 0x3fff != 0 {
                return None;
            }
            let header_len = usize::from(bytes[0] & 15) * 4;
            if header_len < 20 {
                return None;
            }
            (
                IpAddr::from(Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[12..16]).ok()?)),
                IpAddr::from(Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[16..20]).ok()?)),
                bytes[9],
                header_len,
                usize::from(read_u16(bytes, 2)),
            )
        } else {
            if bytes.len() < 40 || bytes[0] >> 4 != 6 {
                return None;
            }
            let payload_len = usize::from(read_u16(bytes, 4));
            if payload_len == 0 {
                return None;
            }
            let total_len = 40 + payload_len;
            let ip_bounded = bytes.get(..total_len)?;
            let walk = crate::packet_decode::walk_ipv6_extensions(ip_bounded)?;
            if walk.truncated || walk.is_fragmented {
                return None;
            }
            (
                IpAddr::from(Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).ok()?)),
                IpAddr::from(Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[24..40]).ok()?)),
                walk.next_header,
                walk.payload_offset,
                total_len,
            )
        };
    let transport = bytes.get(header_len..total_len)?;
    let (data, payload) = match protocol {
        6 if transport.len() >= 20 => {
            let header_len = usize::from(transport[12] >> 4) * 4;
            if !(20..=transport.len()).contains(&header_len) {
                return None;
            }
            (
                TransportData::Tcp {
                    flags: transport[13],
                },
                &transport[header_len..],
            )
        }
        17 if transport.len() >= 8 => {
            let payload = transport.get(8..usize::from(read_u16(transport, 4)))?;
            (TransportData::Udp { payload }, payload)
        }
        _ => return None,
    };
    Some((
        ObservedTransport {
            vlan,
            source: SocketAddr::new(source, read_u16(transport, 0)),
            destination: SocketAddr::new(destination, read_u16(transport, 2)),
            data,
        },
        payload,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspect_tcp_payload_skips_options_and_stops_at_ip_end() {
        let mut raw = [0u8; 50];
        raw[0] = 0x45;
        raw[2..4].copy_from_slice(&46u16.to_be_bytes());
        raw[9] = 6;
        raw[12..16].copy_from_slice(&[192, 0, 2, 10]);
        raw[16..20].copy_from_slice(&[192, 0, 2, 53]);
        raw[20..22].copy_from_slice(&53000u16.to_be_bytes());
        raw[22..24].copy_from_slice(&53u16.to_be_bytes());
        raw[32] = 6 << 4; // 24-byte TCP header
        raw[33] = 0x18;
        raw[40..44].copy_from_slice(&[1, 1, 1, 1]);
        raw[44..].copy_from_slice(&[0, 12, 1, 2, 3, 4]);

        let (transport, payload) = inspect_transport_with_payload(101, &raw).unwrap();
        assert_eq!(transport.source.port(), 53000);
        assert_eq!(transport.destination.port(), 53);
        assert_eq!(transport.data, TransportData::Tcp { flags: 0x18 });
        assert_eq!(payload, [0, 12]);
        assert_eq!(inspect_transport(101, &raw), Some(transport));
        assert!(inspect_transport_with_payload(101, &raw[..45]).is_none());
    }

    #[test]
    fn inspect_transport_walks_ipv6_extension_headers_and_rejects_fragments() {
        let mut ip6 = vec![0x60, 0, 0, 0];
        let hbh = [60u8, 0, 1, 4, 0, 0, 0, 0]; // Hop-by-Hop -> Dest Options (8B)
        let dst_opt = [17u8, 0, 1, 4, 0, 0, 0, 0]; // Dest Options -> UDP (8B)
        let udp = [0x12, 0x34, 0, 53, 0, 12, 0, 0, 0xde, 0xad, 0xbe, 0xef];
        let plen = (hbh.len() + dst_opt.len() + udp.len()) as u16;
        ip6.extend(plen.to_be_bytes());
        ip6.push(0); // Hop-by-Hop
        ip6.push(64);
        ip6.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        ip6.extend([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        ip6.extend(hbh);
        ip6.extend(dst_opt);
        ip6.extend(udp);

        let obs = inspect_transport(101, &ip6).expect("should walk IPv6 extensions to UDP");
        assert_eq!(obs.source.port(), 0x1234);
        assert_eq!(obs.destination.port(), 53);
        assert_eq!(
            obs.data,
            TransportData::Udp {
                payload: &[0xde, 0xad, 0xbe, 0xef]
            }
        );

        // Fragmented IPv6 (More Fragments set) must be rejected conservatively.
        let mut frag_ip6 = vec![0x60, 0, 0, 0];
        let frag = [17u8, 0, 0, 1, 0, 0, 0, 9]; // next=UDP, offset=0, M=1
        frag_ip6.extend(((frag.len() + udp.len()) as u16).to_be_bytes());
        frag_ip6.push(44); // Fragment
        frag_ip6.push(64);
        frag_ip6.extend([0u8; 32]);
        frag_ip6.extend(frag);
        frag_ip6.extend(udp);
        assert!(inspect_transport(101, &frag_ip6).is_none());
    }
}
