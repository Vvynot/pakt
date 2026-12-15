//! Compact network order keys for the disposable flow index. A captured
//! socket has no operating-system scope ID, even for link-local IPv6.
use crate::sqlite::Result;
use protocol_analyzer_core::{
    TransportFlowKey,
    TransportProtocol::{Tcp, Udp},
};
use std::net::SocketAddr;

pub(super) struct Key([u8; 61], usize);
impl Key {
    pub fn encode(k: TransportFlowKey) -> Result<Self> {
        let mut bytes = [0; 61];
        bytes[..4].copy_from_slice(&k.section.to_be_bytes());
        bytes[4..8].copy_from_slice(&k.interface.to_be_bytes());
        bytes[8] = match k.protocol {
            Tcp => 6,
            Udp => 17,
        };
        let width = if k.a.is_ipv4() { 6 } else { 18 };
        for (i, a) in [(9, k.a), (9 + width, k.b)] {
            bytes[i..i + 2].copy_from_slice(&a.port().to_be_bytes());
            let octets = &mut bytes[i + 2..i + width];
            match a {
                SocketAddr::V4(v) if width == 6 => octets.copy_from_slice(&v.ip().octets()),
                SocketAddr::V6(v) if width == 18 && v.flowinfo() == 0 && v.scope_id() == 0 => {
                    octets.copy_from_slice(&v.ip().octets())
                }
                _ => return Err("inconsistent address family or zone in captured flow".into()),
            }
        }
        let mut len = 9 + 2 * width;
        for &vid in k.vlan.ok_or("missing observed link domain")?.ids() {
            bytes[len..len + 2].copy_from_slice(&vid.to_be_bytes());
            len += 2;
        }
        Ok(Self(bytes, len))
    }
    pub fn bytes(&self) -> &[u8] {
        &self.0[..self.1]
    }
    pub fn decode(b: &[u8]) -> Result<TransportFlowKey> {
        let n = match b.len() {
            21..=37 => 6,
            45..=61 => 18,
            _ => return Err("invalid flow key".into()),
        };
        let address = |i: usize| -> Result<SocketAddr> {
            let port = u16::from_be_bytes([b[i], b[i + 1]]);
            Ok(if n == 6 {
                SocketAddr::from((<[u8; 4]>::try_from(&b[i + 2..i + n])?, port))
            } else {
                SocketAddr::from((<[u8; 16]>::try_from(&b[i + 2..i + n])?, port))
            })
        };
        Ok(TransportFlowKey {
            section: u32::from_be_bytes(b[..4].try_into()?),
            interface: u32::from_be_bytes(b[4..8].try_into()?),
            protocol: match b[8] {
                6 => Tcp,
                17 => Udp,
                _ => return Err("invalid flow protocol".into()),
            },
            vlan: Some(protocol_analyzer_core::VlanStack::from_bytes(
                &b[9 + 2 * n..],
            )?),
            a: address(9)?,
            b: address(9 + n)?,
        })
    }
}
#[test]
fn stored_keys_preserve_every_endpoint_bit() {
    for (protocol, first, last) in [
        (Tcp, "0.0.0.0:0", "255.255.255.255:65535"),
        (Udp, "[::]:42", "[fe80::fedc:8001]:53"),
    ] {
        let k = TransportFlowKey {
            vlan: Some(Default::default()),
            section: 123456,
            interface: u32::MAX,
            protocol,
            a: first.parse().unwrap(),
            b: last.parse().unwrap(),
        };
        let bytes = Key::encode(k).unwrap();
        assert_eq!(Key::decode(bytes.bytes()).unwrap(), k);
        assert!(Key::decode(&bytes.bytes()[1..]).is_err());
        let tagged = TransportFlowKey {
            vlan: Some(vec![42, 0, 33, 46, 4094, 0, 5, 67].try_into().unwrap()),
            ..k
        };
        let bytes = Key::encode(tagged).unwrap();
        assert_eq!(Key::decode(bytes.bytes()).unwrap(), tagged);
    }
}
