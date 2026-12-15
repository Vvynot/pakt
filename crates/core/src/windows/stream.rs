//! Packet Monitor 1.0 NDIS observations. The API provides a size and offsets,
//! not a promise that headers or payloads are aligned to the Rust struct layout.
//! Keep all of the parsing outside the FFI, including timestamp validation.
use super::{windows_parse::filetime_to_unix_ns, PacketDirection};
use crate::{Observation, ObservedFrame};

pub(super) const SNAP: u16 = 9000;
const METADATA_SIZE: usize = 48; // LARGE_INTEGER TimeStamp at offset 40

pub(super) fn ethernet(
    data: &[u8],
    metadata_offset: u32,
    packet_offset: u32,
    length: u32,
) -> Option<ObservedFrame> {
    let meta = metadata_offset as usize;
    let packet = packet_offset as usize;
    if length == 0 || length > u32::from(SNAP) {
        return None;
    }
    let meta_end = meta.checked_add(METADATA_SIZE)?;
    let packet_end = packet.checked_add(length as usize)?;
    if meta_end > packet && packet_end > meta {
        return None;
    }
    let header = data.get(meta..meta_end)?;
    let payload = data.get(packet..packet_end)?;
    let field = |n: usize| u16::from_le_bytes([header[n], header[n + 1]]);
    if field(14) != 1 {
        return None;
    } // PktMonPayload_Ethernet only
    let direction = match field(12) {
        1 | 3 | 5 => Some(PacketDirection::Inbound),
        2 | 4 | 6 => Some(PacketDirection::Outbound),
        _ => None,
    };
    let time = u64::from_le_bytes(header[40..48].try_into().ok()?);
    let tick = filetime_to_unix_ns(time as u32, (time >> 32) as u32)?;
    Some(ObservedFrame {
        observation: Observation {
            timestamp_ticks: Some(tick),
            ticks_per_second: Some(1_000_000_000),
            timestamp_offset_seconds: Some(0),
            // One source per recording. Hidden component IDs from Packet Monitor
            // are not additional PCAPNG interfaces.
            interface_id: 0,
            section: 0,
            linktype: 1,
            original_len: length,
            data: payload.to_vec(),
        },
        direction,
        attribution: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn descriptor(direction: u8) -> Vec<u8> {
        let mut data = vec![0; 80];
        data[1 + 12] = direction;
        data[1 + 14] = 1;
        data[41..49].copy_from_slice(&(116_444_736_000_000_000_u64 + 1234).to_le_bytes());
        data[55..75].fill(0x31);
        data
    }
    #[test]
    fn offsets_are_relative_to_data_preserve_time_and_reject_foreign_link_types() {
        let mut data = descriptor(4);
        let obs = ethernet(&data, 1, 55, 20).unwrap();
        assert_eq!(obs.observation.timestamp_ticks, Some(123400));
        assert_eq!(obs.observation.linktype, 1);
        assert_eq!(obs.direction, Some(PacketDirection::Outbound));
        assert_eq!(obs.observation.data, vec![0x31; 20]);
        assert_eq!(
            ethernet(&descriptor(3), 1, 55, 20).unwrap().direction,
            Some(PacketDirection::Inbound)
        );
        assert_eq!(ethernet(&descriptor(0), 1, 55, 20).unwrap().direction, None);
        data[15] = 2;
        assert!(ethernet(&data, 1, 55, 20).is_none());
    }
    #[test]
    fn a_bad_descriptor_cannot_mix_metadata_with_packet_bytes() {
        for (m, p, n) in [
            (1, 55, 26),
            (1, 55, 0),
            (1, 42, 20),
            (1, u32::MAX, 1),
            (u32::MAX, 55, 20),
            (1, 55, 9001),
        ] {
            assert!(ethernet(&descriptor(3), m, p, n).is_none());
        }
        let mut bad = descriptor(1);
        bad[41..49].fill(0);
        assert!(ethernet(&bad, 1, 55, 20).is_none());
    }
}
