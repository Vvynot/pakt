//! Captured VLAN membership. Priority bits may change in transit. Keep
//! ordered VIDs, including VID zero, and distinguish them from no tag.
use crate::packet_decode::{locate_ip_packet_with_offset, VlanVids, NO_VLAN_VIDS};
use crate::{ProtocolKind, ProtocolLayer};

#[derive(
    Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(try_from = "Vec<u16>", into = "Vec<u16>")]
pub struct VlanStack(pub(crate) VlanVids);

impl Default for VlanStack {
    fn default() -> Self {
        Self(NO_VLAN_VIDS)
    }
}
impl TryFrom<Vec<u16>> for VlanStack {
    type Error = &'static str;
    fn try_from(ids: Vec<u16>) -> Result<Self, Self::Error> {
        if ids.len() > NO_VLAN_VIDS.len() || ids.iter().any(|&id| id > 0x0fff) {
            return Err("invalid observed VLAN stack");
        }
        let mut values = NO_VLAN_VIDS;
        values[..ids.len()].copy_from_slice(&ids);
        Ok(Self(values))
    }
}
impl From<VlanStack> for Vec<u16> {
    fn from(stack: VlanStack) -> Self {
        stack.ids().to_vec()
    }
}
impl VlanStack {
    pub fn ids(&self) -> &[u16] {
        let end = self
            .0
            .iter()
            .position(|&id| id == u16::MAX)
            .unwrap_or(self.0.len());
        &self.0[..end]
    }
    pub fn is_empty(&self) -> bool {
        self.0[0] == u16::MAX
    }
    pub fn on_ip_frame(linktype: u32, raw: &[u8]) -> Option<Self> {
        locate_ip_packet_with_offset(linktype, raw).map(|(_, _, _, ids)| Self(ids))
    }
    pub fn before_ip(raw: &[u8], layers: &[ProtocolLayer]) -> Option<Self> {
        let mut vals = NO_VLAN_VIDS;
        for (i, layer) in layers
            .iter()
            .take_while(|layer| !matches!(layer.protocol, ProtocolKind::Ipv4 | ProtocolKind::Ipv6))
            .filter(|layer| layer.protocol == ProtocolKind::Vlan)
            .enumerate()
        {
            let field = raw.get(layer.offset..)?.get(..2)?;
            *vals.get_mut(i)? = u16::from_be_bytes([field[0], field[1]]) & 0x0fff;
        }
        Some(Self(vals))
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        self.ids().iter().flat_map(|n| n.to_be_bytes()).collect()
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() % 2 != 0 || bytes.len() > 2 * NO_VLAN_VIDS.len() {
            return Err("invalid VLAN byte length");
        }
        Self::try_from(
            bytes
                .chunks_exact(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect::<Vec<_>>(),
        )
    }
}
impl std::fmt::Display for VlanStack {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (i, v) in self.ids().iter().enumerate() {
            if i > 0 {
                f.write_str("/")?;
            }
            write!(f, "{v}")?;
        }
        Ok(())
    }
}

#[test]
fn tags_are_ordered_and_distinguish_zero_from_absence() {
    assert_ne!(VlanStack::default(), VlanStack::try_from(vec![0]).unwrap());
    let stacked = VlanStack::try_from(vec![77, 0, 240, 6, 8, 11, 3, 4]).unwrap();
    assert_eq!(VlanStack::from_bytes(&stacked.to_bytes()).unwrap(), stacked);
    assert!(VlanStack::from_bytes(&[255, 255]).is_err());
    assert!(VlanStack::try_from(vec![1; 9]).is_err());
}
