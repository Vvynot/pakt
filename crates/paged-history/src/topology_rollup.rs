//! Whole-section summaries. A batch and its raw locators commit in the same
//! transaction. Never read these counters through an older pinned prefix.
use super::{Db, Result, Value};
use std::collections::HashMap;

type NodeKey = (u32, u8, i64);
#[derive(Default)]
struct Volume {
    packets: i64,
    bytes: i64,
    truncated: i64,
    first: i64,
}

#[derive(Default)]
pub(super) struct Pending {
    nodes: HashMap<NodeKey, Volume>,
    protocols: HashMap<(u32, u32), [i64; 3]>,
}

impl Pending {
    pub(super) fn push(
        &mut self,
        section: u32,
        protocol: u32,
        endpoints: [Option<i64>; 2],
        unknown: bool,
        id: i64,
        bytes: u32,
        captured: i64,
    ) {
        let stats = self.protocols.entry((section, protocol)).or_default();
        let [Some(a), Some(b)] = endpoints else {
            stats[2] += 1;
            return;
        };
        stats[0] += 1;
        stats[1] += i64::from(unknown);
        for key in [(section, 0, a), (section, 1, b)] {
            let vol = self.nodes.entry(key).or_insert_with(|| Volume {
                first: id,
                ..Default::default()
            });
            vol.packets += 1;
            vol.bytes += i64::from(bytes);
            vol.truncated += i64::from(captured < i64::from(bytes));
        }
    }

    pub(super) fn flush(self, db: &Db, names: &[String]) -> Result<()> {
        if self.protocols.is_empty() {
            return Ok(());
        }
        let mut global=db.prepare("INSERT INTO map_totals VALUES(?,?,?,?,?) ON CONFLICT(section,protocol)
            DO UPDATE SET packets=packets+excluded.packets,unknown=unknown+excluded.unknown,unpaired=unpaired+excluded.unpaired")?;
        for ((section, proto), [packets, unknown, unpaired]) in self.protocols {
            global.execute(&[
                Value::Int(section.into()),
                Value::Text(&names[proto as usize]),
                Value::Int(packets),
                Value::Int(unknown),
                Value::Int(unpaired),
            ])?;
        }
        let mut nodes=db.prepare("INSERT INTO map_nodes VALUES(?,?,?,?,?,?,?) ON CONFLICT(section,axis,subject)
            DO UPDATE SET packets=packets+excluded.packets,volume=volume+excluded.volume,truncated=truncated+excluded.truncated")?;
        let mut ordered: Vec<_> = self.nodes.into_iter().collect();
        ordered.sort_unstable_by_key(|kv| kv.0);
        for ((section, axis, subject), volume) in ordered {
            nodes.execute(&[
                Value::Int(section.into()),
                Value::Int(axis.into()),
                Value::Int(subject),
                Value::Int(volume.packets),
                Value::Int(volume.bytes),
                Value::Int(volume.truncated),
                Value::Int(volume.first),
            ])?;
        }
        Ok(())
    }
}
