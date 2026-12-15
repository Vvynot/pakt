//! Bounded evidence transfer. A receiver assembles one PCAPNG section, even
//! when the source was read in many separate RPCs. The original raw frame,
//! link type, clock and observed direction are never regenerated from a row.
use super::{write_pcapng_epb, write_pcapng_idb, write_pcapng_shb};
use crate::{
    investigation::Window,
    sqlite::Result,
    workbench::{LocalHistory, Query},
};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, io::Write};

const LIMIT: usize = 512;
const PAYLOAD: usize = 192 * 1024;

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub(super) id: u64,
    pub(super) section: u32,
    pub(super) interface: u32,
    pub(super) linktype: u32,
    pub(super) frequency: Option<u64>,
    pub(super) clock_offset: Option<i64>,
    pub(super) ticks: u64,
    pub(super) original_len: u32,
    pub(super) direction: Option<u32>,
    pub(super) data: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Page {
    records: Vec<Record>,
    more: bool,
}

impl LocalHistory {
    pub(crate) fn export_page(&self, query: Query<'_>, after: u64) -> Result<Page> {
        self.snapshot(|snapshot| {
            let mut page = Page {
                records: Vec::new(),
                more: false,
            };
            let mut bytes = 0;
            snapshot.visit_export(
                query.section,
                query.from,
                query.to,
                query.filter(),
                after,
                |row| {
                    if row.data.len() > PAYLOAD {
                        return Err("frame exceeds the remote selection transfer limit".into());
                    }
                    bytes += row.data.len();
                    if bytes > PAYLOAD || page.records.len() == LIMIT {
                        page.more = true;
                        return Ok(false);
                    }
                    page.records.push(row);
                    Ok(true)
                },
            )?;
            Ok(page)
        })
    }
}

type Interface = (u32, u32, Option<u64>, Option<i64>);
pub struct Stream<W> {
    out: W,
    interfaces: HashMap<Interface, u32>,
    scratch: Vec<u8>,
    count: u64,
    last: u64,
}
impl<W: Write> Stream<W> {
    pub fn new(mut out: W) -> Result<Self> {
        write_pcapng_shb(&mut out)?;
        Ok(Self {
            out,
            interfaces: HashMap::new(),
            scratch: Vec::with_capacity(2048),
            count: 0,
            last: 0,
        })
    }

    pub(super) fn push(&mut self, frame: Record) -> Result<()> {
        let key = (
            frame.interface,
            frame.linktype,
            frame.frequency,
            frame.clock_offset,
        );
        let iface = if let Some(id) = self.interfaces.get(&key) {
            *id
        } else {
            let id = u32::try_from(self.interfaces.len())?;
            write_pcapng_idb(
                &mut self.out,
                &mut self.scratch,
                frame.linktype,
                frame.frequency,
                frame.clock_offset,
            )?;
            self.interfaces.insert(key, id);
            id
        };
        write_pcapng_epb(
            &mut self.out,
            &mut self.scratch,
            iface,
            frame.ticks,
            frame.original_len,
            &frame.data,
            frame.direction,
        )?;
        self.count += 1;
        self.last = frame.id;
        Ok(())
    }

    /// A bad reply can only modify the disposable staging file, never publish it.
    pub fn append(
        &mut self,
        page: Page,
        window: &Window,
        through: u64,
        expected: u64,
    ) -> Result<Option<u64>> {
        let mut bytes = 0;
        if page.records.is_empty() || page.records.len() > LIMIT || expected > through {
            return Err("invalid selection page".into());
        }
        for frame in page.records {
            bytes += frame.data.len();
            if frame.id <= self.last
                || frame.id > through
                || self.count >= expected
                || bytes > PAYLOAD
                || frame.section != window.section
                || !matches!(frame.direction, None | Some(1 | 2))
            {
                return Err("selection frame outside confirmed range".into());
            }
            let observation = protocol_analyzer_core::Observation {
                timestamp_ticks: Some(frame.ticks),
                ticks_per_second: frame.frequency,
                timestamp_offset_seconds: frame.clock_offset,
                interface_id: frame.interface,
                section: frame.section,
                linktype: frame.linktype,
                original_len: frame.original_len,
                data: frame.data,
            };
            let ns = observation
                .validated_timestamp_ns()?
                .ok_or("untimed selection frame")?;
            if !(window.from..window.to).contains(&ns) {
                return Err("unexpected selection timestamp".into());
            }
            self.push(Record {
                data: observation.data,
                ..frame
            })?;
        }
        if page.more != (self.count < expected) || page.more && self.last >= through {
            return Err("selection coverage differs from the requested count".into());
        }
        Ok(page.more.then_some(self.last))
    }
    pub fn finish(mut self) -> Result<u64> {
        self.out.flush()?;
        Ok(self.count)
    }
}
