//! Incremental, exact metadata facets for a fixed frame-query snapshot.
//!
//! A job keeps only per-value aggregates, never a copy of packet bytes or a
//! list of every matching frame. `step` can be called with a small work budget;
//! no partial result is published as a completed snapshot. A live append does
//! not invalidate the frozen revision: newly appended arrival IDs are skipped.
use super::packet_filter::{
    FilterCondition, FilterMode, FilterPredicate, FilterRelation, PacketFilterSet, TextMatchMemo,
};
use super::session_worker::FrameQuery;
use super::{Address, AddressDirection, AddressMatcher, DataRevision, Session, TrackRange};
use protocol_analyzer_core::{PacketDirection, ProtocolKind};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// Bounds retained distinct values per field; selected values are always kept.
const MAX_VALUES_PER_FIELD: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum FacetField {
    SourceIp,
    DestinationIp,
    SourceMac,
    DestinationMac,
    SourcePort,
    DestinationPort,
    Protocol,
    Direction,
    CapturedLength,
    ProcessName,
    ProcessId,
    Interface,
    LinkType,
    Truncated,
}

pub const FIELDS: [FacetField; 14] = [
    FacetField::SourceIp,
    FacetField::DestinationIp,
    FacetField::SourceMac,
    FacetField::DestinationMac,
    FacetField::SourcePort,
    FacetField::DestinationPort,
    FacetField::Protocol,
    FacetField::Direction,
    FacetField::CapturedLength,
    FacetField::ProcessName,
    FacetField::ProcessId,
    FacetField::Interface,
    FacetField::LinkType,
    FacetField::Truncated,
];

impl FacetField {
    const fn index(self) -> usize {
        match self {
            Self::SourceIp => 0,
            Self::DestinationIp => 1,
            Self::SourceMac => 2,
            Self::DestinationMac => 3,
            Self::SourcePort => 4,
            Self::DestinationPort => 5,
            Self::Protocol => 6,
            Self::Direction => 7,
            Self::CapturedLength => 8,
            Self::ProcessName => 9,
            Self::ProcessId => 10,
            Self::Interface => 11,
            Self::LinkType => 12,
            Self::Truncated => 13,
        }
    }

    const fn bit(self) -> u16 {
        1u16 << self.index()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum FacetValue {
    Address(Address),
    Port(u16),
    Text(String),
    Direction(bool),
    Length(u32, u32),
    ProcessId(i32),
    Interface(u32, u32),
    LinkType(u32),
    Truncated(bool),
}

impl FacetValue {
    /// Convert a row into the same typed predicate used by the packet list.
    pub fn predicate(&self, field: FacetField) -> Option<FilterPredicate> {
        let side = match field {
            FacetField::SourceIp | FacetField::SourceMac | FacetField::SourcePort => {
                AddressDirection::Source
            }
            FacetField::DestinationIp
            | FacetField::DestinationMac
            | FacetField::DestinationPort => AddressDirection::Destination,
            _ => AddressDirection::Either,
        };
        Some(match (field, self) {
            (
                FacetField::SourceIp | FacetField::DestinationIp,
                Self::Address(address @ Address::Ip(_)),
            )
            | (
                FacetField::SourceMac | FacetField::DestinationMac,
                Self::Address(address @ Address::Mac(_)),
            ) => FilterPredicate::Address {
                direction: side,
                matcher: AddressMatcher::Exact(address.clone()),
            },
            (FacetField::SourcePort | FacetField::DestinationPort, Self::Port(port)) => {
                FilterPredicate::Port {
                    direction: side,
                    range: *port..=*port,
                }
            }
            (FacetField::Protocol, Self::Text(s)) => FilterPredicate::Protocol(s.clone()),
            (FacetField::ProcessName, Self::Text(s)) => FilterPredicate::ProcessName(s.clone()),
            (FacetField::ProcessId, Self::ProcessId(id)) => FilterPredicate::ProcessId(*id),
            (FacetField::Direction, Self::Direction(inbound)) => {
                FilterPredicate::Direction(if *inbound {
                    PacketDirection::Inbound
                } else {
                    PacketDirection::Outbound
                })
            }
            (FacetField::CapturedLength, Self::Length(low, high)) => {
                FilterPredicate::CapturedLength(*low..=*high)
            }
            (FacetField::Interface, Self::Interface(section, interface)) => {
                FilterPredicate::Interface {
                    section: *section,
                    interface: *interface,
                }
            }
            (FacetField::LinkType, Self::LinkType(kind)) => FilterPredicate::LinkType(*kind),
            (FacetField::Truncated, Self::Truncated(value)) => FilterPredicate::Truncated(*value),
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, Default)]
pub struct FacetCount {
    pub captured_bytes: u64,
    pub conditional_frames: u64,
}
#[derive(Clone, Debug)]
pub struct FacetRow {
    pub value: FacetValue,
    pub count: FacetCount,
}
#[derive(Clone, Debug)]
pub struct FacetSnapshot {
    pub revision: DataRevision,
    pub total_frames: u64,
    pub rows: BTreeMap<FacetField, Vec<FacetRow>>,
    /// Fields whose rows are a subset, not a global top-values ranking.
    pub partial_fields: BTreeSet<FacetField>,
    /// A nonzero value means byte totals and byte ranking are incomplete.
    pub missing_length_frames: u64,
}

/// Appended IDs always follow a frozen replay cursor at the same timestamp.
pub(crate) fn facet_append_range(
    (start, end): (f64, f64),
    replay: Option<(f64, Option<(f64, usize)>)>,
) -> (f64, f64) {
    let end = replay.map_or(end, |(playhead, cursor)| {
        end.min(if cursor.is_some() {
            playhead
        } else {
            playhead.next_up()
        })
    });
    (start, end.max(start))
}

/// A field's selected values are ORed; different fields are ANDed. The base
/// query is independent of these selections and defines the ranking universe.
pub struct FacetJob {
    revision: DataRevision,
    query: FrameQuery,
    start: f64,
    end: f64,
    replay: Option<(f64, Option<(f64, usize)>)>,
    cursor: Option<(f64, usize)>,
    groups: Vec<(FacetField, PacketFilterSet)>,
    advanced: PacketFilterSet,
    deadline_check_stride: usize,
    rows: [BTreeMap<FacetValue, FacetCount>; 14],
    protocol_rows: BTreeMap<String, FacetCount>,
    process_name_rows: BTreeMap<String, FacetCount>,
    total_frames: u64,
    partial_mask: u16,
    missing_length_frames: u64,
    done: bool,
}
impl FacetJob {
    #[cfg(test)]
    pub fn new(
        session: &Session,
        query: FrameQuery,
        start: f64,
        end: f64,
        selected: BTreeMap<FacetField, Vec<FacetValue>>,
    ) -> Result<Self, String> {
        Self::new_with_advanced(
            session,
            query,
            start,
            end,
            selected,
            PacketFilterSet::default(),
        )
    }

    /// The independent advanced filter affects counts, but not base byte rankings.
    pub fn new_with_advanced(
        session: &Session,
        query: FrameQuery,
        start: f64,
        end: f64,
        selected: BTreeMap<FacetField, Vec<FacetValue>>,
        advanced: PacketFilterSet,
    ) -> Result<Self, String> {
        let mut rows: [BTreeMap<FacetValue, FacetCount>; 14] =
            std::array::from_fn(|_| BTreeMap::new());
        let mut protocol_rows: BTreeMap<String, FacetCount> = BTreeMap::new();
        let mut process_name_rows: BTreeMap<String, FacetCount> = BTreeMap::new();
        let mut groups = Vec::new();
        for (field, values) in selected {
            let mut conditions = Vec::new();
            for value in values {
                let predicate = value
                    .predicate(field)
                    .ok_or("Facet value does not match its field")?;
                match (field, value) {
                    (FacetField::Protocol, FacetValue::Text(s)) => {
                        protocol_rows.entry(s).or_default();
                    }
                    (FacetField::ProcessName, FacetValue::Text(s)) => {
                        process_name_rows.entry(s).or_default();
                    }
                    (_, value) => {
                        rows[field.index()].entry(value).or_default();
                    }
                }
                conditions.push(FilterCondition {
                    relation: FilterRelation::Is,
                    predicate,
                });
            }
            if !conditions.is_empty() {
                groups.push((field, PacketFilterSet::new(FilterMode::Any, conditions)?));
            }
        }
        let needs_raw = query.filter.needs_raw_data()
            || advanced.needs_raw_data()
            || groups.iter().any(|(_, filter)| filter.needs_raw_data());
        Ok(Self {
            revision: session.data_revision(),
            query,
            start,
            end,
            replay: None,
            cursor: None,
            groups,
            advanced,
            deadline_check_stride: if needs_raw { 1 } else { 512 },
            rows,
            protocol_rows,
            process_name_rows,
            total_frames: 0,
            partial_mask: 0,
            missing_length_frames: 0,
            done: false,
        })
    }
    #[cfg(test)]
    pub fn revision(&self) -> DataRevision {
        self.revision
    }
    /// Restrict this frozen job to the same replay prefix as the packet list.
    pub fn with_replay(mut self, replay: Option<(f64, Option<(f64, usize)>)>) -> Self {
        self.replay = replay;
        self
    }
    pub fn is_done(&self) -> bool {
        self.done
    }
    /// Returns false when the session changed rather than merely appended.
    /// At most `budget` indexed candidates are examined per call.
    #[cfg(test)]
    pub fn step(&mut self, session: &Session, budget: usize) -> bool {
        self.step_inner(session, budget, None)
    }

    /// Advance facet aggregation within a wall-clock `time_budget` (e.g. 2ms per UI frame),
    /// processing at least one chunk and capping total candidates per call.
    pub fn step_for(&mut self, session: &Session, time_budget: Duration) -> bool {
        const MAX_PER_FRAME_CANDIDATES: usize = 65_536;
        self.step_inner(
            session,
            MAX_PER_FRAME_CANDIDATES,
            Some(Instant::now() + time_budget),
        )
    }

    fn record_value(
        &mut self,
        field: FacetField,
        value: FacetValue,
        bytes: u64,
        conditional: bool,
    ) {
        let map = &mut self.rows[field.index()];
        if map.len() >= MAX_VALUES_PER_FIELD {
            if let Some(count) = map.get_mut(&value) {
                count.captured_bytes += bytes;
                if conditional {
                    count.conditional_frames += 1;
                }
            } else {
                self.partial_mask |= field.bit();
            }
        } else {
            let count = map.entry(value).or_default();
            count.captured_bytes += bytes;
            if conditional {
                count.conditional_frames += 1;
            }
        }
    }

    fn record_text(&mut self, field: FacetField, text: &str, bytes: u64, conditional: bool) {
        let map = match field {
            FacetField::Protocol => &mut self.protocol_rows,
            FacetField::ProcessName => &mut self.process_name_rows,
            _ => unreachable!("only Protocol and ProcessName use text rows"),
        };
        if let Some(count) = map.get_mut(text) {
            count.captured_bytes += bytes;
            if conditional {
                count.conditional_frames += 1;
            }
        } else if map.len() >= MAX_VALUES_PER_FIELD {
            self.partial_mask |= field.bit();
        } else {
            map.insert(
                text.to_owned(),
                FacetCount {
                    captured_bytes: bytes,
                    conditional_frames: u64::from(conditional),
                },
            );
        }
    }

    fn step_inner(&mut self, session: &Session, budget: usize, deadline: Option<Instant>) -> bool {
        if self.done {
            return true;
        }
        if !self.revision.is_prefix_of(session.data_revision()) {
            return false;
        }
        let (series, residual) = session.query_series(&self.query);
        let range = TrackRange::between(series, self.start, self.end);
        let range = if let Some((playhead, cursor)) = self.replay {
            range.through(playhead, cursor)
        } else {
            range
        };
        let offset = self.cursor.map_or(0, |(time, id)| {
            range
                .entries
                .partition_point(|entry| entry.0.total_cmp(&time).then(entry.1.cmp(&id)).is_le())
        });
        let mut text = TextMatchMemo::default();
        let mut consumed = 0usize;
        let mut hit_deadline = false;
        for id in range.page_ids(offset, budget) {
            consumed += 1;
            self.cursor = Some((session.packets[id].time, id));
            if self.revision.includes(id)
                && session.frame_query_matches(&self.query, residual, id, &mut text)
            {
                let mut fail_mask: u16 = 0;
                for (field, group) in &self.groups {
                    if !group.matches(session, id, &mut text) {
                        fail_mask |= field.bit();
                    }
                }
                let advanced_matches = self.advanced.matches(session, id, &mut text);
                if advanced_matches && fail_mask == 0 {
                    self.total_frames += 1;
                }
                let bytes = match session.captured_len(id) {
                    Some(bytes) => bytes as u64,
                    None => {
                        self.missing_length_frames += 1;
                        0
                    }
                };
                emit_facts(session, id, |field, fact| {
                    let conditional = advanced_matches && (fail_mask & !field.bit()) == 0;
                    match fact {
                        FactRef::Value(value) => {
                            self.record_value(field, value, bytes, conditional)
                        }
                        FactRef::Text(s) => self.record_text(field, s, bytes, conditional),
                    }
                });
            }
            if let Some(limit) = deadline {
                if consumed % self.deadline_check_stride == 0 && Instant::now() >= limit {
                    hit_deadline = true;
                    break;
                }
            }
        }
        self.done = (!hit_deadline && consumed < budget)
            || offset.saturating_add(consumed) >= range.count();
        true
    }
    /// Consumes only a completed job. Ranking is based on the unfiltered base
    /// bytes, with a deterministic value tie-breaker; conditional counts do not reorder rows.
    pub fn finish(self) -> Option<FacetSnapshot> {
        if !self.done {
            return None;
        }
        let sort_rows = |rows: &mut [FacetRow]| {
            rows.sort_by(|a, b| {
                b.count
                    .captured_bytes
                    .cmp(&a.count.captured_bytes)
                    .then(a.value.cmp(&b.value))
            });
        };
        let mut rows_map = BTreeMap::new();
        let mut protocol_rows = Some(self.protocol_rows);
        let mut process_name_rows = Some(self.process_name_rows);
        for (field, values) in FIELDS.into_iter().zip(self.rows) {
            let mut rows: Vec<FacetRow> = match field {
                FacetField::Protocol => protocol_rows
                    .take()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(s, count)| FacetRow {
                        value: FacetValue::Text(s),
                        count,
                    })
                    .collect(),
                FacetField::ProcessName => process_name_rows
                    .take()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(s, count)| FacetRow {
                        value: FacetValue::Text(s),
                        count,
                    })
                    .collect(),
                _ => values
                    .into_iter()
                    .map(|(value, count)| FacetRow { value, count })
                    .collect(),
            };
            sort_rows(&mut rows);
            rows_map.insert(field, rows);
        }
        let partial_fields = FIELDS
            .into_iter()
            .filter(|field| (self.partial_mask & field.bit()) != 0)
            .collect();
        Some(FacetSnapshot {
            revision: self.revision,
            total_frames: self.total_frames,
            rows: rows_map,
            partial_fields,
            missing_length_frames: self.missing_length_frames,
        })
    }
}

enum FactRef<'a> {
    Value(FacetValue),
    Text(&'a str),
}

fn emit_facts(session: &Session, id: usize, mut on_fact: impl FnMut(FacetField, FactRef<'_>)) {
    let p = &session.packets[id];
    for (side, source) in [
        (&p.endpoints.source, true),
        (&p.endpoints.destination, false),
    ] {
        // A decoded endpoint may contain duplicates; one frame contributes only once per value.
        let mut seen_stack: [Option<&Address>; 8] = [None; 8];
        let mut seen_len = 0usize;
        let mut seen_overflow: Vec<&Address> = Vec::new();
        for address in side
            .ids()
            .map(|addr_id| &session.endpoint_addresses[addr_id])
        {
            let duplicate = seen_stack[..seen_len]
                .iter()
                .any(|seen| *seen == Some(address))
                || seen_overflow.contains(&address);
            if duplicate {
                continue;
            }
            if seen_len < seen_stack.len() {
                seen_stack[seen_len] = Some(address);
                seen_len += 1;
            } else {
                seen_overflow.push(address);
            }
            let field = match (source, address) {
                (true, Address::Ip(_)) => FacetField::SourceIp,
                (false, Address::Ip(_)) => FacetField::DestinationIp,
                (true, Address::Mac(_)) => FacetField::SourceMac,
                (false, Address::Mac(_)) => FacetField::DestinationMac,
            };
            on_fact(field, FactRef::Value(FacetValue::Address(address.clone())));
        }
    }
    if let Some(port) = p.ports.source {
        on_fact(
            FacetField::SourcePort,
            FactRef::Value(FacetValue::Port(port)),
        );
    }
    if let Some(port) = p.ports.destination {
        on_fact(
            FacetField::DestinationPort,
            FactRef::Value(FacetValue::Port(port)),
        );
    }
    if !matches!(
        session.metadata[id].protocol_kind,
        ProtocolKind::Malformed | ProtocolKind::LinkType
    ) {
        on_fact(FacetField::Protocol, FactRef::Text(&p.protocol));
    }
    if let Some(direction) = session.packet_direction(id) {
        on_fact(
            FacetField::Direction,
            FactRef::Value(FacetValue::Direction(direction == PacketDirection::Inbound)),
        );
    }
    if let Some(len) = session.captured_len(id).and_then(|n| u32::try_from(n).ok()) {
        let (low, high) = match len {
            0..=63 => (0, 63),
            64..=127 => (64, 127),
            128..=255 => (128, 255),
            256..=511 => (256, 511),
            512..=1023 => (512, 1023),
            1024..=1517 => (1024, 1517),
            _ => (1518, u32::MAX),
        };
        on_fact(
            FacetField::CapturedLength,
            FactRef::Value(FacetValue::Length(low, high)),
        );
        on_fact(
            FacetField::Truncated,
            FactRef::Value(FacetValue::Truncated(len < p.original_len)),
        );
    }
    if let Some(process) = session.attribution_ref(id).and_then(|a| a.process.as_ref()) {
        if let Some(name) = &process.name {
            if !name.trim().is_empty() {
                on_fact(FacetField::ProcessName, FactRef::Text(name));
            }
        }
        if let Some(pid) = process.pid {
            on_fact(
                FacetField::ProcessId,
                FactRef::Value(FacetValue::ProcessId(pid)),
            );
        }
    }
    if let Some(interface) = session.packet_interface(id) {
        on_fact(
            FacetField::Interface,
            FactRef::Value(FacetValue::Interface(p.section, interface)),
        );
    }
    if let Some(linktype) = session.packet_linktype(id) {
        on_fact(
            FacetField::LinkType,
            FactRef::Value(FacetValue::LinkType(linktype)),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::super::session_worker::{PageScope, ProtocolQuery};
    use super::*;
    use protocol_analyzer_core::{Observation, SourceMetadata};

    fn query() -> FrameQuery {
        FrameQuery {
            section: 0,
            scope: PageScope::Overall,
            protocol: ProtocolQuery::All,
            filter: PacketFilterSet::default(),
            text: String::new(),
        }
    }
    fn live() -> (Session, Vec<u8>) {
        let bytes = super::super::sample().raw(0).unwrap();
        let session = Session::new_live(SourceMetadata {
            backend: "facet test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        (session, bytes)
    }
    fn observation(bytes: &[u8], time: u64, interface: u32) -> Observation {
        Observation {
            timestamp_ticks: Some(time),
            ticks_per_second: Some(1),
            timestamp_offset_seconds: Some(0),
            interface_id: interface,
            section: 0,
            linktype: 1,
            original_len: bytes.len() as u32,
            data: bytes.to_vec(),
        }
    }
    fn run(mut job: FacetJob, session: &Session) -> FacetSnapshot {
        while !job.is_done() {
            assert!(job.step(session, 17));
        }
        job.finish().unwrap()
    }
    #[test]
    fn large_range_or_and_conditional_counts_and_half_open() {
        let (mut session, bytes) = live();
        session
            .append_live(
                (0..700)
                    .map(|i| observation(&bytes, i, (i % 3) as u32))
                    .collect(),
            )
            .unwrap();
        let mut selected = BTreeMap::new();
        selected.insert(
            FacetField::Interface,
            vec![FacetValue::Interface(0, 0), FacetValue::Interface(0, 1)],
        );
        selected.insert(FacetField::LinkType, vec![FacetValue::LinkType(1)]);
        let snapshot = run(
            FacetJob::new(&session, query(), 100.0, 699.0, selected).unwrap(),
            &session,
        );
        assert_eq!(
            snapshot.total_frames,
            (100..699).filter(|i| i % 3 != 2).count() as u64
        );
        for row in &snapshot.rows[&FacetField::Interface] {
            if let FacetValue::Interface(_, iface) = row.value {
                assert_eq!(
                    row.count.conditional_frames,
                    (100..699).filter(|i| i % 3 == iface).count() as u64
                );
                assert_eq!(
                    row.count.captured_bytes,
                    row.count.conditional_frames * bytes.len() as u64
                );
            }
        }
        assert!(!snapshot.partial_fields.contains(&FacetField::Interface));
    }
    #[test]
    fn impossible_selection_keeps_zero_rows_and_live_snapshot() {
        let (mut session, bytes) = live();
        session
            .append_live((0..600).map(|i| observation(&bytes, i, 0)).collect())
            .unwrap();
        let mut selected = BTreeMap::new();
        selected.insert(FacetField::Interface, vec![FacetValue::Interface(0, 9)]);
        let before_revision = session.data_revision();
        let mut job = FacetJob::new(&session, query(), 0.0, 600.0, selected).unwrap();
        assert_eq!(job.revision(), before_revision);
        assert!(job.step(&session, 40));
        session
            .append_live(vec![
                observation(&bytes, 10, 9),
                observation(&bytes, 500, 9),
            ])
            .unwrap();
        let snapshot = run(job, &session);
        assert_eq!(snapshot.revision, before_revision);
        assert_eq!(snapshot.total_frames, 0);
        let rows = &snapshot.rows[&FacetField::Interface];
        assert_eq!(
            rows.iter()
                .find(|r| r.value == FacetValue::Interface(0, 0))
                .unwrap()
                .count
                .conditional_frames,
            600
        );
        assert_eq!(
            rows.iter()
                .find(|r| r.value == FacetValue::Interface(0, 9))
                .unwrap()
                .count
                .conditional_frames,
            0
        );
        assert!(snapshot.rows[&FacetField::Protocol]
            .iter()
            .all(|r| r.count.conditional_frames == 0));
    }
    #[test]
    fn high_cardinality_reports_partial_and_preserves_selected_value() {
        let (mut session, bytes) = live();
        session
            .append_live(
                (0..4200)
                    .map(|i| observation(&bytes, i, i as u32))
                    .collect(),
            )
            .unwrap();
        let mut selected = BTreeMap::new();
        selected.insert(FacetField::Interface, vec![FacetValue::Interface(0, 4199)]);
        let snapshot = run(
            FacetJob::new(&session, query(), 0.0, 4200.0, selected).unwrap(),
            &session,
        );
        assert_eq!(snapshot.total_frames, 1);
        assert!(snapshot.partial_fields.contains(&FacetField::Interface));
        let row = snapshot.rows[&FacetField::Interface]
            .iter()
            .find(|r| r.value == FacetValue::Interface(0, 4199))
            .unwrap();
        assert_eq!(row.count.conditional_frames, 1);
        assert_eq!(row.count.captured_bytes, bytes.len() as u64);
    }

    #[test]
    fn advanced_does_not_change_base_ranking_and_replay_respects_tied_cursor() {
        let (mut session, bytes) = live();
        session
            .append_live(vec![
                observation(&bytes, 0, 0),
                observation(&bytes, 1, 1),
                observation(&bytes, 1, 1),
                observation(&bytes, 1, 1),
            ])
            .unwrap();
        let advanced = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Interface {
                    section: 0,
                    interface: 0,
                },
            }],
        )
        .unwrap();
        let job =
            FacetJob::new_with_advanced(&session, query(), 0.0, 2.0, BTreeMap::new(), advanced)
                .unwrap()
                .with_replay(Some((1.0, Some((1.0, 2)))));
        let snapshot = run(job, &session);
        assert_eq!(snapshot.total_frames, 1);
        let rows = &snapshot.rows[&FacetField::Interface];
        assert_eq!(rows[0].value, FacetValue::Interface(0, 1));
        assert_eq!(rows[0].count.captured_bytes, 2 * bytes.len() as u64);
        assert_eq!(rows[0].count.conditional_frames, 0);
        assert_eq!(rows[1].count.conditional_frames, 1);
    }

    #[test]
    fn step_for_matches_exact_step_snapshot_including_text_facets() {
        let (mut session, bytes) = live();
        session
            .append_live(
                (0..1200)
                    .map(|i| observation(&bytes, i, (i % 4) as u32))
                    .collect(),
            )
            .unwrap();
        let mut selected = BTreeMap::new();
        selected.insert(FacetField::Interface, vec![FacetValue::Interface(0, 1)]);
        let expected = run(
            FacetJob::new(&session, query(), 0.0, 1200.0, selected.clone()).unwrap(),
            &session,
        );
        let mut timed = FacetJob::new(&session, query(), 0.0, 1200.0, selected).unwrap();
        while !timed.is_done() {
            assert!(timed.step_for(&session, Duration::from_millis(2)));
        }
        let actual = timed.finish().unwrap();
        assert_eq!(actual.total_frames, expected.total_frames);
        assert_eq!(actual.partial_fields, expected.partial_fields);
        for field in FIELDS {
            let a = &actual.rows[&field];
            let b = &expected.rows[&field];
            assert_eq!(a.len(), b.len(), "field {field:?} row count mismatch");
            for (ra, rb) in a.iter().zip(b.iter()) {
                assert_eq!(ra.value, rb.value);
                assert_eq!(ra.count.captured_bytes, rb.count.captured_bytes);
                assert_eq!(ra.count.conditional_frames, rb.count.conditional_frames);
            }
        }
    }
}
