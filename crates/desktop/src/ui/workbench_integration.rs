//! State for the native facet pane. The packet query remains owned by Analyzer.
#[cfg(test)]
use super::topology_ui::UNATTRIBUTED_NODE_KEY;
use super::visual_filter::{self, Action, ChipKey, Field, Model, OptionRow};
use crate::source::{
    self,
    packet_filter::{
        FilterCondition, FilterMode, FilterPredicate, FilterRelation, PacketFilterSet,
        TopologyExclusion, UnknownField,
    },
    session_worker::FrameQuery,
    Address, AddressDirection, AddressMatcher,
};
use eframe::egui;
use source::visual_filter_data::{FacetField as F, FacetJob, FacetSnapshot, FacetValue as V};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

#[derive(Clone, PartialEq)]
struct Request {
    query: FrameQuery,
    range: (f64, f64),
    revision: source::DataRevision,
    selected: BTreeMap<F, Vec<V>>,
    advanced: PacketFilterSet,
    replay: Option<(f64, Option<(f64, usize)>)>,
    lang: crate::i18n::Language,
}
impl Request {
    // Range, replay and append changes are coalesced behind a running snapshot.
    fn same_conditions(&self, other: &Self) -> bool {
        self.query == other.query
            && self.selected == other.selected
            && self.advanced == other.advanced
    }
}

struct Published {
    request: Request,
    dirty: bool,
}

impl Published {
    fn is_current(&mut self, current: &Request, session: &source::Session) -> bool {
        let old = &mut self.request;
        if self.dirty {
            return false;
        }
        if *old == *current {
            return true;
        }
        if !old.same_conditions(current)
            || old.range != current.range
            || old.replay != current.replay
        {
            return false;
        }
        old.lang = current.lang;
        const MAX_PROBE_DELTA: usize = 8_192;
        let Some(delta) = current.revision.appended_frames_since(old.revision) else {
            return false;
        };
        let (start, end) = source::visual_filter_data::facet_append_range(old.range, old.replay);
        self.dirty = delta > MAX_PROBE_DELTA
            || !matches!(
                session.track_changed_since(
                    old.revision,
                    old.query.section,
                    source::TrackScope::Overall,
                    start,
                    end,
                ),
                Ok(false)
            );
        if self.dirty {
            return false;
        }
        old.revision = current.revision;
        true
    }
}
const PENDING_INDICATOR_DELAY: std::time::Duration = std::time::Duration::from_millis(450);

#[derive(Clone, Copy, PartialEq, Eq)]
struct LocalPagedFingerprint {
    generation: u64,
    matching_frames: Option<u64>,
    facets_fp: Option<u64>,
    analytics_present: bool,
    analytics_pending: bool,
    filter_error_fp: Option<u64>,
    hovering_panel: bool,
    selected_fp: u64,
    lang: crate::i18n::Language,
}

fn facets_fingerprint(facets: Option<&[(String, u64, u64)]>) -> Option<u64> {
    use std::hash::{Hash, Hasher};
    facets.map(|rows| {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        rows.len().hash(&mut hasher);
        for (protocol, frames, bytes) in rows {
            protocol.hash(&mut hasher);
            frames.hash(&mut hasher);
            bytes.hash(&mut hasher);
        }
        hasher.finish()
    })
}

fn str_fingerprint(text: Option<&str>) -> Option<u64> {
    use std::hash::{Hash, Hasher};
    text.map(|s| {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        s.hash(&mut hasher);
        hasher.finish()
    })
}

fn selected_fingerprint(selected: &BTreeMap<F, Vec<V>>) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    selected.len().hash(&mut hasher);
    for (&field, values) in selected {
        std::mem::discriminant(&field).hash(&mut hasher);
        values.len().hash(&mut hasher);
        for value in values {
            std::mem::discriminant(value).hash(&mut hasher);
            match value {
                V::Address(Address::Ip(ip)) => ip.hash(&mut hasher),
                V::Address(Address::Mac(mac)) => mac.hash(&mut hasher),
                V::Port(port) => port.hash(&mut hasher),
                V::Text(text) => text.hash(&mut hasher),
                V::Direction(inbound) => inbound.hash(&mut hasher),
                V::Length(lo, hi) => {
                    lo.hash(&mut hasher);
                    hi.hash(&mut hasher);
                }
                V::ProcessId(pid) => pid.hash(&mut hasher),
                V::Interface(section, iface) => {
                    section.hash(&mut hasher);
                    iface.hash(&mut hasher);
                }
                V::LinkType(kind) => kind.hash(&mut hasher),
                V::Truncated(flag) => flag.hash(&mut hasher),
            }
        }
    }
    hasher.finish()
}

#[derive(Default)]
struct State {
    generation: Option<u64>,
    lang: Option<crate::i18n::Language>,
    ui: visual_filter::State,
    selected: BTreeMap<F, Vec<V>>,
    advanced: PacketFilterSet,
    last_combined: PacketFilterSet,
    last_external: PacketFilterSet,
    running: Option<Request>,
    published: Option<Published>,
    job: Option<FacetJob>,
    model: Model,
    values: HashMap<String, (F, V)>,
    partial: bool,
    missing_lengths: u64,
    last_started: Option<std::time::Instant>,
    pending_since: Option<std::time::Instant>,
    packets: bool,
    rank_pending: bool,
    local_paged_fp: Option<LocalPagedFingerprint>,
    #[cfg(test)]
    local_paged_rebuilds: u64,
}

fn visible_pending(state: &mut State, raw_pending: bool, has_snapshot: bool) -> bool {
    let now = std::time::Instant::now();
    if raw_pending {
        let since = *state.pending_since.get_or_insert(now);
        !has_snapshot || now.duration_since(since) >= PENDING_INDICATOR_DELAY
    } else {
        state.pending_since = None;
        false
    }
}

impl State {
    fn effective_lang(&self) -> crate::i18n::Language {
        self.lang.unwrap_or_else(crate::theme::thread_language)
    }
}

fn shared_state(ctx: &egui::Context, generation: u64) -> Arc<Mutex<State>> {
    // Two source lanes retain their own state; a new generation replaces only its lane.
    let id = egui::Id::new(("native-facet-pane", generation & 1));
    let shared = ctx.data_mut(|d| {
        d.get_temp_mut_or_insert_with(id, || Arc::new(Mutex::new(State::default())))
            .clone()
    });
    let lang = crate::i18n::current(ctx);
    {
        let mut state = shared.lock().expect("facet pane lock");
        if state.generation != Some(generation) {
            *state = State {
                generation: Some(generation),
                lang: Some(lang),
                ..State::default()
            };
        } else if state.lang != Some(lang) {
            state.lang = Some(lang);
            refresh_selected_rows(&mut state);
        }
    }
    shared
}

#[test]
fn facet_state_survives_source_switch_and_replaces_only_its_own_generation() {
    let ctx = egui::Context::default();
    let local = shared_state(&ctx, 4);
    local.lock().unwrap().packets = true;
    let remote = shared_state(&ctx, 7);
    remote
        .lock()
        .unwrap()
        .selected
        .insert(F::Protocol, vec![V::Text("UDP".into())]);
    assert!(shared_state(&ctx, 4).lock().unwrap().packets);
    assert!(!shared_state(&ctx, 7).lock().unwrap().selected.is_empty());
    assert!(!shared_state(&ctx, 6).lock().unwrap().packets);
    assert!(!shared_state(&ctx, 7).lock().unwrap().selected.is_empty());
}

fn ui_field(f: F) -> Field {
    match f {
        F::SourceIp => Field::SourceAddress,
        F::SourceMac => Field::SourceMac,
        F::DestinationIp => Field::DestinationAddress,
        F::DestinationMac => Field::DestinationMac,
        F::SourcePort => Field::SourcePort,
        F::DestinationPort => Field::DestinationPort,
        F::Protocol => Field::Protocol,
        F::Direction => Field::Direction,
        F::CapturedLength => Field::Length,
        F::ProcessName => Field::ProcessName,
        F::ProcessId => Field::ProcessId,
        F::Interface => Field::Interface,
        F::LinkType => Field::LinkType,
        F::Truncated => Field::Feature,
    }
}
fn label(v: &V, lang: crate::i18n::Language) -> String {
    match v {
        V::Address(source::Address::Ip(ip)) => ip.to_string(),
        V::Address(source::Address::Mac(mac)) => mac
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":"),
        V::Port(v) => v.to_string(),
        V::Text(v) => v.clone(),
        V::Direction(true) => crate::i18n::t(lang, "Inbound", "入站").into(),
        V::Direction(false) => crate::i18n::t(lang, "Outbound", "出站").into(),
        V::Length(a, b) if *b == u32::MAX => {
            if lang.is_en() {
                format!("{a}+ bytes")
            } else {
                format!("{a} 字节及以上")
            }
        }
        V::Length(a, b) => {
            if lang.is_en() {
                format!("{a}–{b} bytes")
            } else {
                format!("{a}–{b} 字节")
            }
        }
        V::ProcessId(v) => format!("PID {v}"),
        V::Interface(section, id) => {
            if lang.is_en() {
                format!("Section {section} · Interface {id}")
            } else {
                format!("段 {section} · 接口 {id}")
            }
        }
        V::LinkType(1) => {
            crate::i18n::t(lang, "Ethernet (LinkType 1)", "以太网（链路类型 1）").into()
        }
        V::LinkType(v) => {
            if lang.is_en() {
                format!("LinkType {v}")
            } else {
                format!("链路类型 {v}")
            }
        }
        V::Truncated(true) => crate::i18n::t(lang, "Truncated", "已截断").into(),
        V::Truncated(false) => crate::i18n::t(lang, "Not truncated", "未截断").into(),
    }
}
fn predicate_to_facet(predicate: &source::packet_filter::FilterPredicate) -> Option<(F, V)> {
    use crate::source::{
        packet_filter::FilterPredicate as P, Address, AddressDirection, AddressMatcher,
    };
    use protocol_analyzer_core::PacketDirection;
    match predicate {
        P::Address {
            direction: AddressDirection::Source,
            matcher: AddressMatcher::Exact(addr @ Address::Ip(_)),
        } => Some((F::SourceIp, V::Address(addr.clone()))),
        P::Address {
            direction: AddressDirection::Destination,
            matcher: AddressMatcher::Exact(addr @ Address::Ip(_)),
        } => Some((F::DestinationIp, V::Address(addr.clone()))),
        P::Address {
            direction: AddressDirection::Source,
            matcher: AddressMatcher::Exact(addr @ Address::Mac(_)),
        } => Some((F::SourceMac, V::Address(addr.clone()))),
        P::Address {
            direction: AddressDirection::Destination,
            matcher: AddressMatcher::Exact(addr @ Address::Mac(_)),
        } => Some((F::DestinationMac, V::Address(addr.clone()))),
        P::Port {
            direction: AddressDirection::Source,
            range,
        } if range.start() == range.end() => Some((F::SourcePort, V::Port(*range.start()))),
        P::Port {
            direction: AddressDirection::Destination,
            range,
        } if range.start() == range.end() => Some((F::DestinationPort, V::Port(*range.start()))),
        P::Protocol(name) => Some((F::Protocol, V::Text(name.clone()))),
        P::ProcessName(name) => Some((F::ProcessName, V::Text(name.clone()))),
        P::ProcessId(pid) => Some((F::ProcessId, V::ProcessId(*pid))),
        P::Direction(dir) => Some((
            F::Direction,
            V::Direction(matches!(dir, PacketDirection::Inbound)),
        )),
        P::CapturedLength(range) => {
            Some((F::CapturedLength, V::Length(*range.start(), *range.end())))
        }
        P::Interface { section, interface } => {
            Some((F::Interface, V::Interface(*section, *interface)))
        }
        P::LinkType(kind) => Some((F::LinkType, V::LinkType(*kind))),
        P::Truncated(flag) => Some((F::Truncated, V::Truncated(*flag))),
        _ => None,
    }
}

fn decompose_filter(filter: &PacketFilterSet) -> (BTreeMap<F, Vec<V>>, PacketFilterSet) {
    let mut selected: BTreeMap<F, Vec<V>> = BTreeMap::new();
    let mut advanced = PacketFilterSet::default();
    if filter.is_empty() {
        return (selected, advanced);
    }
    for rows in filter.groups() {
        if rows.is_empty() {
            continue;
        }
        if rows.len() == 1 {
            let mut extracted: BTreeMap<F, V> = BTreeMap::new();
            let mut remaining = Vec::new();
            for condition in &rows[0] {
                if condition.relation == FilterRelation::Is {
                    if let Some((field, value)) = predicate_to_facet(&condition.predicate) {
                        if !selected.contains_key(&field) && !extracted.contains_key(&field) {
                            extracted.insert(field, value);
                            continue;
                        }
                    }
                }
                remaining.push(condition.clone());
            }
            for (field, value) in extracted {
                selected.insert(field, vec![value]);
            }
            if !remaining.is_empty() {
                if let Ok(group) = PacketFilterSet::from_rows(vec![remaining]) {
                    advanced = advanced.intersect(&group);
                }
            }
            continue;
        }
        let mut group_field: Option<F> = None;
        let mut group_values = Vec::new();
        let mut all_facet = true;
        let mut unattributed = None;
        for row in &rows {
            if row.len() != 1 || row[0].relation != FilterRelation::Is {
                all_facet = false;
                break;
            }
            if is_unattributed_condition(&row[0]) {
                unattributed = Some(row);
                continue;
            }
            let Some((field, value)) = predicate_to_facet(&row[0].predicate) else {
                all_facet = false;
                break;
            };
            if selected.contains_key(&field) {
                all_facet = false;
                break;
            }
            match group_field {
                None => group_field = Some(field),
                Some(existing) if existing != field => {
                    all_facet = false;
                    break;
                }
                Some(_) => {}
            }
            if !group_values.contains(&value) {
                group_values.push(value);
            }
        }
        if all_facet {
            if let Some(field) =
                group_field.filter(|&field| unattributed.is_none() || field == F::ProcessName)
            {
                selected.insert(field, group_values);
                if let Some(row) = unattributed {
                    if let Ok(group) = PacketFilterSet::from_rows(vec![row.clone()]) {
                        advanced = advanced.intersect(&group);
                    }
                }
                continue;
            }
        }
        if let Ok(group) = PacketFilterSet::from_rows(rows) {
            advanced = advanced.intersect(&group);
        }
    }
    (selected, advanced)
}

fn sync_external_filter(state: &mut State, current: &PacketFilterSet) {
    if *current == state.last_external || *current == state.last_combined {
        return;
    }
    let (selected, advanced) = decompose_filter(current);
    state.selected = selected;
    state.advanced = advanced;
    state.last_external = current.clone();
    state.last_combined = combined(state);
    refresh_selected_rows(state);
}

/// Import an Analyzer filter before reading selections or handling topology clicks.
pub(crate) fn sync_packet_filter(ctx: &egui::Context, generation: u64, current: &PacketFilterSet) {
    let shared = shared_state(ctx, generation);
    sync_external_filter(&mut shared.lock().expect("facet pane lock"), current);
}

fn selection_token(field: F, value: &V) -> String {
    format!("{field:?}:{value:?}")
}

fn selected_row(token: String, value: &V, lang: crate::i18n::Language) -> OptionRow {
    OptionRow {
        value: token,
        label: label(value, lang),
        base_bytes: 0,
        matching_frames: 0,
        selected: true,
        stale_counts: true,
    }
}

fn refresh_selected_rows(state: &mut State) {
    let lang = state.effective_lang();
    for (&field, values) in &state.selected {
        let rows = state.model.fields.entry(ui_field(field)).or_default();
        for value in values {
            let token = selection_token(field, value);
            if let Some(existing) = rows.iter_mut().find(|row| row.value == token) {
                existing.label = label(value, lang);
            } else {
                rows.push(selected_row(token.clone(), value, lang));
                state.values.insert(token, (field, value.clone()));
            }
        }
    }
    for rows in state.model.fields.values_mut() {
        for row in rows {
            if let Some((_, value)) = state.values.get(&row.value) {
                row.label = label(value, lang);
            }
        }
    }
    sync_selection(state);
}

fn toggle_facet(state: &mut State, field: F, value: V) {
    let values = state.selected.entry(field).or_default();
    if let Some(index) = values.iter().position(|item| item == &value) {
        values.remove(index);
        if values.is_empty() {
            state.selected.remove(&field);
        }
    } else {
        values.push(value);
    }
    refresh_selected_rows(state);
}

fn commit_filter(state: &mut State, next: PacketFilterSet) {
    state.last_external = next.clone();
    state.last_combined = next;
}

fn update_topology_filter(
    ctx: &egui::Context,
    generation: u64,
    update: impl FnOnce(&mut State),
) -> PacketFilterSet {
    let shared = shared_state(ctx, generation);
    let mut state = shared.lock().expect("facet pane lock");
    update(&mut state);
    let next = combined(&state);
    commit_filter(&mut state, next.clone());
    ctx.request_repaint();
    next
}

pub(crate) fn toggle_process_filter(
    ctx: &egui::Context,
    generation: u64,
    process_name: &str,
) -> PacketFilterSet {
    update_topology_filter(ctx, generation, |state| {
        if !process_name.trim().is_empty() {
            toggle_facet(state, F::ProcessName, V::Text(process_name.to_owned()));
        }
    })
}

fn is_unattributed_condition(condition: &FilterCondition) -> bool {
    condition.relation == FilterRelation::Is
        && matches!(condition.predicate, FilterPredicate::Application(None))
}

/// Toggle the existing predicate for a missing primary process identity.
pub(crate) fn toggle_unattributed_filter(ctx: &egui::Context, generation: u64) -> PacketFilterSet {
    update_topology_filter(ctx, generation, |state| {
        let mut groups: Vec<_> = state.advanced.groups().collect();
        let mut removed = false;
        for rows in &mut groups {
            if let [row] = rows.as_mut_slice() {
                let before = row.len();
                row.retain(|condition| !is_unattributed_condition(condition));
                removed |= row.len() != before;
            }
        }
        if !removed {
            groups.push(vec![vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Application(None),
            }]]);
        }
        state.advanced = intersect_groups(groups);
    })
}

/// Read the topology toggle for a missing primary process identity.
pub(crate) fn is_unattributed_selected(ctx: &egui::Context, generation: u64) -> bool {
    let shared = shared_state(ctx, generation);
    let state = shared.lock().expect("facet pane lock");
    let selected = state
        .advanced
        .groups()
        .any(|rows| matches!(rows.as_slice(), [row] if row.iter().any(is_unattributed_condition)));
    selected
}

fn host_ip(row: &[FilterCondition]) -> Option<IpAddr> {
    let [FilterCondition {
        relation: FilterRelation::Is,
        predicate:
            FilterPredicate::Address {
                direction: AddressDirection::Either,
                matcher: AddressMatcher::Exact(Address::Ip(ip)),
            },
    }] = row
    else {
        return None;
    };
    Some(*ip)
}

fn host_key(row: &[FilterCondition]) -> Option<String> {
    if let Some(ip) = host_ip(row) { return Some(ip.to_string()); }
    let [FilterCondition { relation: FilterRelation::Is, predicate: FilterPredicate::TextContains(text) }] = row else { return None };
    let TopologyExclusion::Pair(a,b)=TopologyExclusion::read(text)? else { return None };
    Some(format!("{a} ↔ {b}"))
}

fn is_host_group(rows: &[Vec<FilterCondition>]) -> bool {
    !rows.is_empty() && rows.iter().all(|row| host_key(row).is_some())
}

pub(crate) fn topology_address(key:&str)->Option<FilterCondition>{
    Some(match TopologyExclusion::host(key)? {
        TopologyExclusion::Host(ip)=>FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Address {
                direction: AddressDirection::Either,
                matcher: AddressMatcher::Exact(Address::Ip(ip)),
            },
        },
        pair=>pair.selected(),
    })
}

pub(crate) fn toggle_host_filter(
    ctx: &egui::Context,
    generation: u64,
    ip: &str,
) -> PacketFilterSet {
    update_topology_filter(ctx, generation, |state| {
        let Some(condition)=topology_address(ip) else { return };
        let target=std::slice::from_ref(&condition);
        // An either-endpoint address is not expressible as independent source
        // and destination facets, which would intersect rather than union.
        let mut groups: Vec<_> = state.advanced.groups().collect();
        let mut removed = false;
        for rows in groups.iter_mut().filter(|rows| is_host_group(rows)) {
            let before = rows.len();
            rows.retain(|row| row.as_slice()!=target);
            removed |= rows.len() != before;
        }
        if !removed {
            let row = vec![condition];
            if let Some(rows) = groups.iter_mut().find(|rows| is_host_group(rows)) {
                rows.push(row);
            } else {
                groups.push(vec![row]);
            }
        }
        state.advanced = intersect_groups(groups);
    })
}

fn either_port(row: &[FilterCondition]) -> Option<u16> {
    let [FilterCondition {
        relation: FilterRelation::Is,
        predicate:
            FilterPredicate::Port {
                direction: AddressDirection::Either,
                range,
            },
    }] = row
    else {
        return None;
    };
    (range.start() == range.end()).then_some(*range.start())
}

fn is_either_port_group(rows: &[Vec<FilterCondition>]) -> bool {
    !rows.is_empty() && rows.iter().all(|row| either_port(row).is_some())
}

fn port_condition(port: u16, relation: FilterRelation) -> FilterCondition {
    FilterCondition {
        relation,
        predicate: FilterPredicate::Port {
            direction: AddressDirection::Either,
            range: port..=port,
        },
    }
}

pub(crate) fn toggle_port_filter(
    ctx: &egui::Context,
    generation: u64,
    filter: &PacketFilterSet,
    port: u16,
) -> PacketFilterSet {
    update_topology_filter(ctx, generation, |state| {
        sync_external_filter(state, filter);
        let condition = port_condition(port, FilterRelation::Is);
        let target = std::slice::from_ref(&condition);
        let mut groups: Vec<_> = state.advanced.groups().collect();
        let mut removed = false;
        for rows in groups.iter_mut().filter(|rows| is_either_port_group(rows)) {
            let before = rows.len();
            rows.retain(|row| row.as_slice() != target);
            removed |= rows.len() != before;
        }
        if !removed {
            let excluded = port_condition(port, FilterRelation::IsNot);
            for rows in &mut groups {
                if let [row] = rows.as_mut_slice() {
                    row.retain(|c| c != &excluded);
                }
            }
            let row = vec![condition];
            if let Some(rows) = groups.iter_mut().find(|rows| is_either_port_group(rows)) {
                rows.push(row);
            } else {
                groups.push(vec![row]);
            }
        }
        state.advanced = intersect_groups(groups);
    })
}

pub(crate) fn toggle_exclude_port_filter(
    ctx: &egui::Context,
    generation: u64,
    filter: &PacketFilterSet,
    port: u16,
) -> PacketFilterSet {
    update_topology_filter(ctx, generation, |state| {
        sync_external_filter(state, filter);
        let excluded = port_condition(port, FilterRelation::IsNot);
        let mut groups: Vec<_> = state.advanced.groups().collect();
        let mut removed = false;
        for rows in &mut groups {
            if let [row] = rows.as_mut_slice() {
                let before = row.len();
                row.retain(|c| c != &excluded);
                removed |= row.len() != before;
            }
        }
        if !removed {
            let included = port_condition(port, FilterRelation::Is);
            for rows in groups.iter_mut().filter(|rows| is_either_port_group(rows)) {
                rows.retain(|row| row.as_slice() != std::slice::from_ref(&included));
            }
            groups.push(vec![vec![excluded]]);
        }
        state.advanced = intersect_groups(groups);
    })
}

pub(crate) fn selected_ports_in_filter(filter: &PacketFilterSet) -> HashSet<u16> {
    filter
        .groups()
        .flatten()
        .flatten()
        .filter_map(|condition| match (condition.relation, &condition.predicate) {
            (FilterRelation::Is, FilterPredicate::Port { range, .. })
                if range.start() == range.end() =>
            {
                Some(*range.start())
            }
            _ => None,
        })
        .collect()
}

/// Compatibility entry point for tests that encode missing attribution as a key.
#[cfg(test)]
pub(crate) fn toggle_exclude_node_filter(
    ctx: &egui::Context,
    generation: u64,
    is_process: bool,
    key: &str,
) -> PacketFilterSet {
    let target = if is_process {
        ExcludeTopologyTarget::Process((key != UNATTRIBUTED_NODE_KEY).then_some(key))
    } else {
        ExcludeTopologyTarget::Host(key)
    };
    toggle_exclude_topology_target(ctx, generation, target)
}

pub(crate) enum ExcludeTopologyTarget<'a> {
    Process(Option<&'a str>),
    Host(&'a str),
}

/// Toggle an exact node exclusion after syncing the current packet filter.
pub(crate) fn toggle_exclude_topology_target(
    ctx: &egui::Context,
    generation: u64,
    target: ExcludeTopologyTarget<'_>,
) -> PacketFilterSet {
    update_topology_filter(ctx, generation, |state| {
        let node = match target {
            ExcludeTopologyTarget::Process(Some(name)) if name.trim().is_empty() => return,
            ExcludeTopologyTarget::Process(name) => TopologyExclusion::Process(name),
            ExcludeTopologyTarget::Host(key) => {
                let Some(identity)=TopologyExclusion::host(key) else { return };
                identity
            }
        };
        if state
            .advanced
            .topology_exclusions()
            .any(|value| value == node)
        {
            let mut groups: Vec<_> = state.advanced.groups().collect();
            for rows in &mut groups {
                if let [row] = rows.as_mut_slice() {
                    row.retain(|condition| {
                        TopologyExclusion::from_condition(condition) != Some(node)
                    });
                }
            }
            state.advanced = intersect_groups(groups);
        } else {
            let filter = PacketFilterSet::new(FilterMode::All, vec![node.condition()])
                .expect("topology exclusion is valid");
            state.advanced = state.advanced.intersect(&filter);
        }
    })
}

fn intersect_groups(
    groups: impl IntoIterator<Item = Vec<Vec<FilterCondition>>>,
) -> PacketFilterSet {
    groups
        .into_iter()
        .filter_map(|rows| PacketFilterSet::from_rows(rows).ok())
        .fold(PacketFilterSet::default(), |filter, group| {
            filter.intersect(&group)
        })
}

pub(crate) fn toggle_protocol_filter(
    ctx: &egui::Context,
    generation: u64,
    proto: Option<&str>,
) -> PacketFilterSet {
    update_topology_filter(ctx, generation, |state| match proto {
        Some(proto) if !proto.trim().is_empty() => {
            toggle_facet(state, F::Protocol, V::Text(proto.to_owned()));
        }
        Some(_) => {}
        None => {
            state.selected.remove(&F::Protocol);
            let groups = state.advanced.groups().map(|mut rows| {
                for row in &mut rows {
                    row.retain(|condition| {
                        !matches!(
                            condition.predicate,
                            FilterPredicate::Protocol(_)
                                | FilterPredicate::Unknown(UnknownField::Protocol)
                        )
                    });
                }
                rows
            });
            state.advanced = intersect_groups(groups);
            sync_selection(state);
        }
    })
}

/// Read the selections edited by topology controls. Compound advanced
/// expressions remain visible in the filter bar.
pub(crate) fn active_topology_selections(
    ctx: &egui::Context,
    generation: u64,
) -> (HashSet<String>, HashSet<String>, Vec<String>) {
    let shared = shared_state(ctx, generation);
    let state = shared.lock().expect("facet pane lock");
    let text_values = |field| {
        state
            .selected
            .get(&field)
            .into_iter()
            .flatten()
            .filter_map(|value| match value {
                V::Text(text) => Some(text.clone()),
                _ => None,
            })
    };
    let hosts = state
        .advanced
        .groups()
        .filter(|rows| is_host_group(rows))
        .flatten()
        .filter_map(|row| host_key(&row))
        .collect();
    (
        text_values(F::ProcessName).collect(),
        hosts,
        text_values(F::Protocol).collect(),
    )
}

pub(crate) fn active_condition_count(ctx: &egui::Context, generation: u64) -> usize {
    let shared = shared_state(ctx, generation);
    let state = shared.lock().expect("facet pane lock");
    let facets = state.selected.values().map(Vec::len).sum::<usize>();
    facets
        + state
            .advanced
            .groups()
            .flatten()
            .map(|row| row.len())
            .sum::<usize>()
}

fn combined(state: &State) -> PacketFilterSet {
    combined_without(state, None)
}

fn combined_without(state: &State, omitted: Option<F>) -> PacketFilterSet {
    let mut selected = state.selected.clone();
    if let Some(field) = omitted {
        selected.remove(&field);
    }
    let mut result = merge_process_union(&mut selected, &state.advanced);
    for (field, values) in selected {
        let conditions = facet_conditions(field, &values).collect::<Vec<_>>();
        if !conditions.is_empty() {
            if let Ok(group) = PacketFilterSet::new(FilterMode::Any, conditions) {
                result = result.intersect(&group);
            }
        }
    }
    result
}

fn facet_conditions(field: F, values: &[V]) -> impl Iterator<Item = FilterCondition> + '_ {
    values
        .iter()
        .filter_map(move |value| value.predicate(field))
        .map(|predicate| FilterCondition {
            relation: FilterRelation::Is,
            predicate,
        })
}

fn merge_process_union(
    selected: &mut BTreeMap<F, Vec<V>>,
    advanced: &PacketFilterSet,
) -> PacketFilterSet {
    let Some(names) = selected
        .get(&F::ProcessName)
        .filter(|names| !names.is_empty())
    else {
        return advanced.clone();
    };
    let (unattributed, other): (Vec<_>, Vec<_>) = advanced.groups().partition(|rows| {
        matches!(rows.as_slice(), [row] if row.len() == 1 && is_unattributed_condition(&row[0]))
    });
    if unattributed.is_empty() {
        return advanced.clone();
    }
    // FacetJob intersects field selections with advanced rules. Keep both
    // alternatives in the same advanced group and leave the UI selection intact.
    let conditions = facet_conditions(F::ProcessName, names)
        .chain(unattributed.into_iter().flatten().flatten())
        .collect();
    let Ok(group) = PacketFilterSet::new(FilterMode::Any, conditions) else {
        return advanced.clone();
    };
    selected.remove(&F::ProcessName);
    intersect_groups(other).intersect(&group)
}

fn active_fields(state: &State) -> std::collections::HashSet<Field> {
    let mut active = std::collections::HashSet::new();
    for (&field, values) in &state.selected {
        if !values.is_empty() {
            active.insert(ui_field(field));
        }
    }
    add_filter_fields(&mut active, &state.advanced);
    active
}

fn add_filter_fields(active: &mut std::collections::HashSet<Field>, filter: &PacketFilterSet) {
    use crate::source::{
        packet_filter::{AddressKind, FilterPredicate, UnknownField},
        AddressDirection, AddressMatcher,
    };
    for condition in filter.groups().flatten().flatten() {
        match TopologyExclusion::from_condition(&condition) {
            Some(TopologyExclusion::Process(_)) => {
                active.insert(Field::ProcessName);
                continue;
            }
            Some(TopologyExclusion::Host(_) | TopologyExclusion::Pair(..)) => {
                active.extend([Field::SourceAddress, Field::DestinationAddress]);
                continue;
            }
            None => {}
        }
        use FilterPredicate as P;
        match condition.predicate {
            P::Projected(ref group)=>{
                use protocol_analyzer_paged_history::membership::Group;
                match group{
                    Group::Application(_)=>{active.insert(Field::ProcessName);}
                    Group::Protocol(_)=>{active.insert(Field::Protocol);}
                    _=>active.extend([Field::SourceAddress,Field::DestinationAddress])
                }
            }
            P::TransportFlow(_) => {
                active.extend([Field::SourcePort, Field::DestinationPort, Field::Protocol])
            }
            P::Application(_) => active.extend([Field::ProcessName, Field::ProcessId]),
            P::Interface { .. } => {
                active.insert(Field::Interface);
            }
            P::LinkType(_) => {
                active.insert(Field::LinkType);
            }
            P::Truncated(_) => {
                active.insert(Field::Feature);
            }
            P::Protocol(_) | P::Icmpv4(_) => {
                active.insert(Field::Protocol);
            }
            P::Address { direction, matcher } => {
                let is_mac = matches!(matcher, AddressMatcher::Exact(source::Address::Mac(_)));
                match (direction, is_mac) {
                    (AddressDirection::Source, false) => active.insert(Field::SourceAddress),
                    (AddressDirection::Destination, false) => {
                        active.insert(Field::DestinationAddress)
                    }
                    (AddressDirection::Source, true) => active.insert(Field::SourceMac),
                    (AddressDirection::Destination, true) => active.insert(Field::DestinationMac),
                    (AddressDirection::Either, false) => {
                        active.extend([Field::SourceAddress, Field::DestinationAddress]);
                        true
                    }
                    (AddressDirection::Either, true) => {
                        active.extend([Field::SourceMac, Field::DestinationMac]);
                        true
                    }
                };
            }
            P::Port { direction, .. } => match direction {
                AddressDirection::Source => {
                    active.insert(Field::SourcePort);
                }
                AddressDirection::Destination => {
                    active.insert(Field::DestinationPort);
                }
                AddressDirection::Either => {
                    active.extend([Field::SourcePort, Field::DestinationPort]);
                }
            },
            P::CapturedLength(_) => {
                active.insert(Field::Length);
            }
            P::ProcessName(_) => {
                active.insert(Field::ProcessName);
            }
            P::ProcessId(_) => {
                active.insert(Field::ProcessId);
            }
            P::Direction(_) => {
                active.insert(Field::Direction);
            }
            P::TextContains(_) => {}
            P::Unknown(field) => match field {
                UnknownField::Protocol | UnknownField::Icmpv4 => {
                    active.insert(Field::Protocol);
                }
                UnknownField::Address { direction, kind } => match (direction, kind) {
                    (AddressDirection::Source, AddressKind::Ip) => {
                        active.insert(Field::SourceAddress);
                    }
                    (AddressDirection::Destination, AddressKind::Ip) => {
                        active.insert(Field::DestinationAddress);
                    }
                    (AddressDirection::Source, AddressKind::Mac) => {
                        active.insert(Field::SourceMac);
                    }
                    (AddressDirection::Destination, AddressKind::Mac) => {
                        active.insert(Field::DestinationMac);
                    }
                    (AddressDirection::Either, AddressKind::Ip) => {
                        active.extend([Field::SourceAddress, Field::DestinationAddress]);
                    }
                    (AddressDirection::Either, AddressKind::Mac) => {
                        active.extend([Field::SourceMac, Field::DestinationMac]);
                    }
                },
                UnknownField::Port(direction) => match direction {
                    AddressDirection::Source => {
                        active.insert(Field::SourcePort);
                    }
                    AddressDirection::Destination => {
                        active.insert(Field::DestinationPort);
                    }
                    AddressDirection::Either => {
                        active.extend([Field::SourcePort, Field::DestinationPort]);
                    }
                },
                UnknownField::ProcessName => {
                    active.insert(Field::ProcessName);
                }
                UnknownField::ProcessId => {
                    active.insert(Field::ProcessId);
                }
                UnknownField::Direction => {
                    active.insert(Field::Direction);
                }
            },
        }
    }
}

#[derive(Default)]
pub(crate) struct Outcome {
    pub filter: Option<PacketFilterSet>,
    pub add_track: bool,
    pub packets: bool,
    pub track_filter: Option<PacketFilterSet>,
}

fn install_snapshot(state: &mut State, snapshot: FacetSnapshot) {
    let lang = state.effective_lang();
    let preserve_order = state.ui.interacting_options;
    let prior_order: HashMap<Field, Vec<String>> = state
        .model
        .fields
        .iter()
        .map(|(field, rows)| (*field, rows.iter().map(|row| row.value.clone()).collect()))
        .collect();
    let mut model = Model {
        matching_frames: snapshot.total_frames,
        ..Model::default()
    };
    let mut values = HashMap::new();
    for (field, rows) in snapshot.rows {
        for row in rows {
            let token = selection_token(field, &row.value);
            let selected = state
                .selected
                .get(&field)
                .is_some_and(|items| items.contains(&row.value));
            values.insert(token.clone(), (field, row.value.clone()));
            model
                .fields
                .entry(ui_field(field))
                .or_default()
                .push(OptionRow {
                    value: token,
                    label: label(&row.value, lang),
                    base_bytes: row.count.captured_bytes,
                    matching_frames: row.count.conditional_frames,
                    selected,
                    stale_counts: false,
                });
        }
    }
    // Keep the previous candidate set through active pointer/keyboard use so
    // rows do not collapse under the user. Missing counts remain visibly unknown.
    for (field, old_rows) in &state.model.fields {
        for old in old_rows {
            if values.contains_key(&old.value) {
                continue;
            }
            let Some((source_field, value)) = state.values.get(&old.value) else {
                continue;
            };
            let selected = state
                .selected
                .get(source_field)
                .is_some_and(|selected| selected.contains(value));
            if !preserve_order && !selected {
                continue;
            }
            let mut retained = old.clone();
            retained.selected = selected;
            retained.stale_counts = true;
            values.insert(old.value.clone(), (*source_field, value.clone()));
            model.fields.entry(*field).or_default().push(retained);
        }
    }
    for rows in model.fields.values_mut() {
        rank_rows(rows);
    }
    if preserve_order {
        for (field, rows) in &mut model.fields {
            if let Some(previous) = prior_order.get(field) {
                retain_order(rows, previous);
            }
        }
    }
    state.partial = !snapshot.partial_fields.is_empty();
    state.missing_lengths = snapshot.missing_length_frames;
    state.model = model;
    state.values = values;
    state.rank_pending = preserve_order;
}
fn compare_rank(a: &OptionRow, b: &OptionRow) -> std::cmp::Ordering {
    a.stale_counts
        .cmp(&b.stale_counts)
        .then((b.matching_frames > 0).cmp(&(a.matching_frames > 0)))
        .then(b.matching_frames.cmp(&a.matching_frames))
        .then(b.base_bytes.cmp(&a.base_bytes))
        .then(a.label.cmp(&b.label))
        .then(a.value.cmp(&b.value))
}
fn rank_rows(rows: &mut [OptionRow]) {
    rows.sort_by(compare_rank);
}
fn retain_order(rows: &mut [OptionRow], previous: &[String]) {
    let positions: HashMap<&str, usize> = previous
        .iter()
        .enumerate()
        .map(|(index, value)| (value.as_str(), index))
        .collect();
    rows.sort_by(|a, b| {
        let a_pos = positions.get(a.value.as_str()).copied();
        let b_pos = positions.get(b.value.as_str()).copied();
        match (a_pos, b_pos) {
            (Some(a), Some(b)) => a.cmp(&b),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => compare_rank(a, b),
        }
    });
}
fn release_rank(state: &mut State) {
    for rows in state.model.fields.values_mut() {
        rows.retain(|row| !row.stale_counts || row.selected);
        rank_rows(rows);
    }
    state.rank_pending = false;
}
fn sync_selection(state: &mut State) {
    for rows in state.model.fields.values_mut() {
        for row in rows {
            row.selected = state.values.get(&row.value).is_some_and(|(field, value)| {
                state
                    .selected
                    .get(field)
                    .is_some_and(|values| values.contains(value))
            });
        }
    }
}

/// Draw the compact panel and advance counts while it is visible in any result view.
#[allow(clippy::too_many_arguments)]
pub(crate) fn show_compact_panel(
    ui: &mut egui::Ui,
    generation: u64,
    session: &source::Session,
    base: FrameQuery,
    range: (f64, f64),
    current: &PacketFilterSet,
    replay: Option<(f64, Option<(f64, usize)>)>,
    track_filter: Option<&PacketFilterSet>,
    defer_work: bool,
) -> Outcome {
    show_replay_panel(
        ui,
        generation,
        session,
        base,
        range,
        current,
        replay,
        track_filter,
        defer_work,
    )
}

#[allow(clippy::too_many_arguments)]
fn show_replay_panel(
    ui: &mut egui::Ui,
    generation: u64,
    session: &source::Session,
    mut base: FrameQuery,
    range: (f64, f64),
    current: &PacketFilterSet,
    replay: Option<(f64, Option<(f64, usize)>)>,
    track_filter: Option<&PacketFilterSet>,
    defer_work: bool,
) -> Outcome {
    let shared = shared_state(ui.ctx(), generation);
    let mut state = shared.lock().expect("facet pane lock");
    sync_external_filter(&mut state, current);
    // Custom/active track membership is already in the scope index; the right
    // pane's advanced predicate must not change the base-byte ranking.
    base.filter = PacketFilterSet::default();
    let mut selected = state.selected.clone();
    let advanced = merge_process_union(&mut selected, &state.advanced);
    let request = Request {
        query: base,
        range,
        revision: session.data_revision(),
        selected,
        advanced,
        replay,
        lang: crate::i18n::current(ui.ctx()),
    };
    step_facets(ui.ctx(), &mut state, session, request, defer_work);
    render_panel(ui, &mut state, track_filter)
}

fn step_facets(
    ctx: &egui::Context,
    state: &mut State,
    session: &source::Session,
    request: Request,
    defer_work: bool,
) {
    use std::time::{Duration, Instant};
    if state.lang != Some(request.lang) {
        state.lang = Some(request.lang);
        refresh_selected_rows(state);
    }
    if let source::session_worker::PageScope::Custom(id) = request.query.scope {
        // Recording length alone cannot tell whether a new or edited rule
        // has been indexed. Never commit an empty table for an absent series.
        let revision = session.custom_track_revision(request.query.section, id);
        if revision != Some(request.revision) {
            if revision.is_none() {
                invalidate_membership(state);
            }
            let has_snapshot = state.model.has_snapshot;
            state.model.pending = visible_pending(state, true, has_snapshot);
            if !defer_work {
                crate::theme::request_paced_repaint(ctx, 16);
            }
            return;
        }
    }
    if state
        .running
        .as_ref()
        .is_some_and(|running| !running.same_conditions(&request))
    {
        state.job = None;
        state.running = None;
        state.last_started = None;
    }
    let mut current_published = state
        .published
        .as_mut()
        .is_some_and(|published| published.is_current(&request, session));
    if !defer_work && state.job.is_none() && !current_published {
        let elapsed = state.last_started.map_or(Duration::MAX, |t| t.elapsed());
        if elapsed >= Duration::from_millis(300) {
            match FacetJob::new_with_advanced(
                session,
                request.query.clone(),
                request.range.0,
                request.range.1,
                request.selected.clone(),
                request.advanced.clone(),
            ) {
                Ok(job) => {
                    state.job = Some(job.with_replay(request.replay));
                    state.running = Some(request.clone());
                    state.last_started = Some(Instant::now());
                }
                Err(_) => {
                    state.last_started = Some(Instant::now());
                }
            }
        }
    }
    if !defer_work {
        if state
            .job
            .as_mut()
            .is_some_and(|job| !job.step_for(session, Duration::from_millis(2)))
        {
            state.job = None;
            state.running = None;
            state.last_started = None;
        }
    }
    if state.job.as_ref().is_some_and(FacetJob::is_done) {
        if let Some(snapshot) = state.job.take().and_then(FacetJob::finish) {
            let mut completed = state.running.take().expect("a facet job has a request");
            completed.revision = snapshot.revision;
            let mut published = Published {
                request: completed,
                dirty: false,
            };
            current_published = published.is_current(&request, session);
            install_snapshot(state, snapshot);
            state.published = Some(published);
            // Leave a quiet interval even when a large scan outlasted its
            // initial throttle, so live capture cannot trigger back-to-back scans.
            state.last_started = Some(Instant::now());
        }
    }
    let pending = !current_published;
    let has_snapshot = state.published.is_some();
    let show_pending = visible_pending(state, pending, has_snapshot);
    if pending && !defer_work {
        if state.job.is_some() {
            crate::theme::request_paced_repaint(ctx, 16);
        } else {
            let delay = Duration::from_millis(300)
                .saturating_sub(
                    state
                        .last_started
                        .map_or(Duration::MAX, |time| time.elapsed()),
                )
                .max(Duration::from_millis(16));
            crate::theme::request_paced_repaint(ctx, delay.as_millis() as u64);
        }
    }
    state.model.pending = show_pending;
    state.model.has_snapshot = has_snapshot;
    state.model.partial = state.partial;
    state.model.missing_lengths = state.missing_lengths;
}

fn render_panel(
    ui: &mut egui::Ui,
    state: &mut State,
    track_filter: Option<&PacketFilterSet>,
) -> Outcome {
    state.model.active_fields = active_fields(state);
    if let Some(track_filter) = track_filter {
        add_filter_fields(&mut state.model.active_fields, track_filter);
    }
    state.model.track_filter = track_filter.cloned();
    state.model.advanced_read_only = !crate::packet_filter_ui::can_edit(&state.advanced);
    state.model.advanced = state.advanced.clone();
    let actions = {
        let State {
            ui: pane, model, ..
        } = &mut *state;
        visual_filter::show_compact(ui, pane, model)
    };
    if state.rank_pending && !state.ui.interacting_options {
        release_rank(state);
    }
    apply_visual_filter_actions(ui, state, actions)
}

/// Import the current packet filter and apply edits from the shared chip row.
#[cfg(test)]
pub(crate) fn show_inline_chips(
    ui: &mut egui::Ui,
    generation: u64,
    current: &PacketFilterSet,
) -> Outcome {
    let shared = shared_state(ui.ctx(), generation);
    let mut state = shared.lock().expect("facet pane lock");
    sync_external_filter(&mut state, current);
    let actions = visual_filter::show_inline_active_chips(ui, &inline_model(&state));
    apply_visual_filter_actions(ui, &mut state, actions)
}

pub(super) use visual_filter::BannerConfig as ActiveBannerConfig;

pub(crate) struct ActiveBannerOutcome {
    pub filter_outcome: Outcome,
    pub jump_to_packets: bool,
    pub clear_track_scope: bool,
    pub clear_quick_search: bool,
    pub exclude_selection: bool,
}

#[cfg(test)]
pub(crate) fn show_active_filter_banner<'host>(
    ui: &mut egui::Ui,
    generation: u64,
    current: &PacketFilterSet,
    matched_frames: Option<usize>,
    total_frames: Option<usize>,
    show_jump_to_packets: bool,
    resolve_host: &dyn Fn(&str) -> Option<&'host str>,
) -> ActiveBannerOutcome {
    show_active_filter_banner_with_options(
        ui,
        generation,
        current,
        ActiveBannerConfig {
            matched: matched_frames,
            total: total_frames,
            on_topology: show_jump_to_packets,
            track_scope_label: None,
            quick_search: None,
            exclude_disabled_reason: None,
        },
        resolve_host,
    )
}

pub(super) fn show_active_filter_banner_with_options<'host>(
    ui: &mut egui::Ui,
    generation: u64,
    current: &PacketFilterSet,
    mut config: ActiveBannerConfig<'_>,
    resolve_host: &dyn Fn(&str) -> Option<&'host str>,
) -> ActiveBannerOutcome {
    config.track_scope_label = config.track_scope_label.filter(|label| !label.is_empty());
    config.quick_search = config.quick_search.map(str::trim).filter(|s| !s.is_empty());
    let shared = shared_state(ui.ctx(), generation);
    let mut state = shared.lock().expect("facet pane lock");
    sync_external_filter(&mut state, current);
    if config.track_scope_label.is_none()
        && config.quick_search.is_none()
        && current.is_empty()
        && state.selected.is_empty()
        && state.advanced.is_empty()
    {
        return ActiveBannerOutcome {
            filter_outcome: Outcome {
                packets: state.packets,
                ..Outcome::default()
            },
            jump_to_packets: false,
            clear_track_scope: false,
            clear_quick_search: false,
            exclude_selection: false,
        };
    }
    let banner = visual_filter::show_filter_banner(
        ui,
        &inline_model(&state),
        &config,
        resolve_host,
    );
    ActiveBannerOutcome {
        filter_outcome: apply_visual_filter_actions(ui, &mut state, banner.actions),
        jump_to_packets: banner.jump_to_packets,
        clear_track_scope: banner.clear_track_scope,
        clear_quick_search: banner.clear_quick_search,
        exclude_selection: banner.exclude_selection,
    }
}

fn inline_model(state: &State) -> Model {
    let lang = state.effective_lang();
    let mut model = Model {
        advanced: state.advanced.clone(),
        ..Model::default()
    };
    for (&field, values) in &state.selected {
        let rows = model.fields.entry(ui_field(field)).or_default();
        rows.extend(
            values
                .iter()
                .map(|value| selected_row(selection_token(field, value), value, lang)),
        );
    }
    model
}

fn remove_opposite_condition(state: &mut State, condition: &FilterCondition) {
    let opposite = FilterCondition {
        relation: match condition.relation {
            FilterRelation::Is => FilterRelation::IsNot,
            FilterRelation::IsNot => FilterRelation::Is,
        },
        predicate: condition.predicate.clone(),
    };
    if opposite.relation == FilterRelation::Is {
        if let Some((field, value)) = predicate_to_facet(&opposite.predicate) {
            if state.selected.get(&field).is_some_and(|v| v.contains(&value)) {
                toggle_facet(state, field, value);
            }
        }
    }
    let mut groups: Vec<_> = state.advanced.groups().collect();
    let mut changed = false;
    for rows in &mut groups {
        if rows.len() == 1 {
            let before = rows[0].len();
            rows[0].retain(|c| c != &opposite);
            changed |= rows[0].len() != before;
        } else {
            let before = rows.len();
            rows.retain(|row| row.as_slice() != std::slice::from_ref(&opposite));
            changed |= rows.len() != before;
        }
    }
    if changed {
        state.advanced = intersect_groups(groups);
    }
}

/// An inline choice is idempotent. Do not turn a second positive value
/// into an impossible intersection or let a duplicate undo a selection.
fn append_condition(state: &mut State, condition: FilterCondition) {
    remove_opposite_condition(state, &condition);
    if condition.relation == FilterRelation::Is {
        if let Some((field, value)) = predicate_to_facet(&condition.predicate) {
            if !state.selected.get(&field).is_some_and(|v| v.contains(&value)) {
                toggle_facet(state, field, value);
            }
            return;
        }
    }
    let mut groups: Vec<_> = state.advanced.groups().collect();
    if groups.iter().any(|rows| {
        rows.iter().any(|row| row.as_slice() == std::slice::from_ref(&condition))
    }) {
        return;
    }
    // A two-ended address is a single condition. Splitting it into source
    // and destination checks would require a packet to match both ends.
    // Keep exclusions and hand-written compound expressions independent.
    let same_projected_axis = |a: &protocol_analyzer_paged_history::membership::Group,
                               b: &protocol_analyzer_paged_history::membership::Group| {
        use protocol_analyzer_paged_history::membership::Group;
        matches!(
            (a, b),
            (
                Group::Application(_) | Group::First(_) | Group::MissingFirst,
                Group::Application(_) | Group::First(_) | Group::MissingFirst
            ) | (
                Group::Second(_) | Group::Pair(..) | Group::MissingSecond,
                Group::Second(_) | Group::Pair(..) | Group::MissingSecond
            ) | (Group::Protocol(_), Group::Protocol(_))
        )
    };
    let sibling = |other: &FilterCondition| {
        use crate::source::packet_filter::FilterPredicate as P;
        condition.relation == FilterRelation::Is
            && other.relation == FilterRelation::Is
            && matches!(
                (&condition.predicate, &other.predicate),
                (P::Address { direction: a, .. }, P::Address { direction: b, .. })
                | (P::Port { direction: a, .. }, P::Port { direction: b, .. }) if a == b
            )
            || (condition.relation == FilterRelation::Is
                && other.relation == FilterRelation::Is
                && matches!(
                    (&condition.predicate, &other.predicate),
                    (P::Projected(a), P::Projected(b)) if same_projected_axis(a, b)
                ))
    };
    if let Some(rows) = groups.iter_mut().find(|rows| !rows.is_empty() &&
        rows.iter().all(|row| row.len() == 1 && sibling(&row[0]))) {
        rows.push(vec![condition]);
        state.advanced = intersect_groups(groups);
    } else {
        let term = PacketFilterSet::new(FilterMode::All, vec![condition]).expect("one validated filter");
        state.advanced = state.advanced.intersect(&term);
    }
}

fn flip_condition(condition: FilterCondition) -> FilterCondition {
    if let Some(excl) = TopologyExclusion::from_condition(&condition) {
        return match excl {
            TopologyExclusion::Process(Some(name)) => FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::ProcessName(name.to_owned()),
            },
            TopologyExclusion::Process(None) => FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Application(None),
            },
            TopologyExclusion::Host(ip) => FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Address {
                    direction: AddressDirection::Either,
                    matcher: AddressMatcher::Exact(Address::Ip(ip)),
                },
            },
            pair @ TopologyExclusion::Pair(..) => pair.selected(),
        };
    }
    FilterCondition {
        relation: match condition.relation {
            FilterRelation::Is => FilterRelation::IsNot,
            FilterRelation::IsNot => FilterRelation::Is,
        },
        predicate: condition.predicate,
    }
}

fn flip_chip(state: &mut State, key: ChipKey) {
    match key {
        ChipKey::Facet(_, token) => {
            let found = state.values.get(&token).cloned().or_else(|| {
                state.selected.iter().find_map(|(&field, values)| {
                    values
                        .iter()
                        .find(|value| selection_token(field, value) == token)
                        .map(|value| (field, value.clone()))
                })
            });
            let Some((field, value)) = found else {
                return;
            };
            let Some(predicate) = value.predicate(field) else {
                return;
            };
            if let Some(values) = state.selected.get_mut(&field) {
                values.retain(|item| item != &value);
                if values.is_empty() {
                    state.selected.remove(&field);
                }
            }
            sync_selection(state);
            append_condition(
                state,
                FilterCondition {
                    relation: FilterRelation::IsNot,
                    predicate,
                },
            );
        }
        ChipKey::Advanced(group, index) => {
            let mut groups: Vec<_> = state.advanced.groups().collect();
            let removed = groups.get_mut(group).and_then(|rows| {
                if rows.len() == 1 && index < rows[0].len() {
                    Some(rows[0].remove(index))
                } else if rows.iter().all(|row| row.len() == 1) && index < rows.len() {
                    rows.remove(index).pop()
                } else {
                    None
                }
            });
            let Some(condition) = removed else {
                return;
            };
            state.advanced = intersect_groups(groups);
            append_condition(state, flip_condition(condition));
        }
    }
}

fn apply_visual_filter_actions(
    ui: &mut egui::Ui,
    state: &mut State,
    actions: Vec<Action>,
) -> Outcome {
    let mut add_track = false;
    let mut updated_track_filter = None;
    let mut advanced_anchor = None;
    for action in actions {
        match action {
            Action::Toggle(_, token) => {
                if let Some((field, value)) = state.values.get(&token).cloned() {
                    toggle_facet(state, field, value);
                }
            }
            Action::AddCondition(condition) => append_condition(state, condition),
            Action::FlipChip(key) => flip_chip(state, key),
            Action::ClearFacets => {
                state.selected.clear();
                sync_selection(state);
            }
            Action::RemoveAdvanced(group, index) => {
                let mut groups: Vec<_> = state.advanced.groups().collect();
                if let Some(rows) = groups.get_mut(group) {
                    match index {
                        Some(index) if rows.len() == 1 && index < rows[0].len() => {
                            rows[0].remove(index);
                        }
                        Some(index) if index < rows.len() => {
                            rows.remove(index);
                        }
                        None => rows.clear(),
                        _ => {}
                    }
                }
                state.advanced = intersect_groups(groups);
            }
            Action::ClearAll => {
                state.selected.clear();
                state.advanced = PacketFilterSet::default();
                sync_selection(state);
            }
            Action::AddTrack => add_track = true,
            Action::TrackFilterChanged(filter) => updated_track_filter = Some(filter),
            Action::EditAdvanced(anchor, open) => advanced_anchor = Some((anchor, open)),
        }
    }
    if let Some((anchor, open)) = advanced_anchor {
        if let Some(advanced) =
            crate::packet_filter_ui::show_anchored(ui, &state.advanced, anchor, open)
        {
            state.advanced = advanced;
        }
    }
    let next = combined(state);
    let filter = if next != state.last_combined {
        commit_filter(state, next.clone());
        Some(next)
    } else {
        None
    };
    Outcome {
        filter,
        add_track,
        packets: state.packets,
        track_filter: updated_track_filter,
    }
}
#[derive(Clone, Copy)]
pub(crate) struct LocalPagedFacets<'a> {
    pub matching_frames: Option<u64>,
    pub count_pending: bool,
    pub protocol_facets: Option<&'a [(String, u64, u64)]>,
    pub facets_pending: bool,
    pub analytics: Option<&'a crate::remote::range_view::PagedAnalytics>,
    pub analytics_pending: bool,
    pub filter_error: Option<&'a str>,
}

/// Returns true when the active tab in the indexed filter drawer displays
/// candidate lists sourced from `PagedAnalytics` (Addresses, Processes, Ports).
pub(crate) fn local_paged_needs_analytics(ctx: &egui::Context, generation: u64) -> bool {
    let shared = shared_state(ctx, generation);
    let state = shared.lock().expect("facet pane lock");
    state.ui.indexed_needs_analytics()
}

/// Filter applied when computing SQLite protocol facets: includes advanced
/// filters and any non-protocol facet selections, excluding `Field::Protocol`
/// itself so sibling protocol counts remain visible for multi-select.
pub(super) fn protocol_facet_base_filter(
    ctx: &egui::Context,
    generation: u64,
    current: &PacketFilterSet,
) -> PacketFilterSet {
    let shared = shared_state(ctx, generation);
    let mut state = shared.lock().expect("facet pane lock");
    sync_external_filter(&mut state, current);
    combined_without(&state, Some(F::Protocol))
}

/// Render the compact visual filter workbench in local SQLite paged mode using
/// real SQLite `count_matching` and `protocol_facets` — never touching the
/// 0-frame in-memory `Session`.
pub(crate) fn show_compact_local_paged(
    ui: &mut egui::Ui,
    generation: u64,
    current: &PacketFilterSet,
    paged: LocalPagedFacets<'_>,
    track_filter: Option<&PacketFilterSet>,
) -> Outcome {
    show_local_paged_panel(ui, generation, current, paged, track_filter)
}

fn show_local_paged_panel(
    ui: &mut egui::Ui,
    generation: u64,
    current: &PacketFilterSet,
    paged: LocalPagedFacets<'_>,
    track_filter: Option<&PacketFilterSet>,
) -> Outcome {
    let shared = shared_state(ui.ctx(), generation);
    let mut state = shared.lock().expect("facet pane lock");
    state.ui.ensure_protocol_page_default();
    sync_external_filter(&mut state, current);
    state.job = None;
    state.running = None;
    state.published = None;

    let hovering_panel = ui
        .input(|i| i.pointer.hover_pos())
        .is_some_and(|pos| ui.max_rect().contains(pos))
        || (state.ui.interacting_options && ui.ctx().memory(|m| m.any_popup_open()));
    let had_snapshot = state.model.has_snapshot && paged.filter_error.is_none();
    let has_snapshot = paged.matching_frames.is_some() || had_snapshot;
    let raw_pending = paged.count_pending || paged.facets_pending;
    let show_pending = visible_pending(&mut state, raw_pending, has_snapshot);
    if raw_pending && has_snapshot && !show_pending {
        if let Some(since) = state.pending_since {
            if let Some(remaining) = PENDING_INDICATOR_DELAY.checked_sub(since.elapsed()) {
                crate::theme::request_paced_repaint(
                    ui.ctx(),
                    (remaining.as_millis() as u64).max(16),
                );
            }
        }
    }

    let fingerprint = LocalPagedFingerprint {
        generation,
        matching_frames: paged.matching_frames,
        facets_fp: facets_fingerprint(paged.protocol_facets),
        analytics_present: paged.analytics.is_some(),
        analytics_pending: paged.analytics_pending,
        filter_error_fp: str_fingerprint(paged.filter_error),
        hovering_panel,
        selected_fp: selected_fingerprint(&state.selected),
        lang: crate::i18n::current(ui.ctx()),
    };
    let analytics_matches = match paged.analytics {
        Some(incoming) => state.model.paged_analytics.as_ref() == Some(incoming),
        None => {
            if paged.analytics_pending && paged.filter_error.is_none() {
                true
            } else {
                state.model.paged_analytics.is_none()
            }
        }
    };
    if state.model.indexed && state.local_paged_fp == Some(fingerprint) && analytics_matches {
        state.model.pending = show_pending;
        state.model.has_snapshot = has_snapshot;
        state.model.paged_analytics_pending =
            paged.analytics_pending && paged.filter_error.is_none();
    } else {
        let prior_matching_frames = state.model.matching_frames;
        let prior_proto_rows = state
            .model
            .fields
            .remove(&Field::Protocol)
            .unwrap_or_default();
        let prior_order: Vec<String> = if hovering_panel {
            prior_proto_rows
                .iter()
                .map(|row| row.value.clone())
                .collect()
        } else {
            Vec::new()
        };
        let prior_values = std::mem::take(&mut state.values);
        let paged_analytics = if analytics_matches {
            state.model.paged_analytics.take()
        } else {
            paged.analytics.cloned()
        };
        let mut model = Model {
            matching_frames: paged.matching_frames.unwrap_or_else(|| {
                if had_snapshot {
                    prior_matching_frames
                } else {
                    0
                }
            }),
            pending: show_pending,
            has_snapshot,
            partial: false,
            missing_lengths: 0,
            indexed: true,
            paged_analytics,
            paged_analytics_pending: paged.analytics_pending && paged.filter_error.is_none(),
            ..Model::default()
        };
        let mut values = HashMap::new();
        let mut proto_rows = Vec::new();
        if let Some(facets) = paged.protocol_facets {
            for (protocol, frames, bytes) in facets {
                let value = V::Text(protocol.clone());
                let token = selection_token(F::Protocol, &value);
                values.insert(token.clone(), (F::Protocol, value));
                proto_rows.push(OptionRow {
                    value: token,
                    label: protocol.clone(),
                    base_bytes: *bytes,
                    matching_frames: *frames,
                    selected: false,
                    stale_counts: false,
                });
            }
            if hovering_panel {
                for mut old in prior_proto_rows {
                    if values.contains_key(&old.value) {
                        continue;
                    }
                    let Some((field, value)) = prior_values.get(&old.value) else {
                        continue;
                    };
                    old.stale_counts = true;
                    values.insert(old.value.clone(), (*field, value.clone()));
                    proto_rows.push(old);
                }
            }
        } else if paged.filter_error.is_none() && !prior_proto_rows.is_empty() {
            for old in prior_proto_rows {
                if let Some((field, value)) = prior_values.get(&old.value) {
                    values.insert(old.value.clone(), (*field, value.clone()));
                }
                proto_rows.push(old);
            }
        }
        if !proto_rows.is_empty() {
            model.fields.insert(Field::Protocol, proto_rows);
        }
        state.model = model;
        state.values = values;
        refresh_selected_rows(&mut state);
        if let Some(rows) = state.model.fields.get_mut(&Field::Protocol) {
            if paged.protocol_facets.is_some() {
                for row in rows.iter_mut() {
                    if row.selected || !hovering_panel {
                        row.stale_counts = false;
                    }
                }
            }
            rank_rows(rows);
            if hovering_panel && !prior_order.is_empty() {
                retain_order(rows, &prior_order);
            }
        }
        state.rank_pending = hovering_panel;
        state.local_paged_fp = Some(fingerprint);
        #[cfg(test)]
        {
            state.local_paged_rebuilds = state.local_paged_rebuilds.saturating_add(1);
        }
    }

    if let Some(error) = paged.filter_error {
        crate::theme::show_ui_issue(
            ui,
            "paged-facet-query",
            &crate::theme::UiIssue {
                title: crate::i18n::tr(
                    ui.ctx(),
                    "Unable to query current paged range",
                    "无法查询当前分页范围",
                )
                .into(),
                guidance: Some(
                    crate::i18n::tr(
                        ui.ctx(),
                        "If a filter condition is not supported in paged mode, adjust the filter and try again.",
                        "如果筛选条件不受分页模式支持，请调整筛选后重试。",
                    )
                    .into(),
                ),
                technical_detail: Some(error.to_owned()),
            },
            None,
        );
        ui.add_space(4.0);
    }

    render_panel(ui, &mut state, track_filter)
}

pub(super) fn set_packets(ctx: &egui::Context, generation: u64, packets: bool) {
    shared_state(ctx, generation)
        .lock()
        .expect("facet pane lock")
        .packets = packets;
}
pub(super) fn packets(ctx: &egui::Context, generation: u64) -> bool {
    shared_state(ctx, generation)
        .lock()
        .expect("facet pane lock")
        .packets
}

/// Invalidate cached membership after a current custom track changes in place.
/// Preserve the visible rows and selections until a replacement is published.
pub(super) fn invalidate(ctx: &egui::Context, generation: u64) {
    let shared = shared_state(ctx, generation);
    let mut state = shared.lock().expect("facet pane lock");
    invalidate_membership(&mut state);
    ctx.request_repaint();
}

fn invalidate_membership(state: &mut State) {
    if state.model.has_snapshot {
        for row in state.model.fields.values_mut().flatten() {
            row.stale_counts = true;
        }
    }
    state.published = None;
    state.running = None;
    state.job = None;
    state.last_started = None;
    state.pending_since = Some(std::time::Instant::now());
    state.model.has_snapshot = false;
    state.model.pending = true;
    state.local_paged_fp = None;
}

#[cfg(test)]
#[path = "workbench_controls_tests.rs"]
mod controls_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::{packet_filter::FilterPredicate, Address};

    fn option(value: &str, frames: u64, bytes: u64, selected: bool) -> OptionRow {
        OptionRow {
            value: value.into(),
            label: value.into(),
            base_bytes: bytes,
            matching_frames: frames,
            selected,
            stale_counts: false,
        }
    }

    #[test]
    fn process_toggle_and_checkbox_use_the_same_selection() {
        let ctx = egui::Context::default();
        let filter = toggle_process_filter(&ctx, 2, "tailscaled");
        assert_eq!(
            filter.conditions()[0].predicate,
            FilterPredicate::ProcessName("tailscaled".into())
        );
        sync_packet_filter(&ctx, 2, &filter);
        assert_eq!(
            active_topology_selections(&ctx, 2).0,
            HashSet::from(["tailscaled".into()])
        );
        assert_eq!(active_condition_count(&ctx, 2), 1);
        let shared = shared_state(&ctx, 2);
        {
            let mut state = shared.lock().unwrap();
            assert!(state.model.fields[&Field::ProcessName][0].selected);
            toggle_facet(&mut state, F::ProcessName, V::Text("tailscaled".into()));
            assert!(!state.model.fields[&Field::ProcessName][0].selected);
        }
        assert!(active_topology_selections(&ctx, 2).0.is_empty());
        toggle_process_filter(&ctx, 2, "tailscaled");
        assert!(toggle_process_filter(&ctx, 2, "tailscaled").is_empty());
    }

    fn process_attribution_session() -> source::Session {
        process_attribution_session_with_name("verge-mihomo")
    }

    fn process_attribution_session_with_name(name: &str) -> source::Session {
        use protocol_analyzer_core::{
            pktap::{ProcessAttribution, ProcessIdentity},
            Observation, ObservedFrame, SourceMetadata,
        };

        let data = source::sample().raw(0).unwrap();
        let frame = |tick, attribution| ObservedFrame {
            observation: Observation {
                timestamp_ticks: Some(tick),
                ticks_per_second: Some(1),
                timestamp_offset_seconds: Some(0),
                interface_id: 0,
                section: 0,
                linktype: 1,
                original_len: data.len() as u32,
                data: data.clone(),
            },
            attribution,
            direction: None,
        };
        let identity = |name| ProcessIdentity {
            name,
            pid: Some(42),
        };
        let mut session = source::Session::new_live(SourceMetadata {
            backend: "unattributed filter test".into(),
            interface: None,
            clock: None,
        })
        .unwrap();
        session
            .append_live_evidenced(vec![
                frame(100, None),
                frame(
                    101,
                    Some(ProcessAttribution {
                        process: Some(identity(Some(name.into()))),
                        effective_process: None,
                    }),
                ),
                frame(
                    102,
                    Some(ProcessAttribution {
                        process: Some(identity(None)),
                        effective_process: None,
                    }),
                ),
                frame(
                    103,
                    Some(ProcessAttribution {
                        process: None,
                        effective_process: Some(identity(Some("helper".into()))),
                    }),
                ),
            ])
            .unwrap();
        session
    }

    #[test]
    fn facets_wait_for_the_selected_track_instead_of_caching_a_false_zero() {
        use source::session_worker::{PageScope, ProtocolQuery};
        use std::time::{Duration, Instant};

        let mut session = process_attribution_session();
        let ctx = egui::Context::default();
        let mut state = State::default();
        let request = Request {
            query: FrameQuery {
                section: 0,
                scope: PageScope::Custom(73),
                protocol: ProtocolQuery::All,
                filter: PacketFilterSet::default(),
                text: String::new(),
            },
            range: (0.0, 4.0),
            revision: session.data_revision(),
            selected: BTreeMap::new(),
            advanced: PacketFilterSet::default(),
            replay: None,
            lang: crate::i18n::current(&ctx),
        };
        // Changing a rule does not append packets or change the session revision.
        for (generation, name, expected) in [(1, "verge-mihomo", 1), (2, "absent", 0)] {
            session.set_custom_track(73, toggle_process_filter(&ctx, generation, name));
            assert!(!session.custom_track_ready(73));
            step_facets(&ctx, &mut state, &session, request.clone(), false);
            assert!(state.model.pending && !state.model.has_snapshot);
            assert!(session.prepare_custom_tracks(Instant::now() + Duration::from_secs(1)));
            assert_eq!(request.revision, session.data_revision());
            step_facets(&ctx, &mut state, &session, request.clone(), false);
            assert!(state.model.has_snapshot && !state.model.pending);
            assert_eq!(state.model.matching_frames, expected);
        }
    }

    #[test]
    fn facet_append_outside_clipped_range_does_not_restart_but_late_arrival_does() {
        use source::session_worker::{PageScope, ProtocolQuery};
        let mut session = process_attribution_session();
        let ctx = egui::Context::default();
        let mut state = State::default();
        let mut request = Request {
            query: FrameQuery {
                section: 0,
                scope: PageScope::Overall,
                protocol: ProtocolQuery::All,
                filter: PacketFilterSet::default(),
                text: String::new(),
            },
            range: (0.0, 4.0),
            revision: session.data_revision(),
            selected: BTreeMap::new(),
            advanced: PacketFilterSet::default(),
            replay: Some((2.0, Some((2.0, 2)))),
            lang: crate::i18n::current(&ctx),
        };
        let append = |session: &mut source::Session, tick| {
            let data = session.raw(0).unwrap();
            session
                .append_live(vec![protocol_analyzer_core::Observation {
                    timestamp_ticks: Some(tick),
                    ticks_per_second: Some(1),
                    timestamp_offset_seconds: Some(0),
                    interface_id: 0,
                    section: 0,
                    linktype: 1,
                    original_len: data.len() as u32,
                    data,
                }])
                .unwrap();
        };
        // Finish a frozen job after an out-of-range append (same time, later arrival).
        state.running = Some(request.clone());
        state.job = Some(
            FacetJob::new(&session, request.query.clone(), 0.0, 4.0, BTreeMap::new())
                .unwrap()
                .with_replay(request.replay),
        );
        append(&mut session, 102);
        request.revision = session.data_revision();
        step_facets(&ctx, &mut state, &session, request.clone(), false);
        assert_eq!(state.model.matching_frames, 3);
        assert!(!state.model.pending);
        let started = std::time::Instant::now() - std::time::Duration::from_secs(1);
        state.last_started = Some(started);
        // Exactly at the half-open range end is also irrelevant.
        append(&mut session, 104);
        request.revision = session.data_revision();
        step_facets(&ctx, &mut state, &session, request.clone(), false);
        assert_eq!(state.last_started, Some(started));
        assert!(!state.model.pending);
        assert!(state.job.is_none());
        assert_eq!(state.model.matching_frames, 3);
        // The new arrival has an earlier timestamp than the replay cursor.
        append(&mut session, 101);
        request.revision = session.data_revision();
        step_facets(&ctx, &mut state, &session, request, false);
        assert_ne!(state.last_started, Some(started));
        assert!(!state.model.pending);
        assert_eq!(state.model.matching_frames, 4);
        let (_, name) = session.packet_ips_and_process(3);
        assert_eq!(name, Some("helper"));
    }

    fn matching_process_frames(session: &source::Session, filter: PacketFilterSet) -> Vec<usize> {
        use source::session_worker::{PageScope, ProtocolQuery};

        let query = FrameQuery {
            section: 0,
            scope: PageScope::Overall,
            protocol: ProtocolQuery::All,
            text: String::new(),
            filter,
        };
        session.with_frame_range(&query, -1.0, 10.0, |range| range.ids().collect())
    }

    #[test]
    fn toggle_topology_exclusions_intersects_exact_nodes_and_preserves_other_facets() {
        let ctx = egui::Context::default();
        let session = process_attribution_session();
        let base = toggle_protocol_filter(&ctx, 2, Some("UDP"));
        let no_helper = toggle_exclude_node_filter(&ctx, 2, true, "helper");
        assert_eq!(matching_process_frames(&session, no_helper), [0, 1, 2]);
        let attributed = toggle_exclude_node_filter(&ctx, 2, true, UNATTRIBUTED_NODE_KEY);
        assert_eq!(matching_process_frames(&session, attributed), [1]);
        let no_unattributed = toggle_exclude_node_filter(&ctx, 2, true, "helper");
        assert_eq!(matching_process_frames(&session, no_unattributed), [1, 3]);
        assert_eq!(
            toggle_exclude_node_filter(&ctx, 2, true, UNATTRIBUTED_NODE_KEY),
            base
        );
    }

    #[test]
    fn typed_topology_exclusions_and_chip_removal_distinguish_the_reserved_process_name() {
        let ctx = egui::Context::default();
        crate::theme::install_numeric_font(&ctx);
        let session = process_attribution_session_with_name(UNATTRIBUTED_NODE_KEY);
        let named = ExcludeTopologyTarget::Process(Some(UNATTRIBUTED_NODE_KEY));
        let unnamed = ExcludeTopologyTarget::Process(None);
        let matching = |filter| matching_process_frames(&session, filter);

        let no_named = toggle_exclude_topology_target(&ctx, 2, named);
        assert_eq!(matching(no_named), [0, 2, 3]);
        let neither = toggle_exclude_topology_target(&ctx, 2, unnamed);
        assert_eq!(matching(neither.clone()), [3]);

        let remove_chip = |filter: &PacketFilterSet, label: &str| {
            let mut updated = None;
            let mut render = |events| {
                ctx.run(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(800.0, 120.0),
                        )),
                        events,
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            updated = show_inline_chips(ui, 2, filter).filter;
                        });
                    },
                )
            };
            let output = render(vec![]);
            let pos = output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text) if text.galley.text().starts_with(label) => {
                        Some(text.galley.rect.translate(text.pos.to_vec2()).center())
                    }
                    _ => None,
                })
                .expect("visible exclusion chip");
            let click = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            render(vec![egui::Event::PointerMoved(pos), click(true)]);
            render(vec![click(false)]);
            updated.expect("chip removed its condition")
        };
        let no_unattributed = remove_chip(&neither, "排除应用: __unattributed__");
        assert_eq!(matching(no_unattributed.clone()), [1, 3]);
        let restored = remove_chip(&no_unattributed, "排除应用: 未归属流量");
        assert!(restored.is_empty());
        assert_eq!(matching(restored), [0, 1, 2, 3]);
    }

    #[test]
    fn unattributed_toggle_matches_missing_primary_process_and_preserves_other_filters() {
        let ctx = egui::Context::default();
        assert!(!is_unattributed_selected(&ctx, 2));
        let filter = toggle_unattributed_filter(&ctx, 2);
        assert!(is_unattributed_selected(&ctx, 2));
        assert_eq!(active_condition_count(&ctx, 2), 1);
        let imported = egui::Context::default();
        sync_packet_filter(&imported, 2, &filter);
        assert!(is_unattributed_selected(&imported, 2));
        assert!(!is_unattributed_selected(&ctx, 3));
        assert_eq!(
            matching_process_frames(&process_attribution_session(), filter),
            [0, 3]
        );

        toggle_process_filter(&ctx, 2, "verge-mihomo");
        toggle_host_filter(&ctx, 2, "198.51.100.42");
        toggle_protocol_filter(&ctx, 2, Some("TCP"));
        let selections = active_topology_selections(&ctx, 2);
        assert!(is_unattributed_selected(&ctx, 2));
        assert_eq!(active_condition_count(&ctx, 2), 4);
        toggle_unattributed_filter(&ctx, 2);
        assert!(!is_unattributed_selected(&ctx, 2));
        assert_eq!(active_condition_count(&ctx, 2), 3);
        assert_eq!(active_topology_selections(&ctx, 2), selections);
        assert!(toggle_unattributed_filter(&imported, 2).is_empty());
    }

    #[test]
    fn named_process_and_unattributed_union_round_trips_and_toggles_independently() {
        let ctx = egui::Context::default();
        let session = process_attribution_session();
        let matches = |filter| matching_process_frames(&session, filter);
        toggle_process_filter(&ctx, 2, "verge-mihomo");
        let union = toggle_unattributed_filter(&ctx, 2);
        assert_eq!(matches(union.clone()), [0, 1, 3]);

        let imported = egui::Context::default();
        sync_packet_filter(&imported, 2, &union);
        assert!(is_unattributed_selected(&imported, 2));
        assert_eq!(matches(toggle_unattributed_filter(&imported, 2)), [1]);
        assert_eq!(matches(toggle_unattributed_filter(&imported, 2)), [0, 1, 3]);
        assert_eq!(
            matches(toggle_process_filter(&imported, 2, "verge-mihomo")),
            [0, 3]
        );

        assert!(matches(toggle_host_filter(&ctx, 2, "192.0.2.3")).is_empty());
        assert_eq!(matches(toggle_host_filter(&ctx, 2, "192.0.2.3")), [0, 1, 3]);
        assert!(matches(toggle_protocol_filter(&ctx, 2, Some("TCP"))).is_empty());
    }

    #[test]
    fn facet_panel_counts_the_same_process_union_as_the_packet_list() {
        use source::session_worker::{PageScope, ProtocolQuery};

        let ctx = egui::Context::default();
        crate::theme::install_numeric_font(&ctx);
        let session = process_attribution_session();
        toggle_process_filter(&ctx, 2, "verge-mihomo");
        let union = toggle_unattributed_filter(&ctx, 2);
        let packet_ids = matching_process_frames(&session, union.clone());
        assert_eq!(packet_ids, [0, 1, 3]);
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                show_compact_panel(
                    ui,
                    2,
                    &session,
                    FrameQuery {
                        section: 0,
                        scope: PageScope::Overall,
                        protocol: ProtocolQuery::All,
                        text: String::new(),
                        filter: union.clone(),
                    },
                    (-1.0, 10.0),
                    &union,
                    None,
                    None,
                    false,
                );
            });
        });
        let shared = shared_state(&ctx, 2);
        let state = shared.lock().unwrap();
        assert!(state.model.has_snapshot);
        assert_eq!(state.model.matching_frames, packet_ids.len() as u64);
        let named = state.model.fields[&Field::ProcessName]
            .iter()
            .find(|row| row.label == "verge-mihomo")
            .unwrap();
        assert!(named.selected);
        assert_eq!(named.matching_frames, 1);
    }

    #[test]
    fn scope_strip_aligns_controls_and_routes_jump_pin_remove_and_clear() {
        let ctx = egui::Context::default();
        let empty = PacketFilterSet::default();
        let hosts = HashMap::from([("198.51.100.42", "opencode.ai")]);
        let resolve = |ip: &str| hosts.get(ip).copied();
        let render = |current, matched, total, show_jump, events| {
            let mut rendered = None;
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1100.0, 220.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let top = ui.cursor().top();
                        let width = ui.available_width();
                        let outcome = show_active_filter_banner(
                            ui, 2, current, Some(matched), Some(total), show_jump, &resolve,
                        );
                        rendered = Some((outcome, ui.cursor().top() - top, width));
                    });
                },
            );
            (output, rendered.unwrap())
        };
        let (blank, (outcome, height, _)) = render(&empty, 0, 0, true, vec![]);
        assert_eq!(height, 0.0);
        assert!(outcome.filter_outcome.filter.is_none() && !outcome.jump_to_packets);
        assert!(!blank
            .shapes
            .iter()
            .any(|shape| matches!(shape.shape, egui::Shape::Text(_))));

        toggle_process_filter(&ctx, 2, "verge-mihomo");
        toggle_host_filter(&ctx, 2, "198.51.100.42");
        toggle_host_filter(&ctx, 2, "192.0.2.1");
        let filter = toggle_protocol_filter(&ctx, 2, Some("TCP"));
        let (output, (_, height, width)) = render(&filter, 3, 8, true, vec![]);
        assert!((crate::theme::CONTROL_HEIGHT..=36.0).contains(&height));
        assert!(!output.shapes.iter().any(|shape| matches!(&shape.shape,
            egui::Shape::Rect(rect) if rect.fill==crate::theme::SELECTION
                && rect.rect.width()>=width-1.0
        )), "filter state should live on the removable tags");
        fn text_pos(output: &egui::FullOutput, label: &str) -> Option<egui::Pos2> {
            output.shapes.iter().find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == label => {
                    Some(text.galley.rect.translate(text.pos.to_vec2()).center())
                }
                _ => None,
            })
        }
        let pos = |label| text_pos(&output, label).unwrap_or_else(|| panic!("missing {label}"));
        let ratio = pos("命中 3 / 8 帧");
        let app = pos("应用: verge-mihomo  ×");
        let host = pos("主机: opencode.ai  ×");
        let proto = pos("协议: TCP  ×");
        let exclude = pos("排除所选");
        let jump = pos("查看报文 →");
        let pin = pos("钉选监控");
        let clear = pos("清空");
        assert!(app.x < proto.x && proto.x < host.x && host.x < ratio.x);
        assert!(ratio.x < exclude.x && exclude.x < pin.x && pin.x < clear.x && clear.x < jump.x);
        for point in [app, proto, host, exclude, pin, clear, jump] {
            assert!((ratio.y-point.y).abs() <= 1.0,"misaligned {ratio:?} and {point:?}");
        }
        let (large,(_,large_h,_))=render(&filter,800_000,2_000_000,true,vec![]);
        assert_eq!(height,large_h);
        assert!(text_pos(&large,"命中 800,000 / 2,000,000 帧").is_some());
        for label in ["排除所选", "清空", "钉选监控", "查看报文 →", "协议: TCP  ×"] {
            assert_eq!(text_pos(&large,label),Some(pos(label)), "{label} shifted");
        }

        let (zero, _) = render(&filter, 0, 8, true, vec![]);
        assert!(text_pos(&zero, "命中 0 / 8 帧").is_some());
        assert_eq!(text_pos(&zero, "清空"), Some(clear));
        assert!(text_pos(&zero, "查看报文 →").is_none());
        let (no_jump, _) = render(&filter, 3, 8, false, vec![]);
        assert!(text_pos(&no_jump, "查看报文 →").is_none());

        let click = |current, pos| {
            let pointer = |pressed| egui::Event::PointerButton {
                pos,
                pressed,
                button: egui::PointerButton::Primary,
                modifiers: egui::Modifiers::NONE,
            };
            render(
                current,
                3,
                8,
                true,
                vec![egui::Event::PointerMoved(pos), pointer(true)],
            );
            let (_, (outcome, _, _)) = render(current, 3, 8, true, vec![pointer(false)]);
            outcome
        };
        render(&filter, 3, 8, true, vec![]);
        assert!(click(&filter, jump).jump_to_packets);
        assert!(click(&filter, pin).filter_outcome.add_track);
        let remaining = click(&filter, host).filter_outcome.filter.unwrap();
        assert_eq!(active_condition_count(&ctx, 2), 3);
        assert_eq!(
            active_topology_selections(&ctx, 2).1,
            HashSet::from(["192.0.2.1".into()])
        );
        assert!(click(&remaining, clear)
            .filter_outcome
            .filter
            .unwrap()
            .is_empty());
    }

    #[test]
    fn host_toggle_round_trips_either_endpoint_and_canonical_ip() {
        let ctx = egui::Context::default();
        let process = toggle_process_filter(&ctx, 2, "tailscaled");
        toggle_host_filter(&ctx, 2, "192.0.2.1");
        let filter = toggle_host_filter(&ctx, 2, "2001:0db8:0:0:0:0:0:1");
        let hosts = filter.groups().next().unwrap();
        assert_eq!(
            hosts
                .iter()
                .map(|row| host_ip(row).unwrap())
                .collect::<Vec<_>>(),
            [
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "2001:db8::1".parse().unwrap()
            ]
        );
        assert_eq!(
            active_topology_selections(&ctx, 2).1,
            HashSet::from(["192.0.2.1".into(), "2001:db8::1".into()])
        );
        assert_eq!(active_condition_count(&ctx, 2), 3);
        toggle_host_filter(&ctx, 2, "2001:db8::1");
        assert_eq!(toggle_host_filter(&ctx, 2, "192.0.2.1"), process);
        assert_eq!(toggle_host_filter(&ctx, 2, "invalid-ip"), process);
        assert!(active_topology_selections(&ctx, 2).1.is_empty());
    }

    #[test]
    fn protocol_toggle_and_clear_preserve_other_conditions() {
        let ctx = egui::Context::default();
        let excluded = FilterCondition {
            relation: FilterRelation::IsNot,
            predicate: FilterPredicate::Protocol("DNS".into()),
        };
        let port = FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Port {
                direction: AddressDirection::Either,
                range: 443..=443,
            },
        };
        let advanced = PacketFilterSet::from_rows(vec![vec![excluded, port.clone()]]).unwrap();
        sync_packet_filter(&ctx, 2, &advanced);
        toggle_protocol_filter(&ctx, 2, Some("TCP"));
        toggle_protocol_filter(&ctx, 2, Some("UDP"));
        assert_eq!(active_topology_selections(&ctx, 2).2, ["TCP", "UDP"]);
        toggle_protocol_filter(&ctx, 2, Some("TCP"));
        assert_eq!(active_topology_selections(&ctx, 2).2, ["UDP"]);
        let cleared = toggle_protocol_filter(&ctx, 2, None);
        assert_eq!(cleared.conditions(), &[port]);
        assert_eq!(active_condition_count(&ctx, 2), 1);
        assert!(active_topology_selections(&ctx, 2).2.is_empty());
        sync_packet_filter(&ctx, 2, &PacketFilterSet::default());
        assert_eq!(active_condition_count(&ctx, 2), 0);
    }

    #[test]
    fn contextual_match_count_precedes_zero_and_bytes_break_ties() {
        let mut rows = vec![
            option("zero-large", 0, 900, false),
            option("one", 1, 1, false),
            option("two", 2, 2, false),
        ];
        rank_rows(&mut rows);
        assert_eq!(
            rows.iter()
                .map(|row| row.value.as_str())
                .collect::<Vec<_>>(),
            ["two", "one", "zero-large"]
        );
    }

    #[test]
    fn checked_rows_keep_their_order_during_result_refresh_then_rerank() {
        let prior = vec!["checked".into(), "other".into(), "zero".into()];
        let mut updated = vec![
            option("zero", 0, 1000, false),
            option("other", 4, 500, false),
            option("checked", 0, 1, true),
        ];
        retain_order(&mut updated, &prior);
        assert_eq!(
            updated
                .iter()
                .map(|row| row.value.as_str())
                .collect::<Vec<_>>(),
            ["checked", "other", "zero"]
        );
        // Once the pointer leaves, the current counts—not stale ordering—win.
        rank_rows(&mut updated);
        assert_eq!(
            updated
                .iter()
                .map(|row| row.value.as_str())
                .collect::<Vec<_>>(),
            ["other", "zero", "checked"]
        );
    }

    #[test]
    fn interaction_holds_missing_rows_with_unknown_counts_then_releases_them() {
        let keep_value = V::Text("keep".into());
        let held_value = V::Text("held".into());
        let keep = format!("{:?}:{keep_value:?}", F::Protocol);
        let held = format!("{:?}:{held_value:?}", F::Protocol);
        let revision = source::sample().data_revision();
        let mut state = State::default();
        state.ui.interacting_options = true;
        state.model.fields.insert(
            Field::Protocol,
            vec![option(&held, 90, 9000, false), option(&keep, 2, 200, false)],
        );
        state.values.insert(held.clone(), (F::Protocol, held_value));
        state
            .values
            .insert(keep.clone(), (F::Protocol, keep_value.clone()));
        install_snapshot(
            &mut state,
            FacetSnapshot {
                revision,
                total_frames: 2,
                rows: BTreeMap::from([(
                    F::Protocol,
                    vec![source::visual_filter_data::FacetRow {
                        value: keep_value,
                        count: source::visual_filter_data::FacetCount {
                            captured_bytes: 200,
                            conditional_frames: 2,
                        },
                    }],
                )]),
                partial_fields: Default::default(),
                missing_length_frames: 0,
            },
        );
        let held_row = state.model.fields[&Field::Protocol]
            .iter()
            .find(|row| row.value == held)
            .unwrap();
        assert!(held_row.stale_counts);
        assert_eq!(state.model.fields[&Field::Protocol][0].value, held);
        assert_eq!(
            state.model.fields[&Field::Protocol]
                .iter()
                .find(|row| row.value == keep)
                .unwrap()
                .matching_frames,
            2
        );
        release_rank(&mut state);
        assert!(state.model.fields[&Field::Protocol]
            .iter()
            .all(|row| row.value != held));
        assert_eq!(state.model.fields[&Field::Protocol][0].value, keep);
    }

    #[test]
    fn category_activity_comes_from_selected_and_advanced_conditions() {
        let mut state = State::default();
        state.selected.insert(
            F::SourceMac,
            vec![V::Address(Address::Mac([1, 2, 3, 4, 5, 6]))],
        );
        state.advanced = PacketFilterSet::new(
            FilterMode::Any,
            vec![
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::CapturedLength(64..=1500),
                },
                FilterCondition {
                    relation: FilterRelation::IsNot,
                    predicate: FilterPredicate::ProcessName("browser".into()),
                },
            ],
        )
        .unwrap();
        let active = active_fields(&state);
        assert!(active.contains(&Field::SourceMac));
        assert!(active.contains(&Field::Length));
        assert!(active.contains(&Field::ProcessName));
        assert!(!active.contains(&Field::Protocol));
    }

    #[test]
    fn category_activity_includes_every_fixed_track_group() {
        let first = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("tcp".into()),
            }],
        )
        .unwrap();
        let second = PacketFilterSet::new(
            FilterMode::Any,
            vec![
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::CapturedLength(64..=1500),
                },
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::ProcessId(7),
                },
            ],
        )
        .unwrap();
        let track = first.intersect(&second);
        let mut active = std::collections::HashSet::new();
        add_filter_fields(&mut active, &track);
        assert!(active.contains(&Field::Protocol));
        assert!(active.contains(&Field::Length));
        assert!(active.contains(&Field::ProcessId));
        assert_eq!(active.len(), 3);
    }

    #[test]
    fn displayed_families_have_independent_typed_filter_groups() {
        assert_ne!(ui_field(F::SourceIp), ui_field(F::SourceMac));
        assert_ne!(ui_field(F::DestinationIp), ui_field(F::DestinationMac));
        assert_ne!(ui_field(F::ProcessName), ui_field(F::ProcessId));
        assert_eq!(ui_field(F::SourceIp).label(), "源 IP");
        assert_eq!(ui_field(F::SourceMac).label(), "源 MAC");
        assert_eq!(ui_field(F::ProcessName).label(), "进程名");
        assert_eq!(ui_field(F::ProcessId).label(), "PID");
        let mut state = State::default();
        state.selected.insert(
            F::SourceIp,
            vec![
                V::Address(Address::Ip("192.0.2.1".parse().unwrap())),
                V::Address(Address::Ip("192.0.2.2".parse().unwrap())),
            ],
        );
        state.selected.insert(
            F::SourceMac,
            vec![V::Address(Address::Mac([0, 1, 2, 3, 4, 5]))],
        );
        state
            .selected
            .insert(F::ProcessName, vec![V::Text("browser".into())]);
        state.selected.insert(F::ProcessId, vec![V::ProcessId(42)]);
        let filter = combined(&state);
        let groups: Vec<_> = filter.groups().collect();
        assert_eq!(groups.len(), 4);
        assert!(groups.iter().any(|group| group.len() == 2
            && group
                .iter()
                .flatten()
                .all(|c| matches!(c.predicate, FilterPredicate::Address { .. }))));
        assert!(groups.iter().any(|group| group.iter().flatten().any(
            |c| matches!(&c.predicate, FilterPredicate::ProcessName(name) if name == "browser")
        )));
        assert!(groups.iter().any(|group| group
            .iter()
            .flatten()
            .any(|c| matches!(c.predicate, FilterPredicate::ProcessId(42)))));
    }

    #[test]
    fn decompose_filter_round_trips_facets_and_preserves_advanced_rules() {
        let proto_group = PacketFilterSet::new(
            FilterMode::Any,
            vec![
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Protocol("TCP".into()),
                },
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Protocol("UDP".into()),
                },
            ],
        )
        .unwrap();
        let port_and_negated = PacketFilterSet::from_rows(vec![vec![
            FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Port {
                    direction: source::AddressDirection::Destination,
                    range: 443..=443,
                },
            },
            FilterCondition {
                relation: FilterRelation::IsNot,
                predicate: FilterPredicate::Protocol("ICMP".into()),
            },
        ]])
        .unwrap();
        let full = proto_group.intersect(&port_and_negated);
        let (selected, advanced) = decompose_filter(&full);
        assert_eq!(
            selected.get(&F::Protocol),
            Some(&vec![V::Text("TCP".into()), V::Text("UDP".into())])
        );
        assert_eq!(selected.get(&F::DestinationPort), Some(&vec![V::Port(443)]));
        assert!(!advanced.is_empty());

        // Paged counts omit the protocol facet while retaining other conditions.
        let ctx = egui::Context::default();
        let base = protocol_facet_base_filter(&ctx, 2, &full);
        let (base_selected, base_advanced) = decompose_filter(&base);
        assert_eq!(
            base_selected,
            BTreeMap::from([(F::DestinationPort, vec![V::Port(443)])])
        );
        assert_eq!(base_advanced, advanced);
        assert_eq!(active_topology_selections(&ctx, 2).2, ["TCP", "UDP"]);
    }

    #[test]
    fn local_paged_panel_preserves_swr_facets_and_locks_order_while_hovering() {
        let ctx = egui::Context::default();
        crate::theme::install_numeric_font(&ctx);
        let empty = PacketFilterSet::default();
        let facets_a = vec![("TCP".to_owned(), 100, 10_000), ("UDP".to_owned(), 50, 5_000)];
        let facets_b = vec![("UDP".to_owned(), 200, 20_000), ("TCP".to_owned(), 110, 11_000)];
        let run = |paged: LocalPagedFacets<'_>, hover: bool| {
            let events = if hover {
                vec![egui::Event::PointerMoved(egui::pos2(80.0, 80.0))]
            } else {
                vec![egui::Event::PointerGone]
            };
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(300.0, 400.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        show_compact_local_paged(ui, 99, &empty, paged, None);
                    });
                },
            );
        };
        run(
            LocalPagedFacets {
                matching_frames: Some(150),
                count_pending: false,
                protocol_facets: Some(&facets_a),
                facets_pending: false,
                analytics: None,
                analytics_pending: false,
                filter_error: None,
            },
            false,
        );
        // Transient None during live refresh must retain previous matching_frames and facets.
        run(
            LocalPagedFacets {
                matching_frames: None,
                count_pending: true,
                protocol_facets: None,
                facets_pending: true,
                analytics: None,
                analytics_pending: false,
                filter_error: None,
            },
            false,
        );
        {
            let shared = shared_state(&ctx, 99);
            let state = shared.lock().unwrap();
            assert!(state.model.has_snapshot);
            assert_eq!(state.model.matching_frames, 150);
            let labels: Vec<_> = state.model.fields[&Field::Protocol]
                .iter()
                .map(|r| r.label.as_str())
                .collect();
            assert_eq!(labels, ["TCP", "UDP"]);
        }
        // Hovering panel locks TCP before UDP even when UDP overtakes TCP.
        run(
            LocalPagedFacets {
                matching_frames: Some(310),
                count_pending: false,
                protocol_facets: Some(&facets_b),
                facets_pending: false,
                analytics: None,
                analytics_pending: false,
                filter_error: None,
            },
            true,
        );
        {
            let shared = shared_state(&ctx, 99);
            let state = shared.lock().unwrap();
            let labels: Vec<_> = state.model.fields[&Field::Protocol]
                .iter()
                .map(|r| r.label.as_str())
                .collect();
            assert_eq!(labels, ["TCP", "UDP"]);
        }
        // Leaving panel allows new counts to re-rank UDP above TCP.
        run(
            LocalPagedFacets {
                matching_frames: Some(310),
                count_pending: false,
                protocol_facets: Some(&facets_b),
                facets_pending: false,
                analytics: None,
                analytics_pending: false,
                filter_error: None,
            },
            false,
        );
        {
            let shared = shared_state(&ctx, 99);
            let state = shared.lock().unwrap();
            let labels: Vec<_> = state.model.fields[&Field::Protocol]
                .iter()
                .map(|r| r.label.as_str())
                .collect();
            assert_eq!(labels, ["UDP", "TCP"]);
        }
    }

    #[test]
    fn filter_banner_clears_ghost_chips_when_external_filter_becomes_empty() {
        let ctx = egui::Context::default();
        let empty = PacketFilterSet::default();
        let resolve = |_: &str| None;
        let render = |current: &PacketFilterSet| {
            let mut height = 0.0;
            let output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(900.0, 160.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let top = ui.cursor().top();
                        show_active_filter_banner(ui, 77, current, Some(1), Some(2), false, &resolve);
                        height = ui.cursor().top() - top;
                    });
                },
            );
            (output, height)
        };

        let active = toggle_protocol_filter(&ctx, 77, Some("TCP"));
        let (shown, shown_height) = render(&active);
        assert!(shown_height > 0.0);
        assert!(shown.shapes.iter().any(|shape| matches!(
            &shape.shape,
            egui::Shape::Text(text) if text.galley.text() == "协议: TCP  ×"
        )));

        // External clear passes an empty filter set: banner must sync and clear stale ghost chips.
        let (cleared, cleared_height) = render(&empty);
        assert_eq!(cleared_height, 0.0);
        assert!(!cleared.shapes.iter().any(|shape| matches!(
            &shape.shape,
            egui::Shape::Text(text) if text.galley.text().contains("TCP")
        )));
    }

    #[test]
    fn append_condition_replaces_contradictory_opposite_relation() {
        let port_either = |relation| FilterCondition {
            relation,
            predicate: FilterPredicate::Port {
                direction: source::AddressDirection::Either,
                range: 443..=443,
            },
        };
        let port_dst = |relation| FilterCondition {
            relation,
            predicate: FilterPredicate::Port {
                direction: source::AddressDirection::Destination,
                range: 443..=443,
            },
        };

        // 1. Advanced predicate: Is then IsNot must remove Is rather than creating A AND NOT A.
        let mut state = State::default();
        append_condition(&mut state, port_either(FilterRelation::Is));
        append_condition(&mut state, port_either(FilterRelation::IsNot));
        let conds: Vec<_> = combined(&state).groups().flatten().flatten().collect();
        assert_eq!(conds, vec![port_either(FilterRelation::IsNot)]);

        // Re-adding Is removes IsNot.
        append_condition(&mut state, port_either(FilterRelation::Is));
        let conds: Vec<_> = combined(&state).groups().flatten().flatten().collect();
        assert_eq!(conds, vec![port_either(FilterRelation::Is)]);

        // 2. Facet-backed predicate: selected facet Is then IsNot removes the facet selection.
        let mut state = State::default();
        append_condition(&mut state, port_dst(FilterRelation::Is));
        assert_eq!(state.selected.get(&F::DestinationPort), Some(&vec![V::Port(443)]));
        append_condition(&mut state, port_dst(FilterRelation::IsNot));
        assert!(state.selected.get(&F::DestinationPort).is_none());
        let conds: Vec<_> = combined(&state).groups().flatten().flatten().collect();
        assert_eq!(conds, vec![port_dst(FilterRelation::IsNot)]);

        // Re-adding facet Is removes advanced IsNot.
        append_condition(&mut state, port_dst(FilterRelation::Is));
        assert_eq!(state.selected.get(&F::DestinationPort), Some(&vec![V::Port(443)]));
        let conds: Vec<_> = combined(&state).groups().flatten().flatten().collect();
        assert_eq!(conds, vec![port_dst(FilterRelation::Is)]);
    }

    #[test]
    fn chip_right_click_polarity_flip_round_trips_protocol_and_process() {
        let ctx = egui::Context::default();
        crate::theme::install_numeric_font(&ctx);
        let generation = 51;
        let initial = toggle_protocol_filter(&ctx, generation, Some("DNS"));
        assert_eq!(
            initial.conditions(),
            &[FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::Protocol("DNS".into()),
            }]
        );

        let interact_chip = |filter: &PacketFilterSet,
                             needle: &str,
                             button: egui::PointerButton,
                             modifiers: egui::Modifiers| {
            let mut updated = None;
            let mut render = |events| {
                ctx.run(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(820.0, 140.0),
                        )),
                        events,
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            updated = show_inline_chips(ui, generation, filter).filter;
                        });
                    },
                )
            };
            let output = render(vec![]);
            let pos = output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text)
                        if text.galley.text().contains(needle)
                            && text.galley.text().ends_with('×') =>
                    {
                        Some(text.galley.rect.translate(text.pos.to_vec2()).center())
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing chip matching {needle}"));
            let event = |pressed| egui::Event::PointerButton {
                pos,
                button,
                pressed,
                modifiers,
            };
            render(vec![egui::Event::PointerMoved(pos), event(true)]);
            render(vec![event(false)]);
            updated.expect("flip chip should update filter")
        };

        // Right-clicking positive `Protocol == DNS` flips it to `Protocol != DNS`.
        let excluded = interact_chip(
            &initial,
            "DNS",
            egui::PointerButton::Secondary,
            egui::Modifiers::NONE,
        );
        assert_eq!(
            excluded.conditions(),
            &[FilterCondition {
                relation: FilterRelation::IsNot,
                predicate: FilterPredicate::Protocol("DNS".into()),
            }]
        );
        assert!(active_topology_selections(&ctx, generation).2.is_empty());

        // Right-clicking `Protocol != DNS` restores `Protocol == DNS`.
        let restored = interact_chip(
            &excluded,
            "DNS",
            egui::PointerButton::Secondary,
            egui::Modifiers::NONE,
        );
        assert_eq!(restored, initial);
        assert_eq!(active_topology_selections(&ctx, generation).2, vec!["DNS"]);

        // Alt+click also flips a ProcessName chip and round-trips cleanly.
        let proc_gen = 53;
        let proc_init = toggle_process_filter(&ctx, proc_gen, "WeType");
        let flip_proc = |filter: &PacketFilterSet| {
            let mut updated = None;
            let mut render = |events| {
                ctx.run(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(820.0, 140.0),
                        )),
                        events,
                        ..Default::default()
                    },
                    |ctx| {
                        egui::CentralPanel::default().show(ctx, |ui| {
                            updated = show_inline_chips(ui, proc_gen, filter).filter;
                        });
                    },
                )
            };
            let output = render(vec![]);
            let pos = output
                .shapes
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(text)
                        if text.galley.text().contains("WeType")
                            && text.galley.text().ends_with('×') =>
                    {
                        Some(text.galley.rect.translate(text.pos.to_vec2()).center())
                    }
                    _ => None,
                })
                .expect("WeType chip");
            let event = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::ALT,
            };
            render(vec![egui::Event::PointerMoved(pos), event(true)]);
            render(vec![event(false)]);
            updated.expect("alt+click should flip chip")
        };
        let proc_excluded = flip_proc(&proc_init);
        assert_eq!(
            proc_excluded.conditions(),
            &[FilterCondition {
                relation: FilterRelation::IsNot,
                predicate: FilterPredicate::ProcessName("WeType".into()),
            }]
        );
        let proc_restored = flip_proc(&proc_excluded);
        assert_eq!(proc_restored, proc_init);
    }

    #[test]
    fn local_paged_panel_dirty_gates_model_rebuilds_on_unchanged_frames() {
        use crate::remote::range_view::{PagedAnalytics, ProcessSummaryRow};

        let ctx = egui::Context::default();
        crate::theme::install_numeric_font(&ctx);
        let empty = PacketFilterSet::default();
        let facets_a = vec![("TCP".to_owned(), 100, 10_000), ("UDP".to_owned(), 50, 5_000)];
        let facets_b = vec![("UDP".to_owned(), 200, 20_000), ("TCP".to_owned(), 100, 10_000)];
        let analytics_a = PagedAnalytics {
            processes: vec![ProcessSummaryRow {
                pid: Some(42),
                name: Some("curl".into()),
                frames: 150,
                bytes: 15_000,
            }],
            ..PagedAnalytics::default()
        };
        let mut analytics_b = analytics_a.clone();
        analytics_b.processes.push(ProcessSummaryRow {
            pid: Some(99),
            name: Some("ssh".into()),
            frames: 40,
            bytes: 4_000,
        });

        let run = |filter: &PacketFilterSet, paged: LocalPagedFacets<'_>| {
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(320.0, 400.0),
                    )),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        show_compact_local_paged(ui, 133, filter, paged, None);
                    });
                },
            );
        };
        let snapshot_a = LocalPagedFacets {
            matching_frames: Some(150),
            count_pending: false,
            protocol_facets: Some(&facets_a),
            facets_pending: false,
            analytics: Some(&analytics_a),
            analytics_pending: false,
            filter_error: None,
        };

        // Five identical frames should rebuild the model exactly once.
        for _ in 0..5 {
            run(&empty, snapshot_a);
        }
        assert_eq!(
            shared_state(&ctx, 133).lock().unwrap().local_paged_rebuilds,
            1,
            "unchanged repaints must reuse cached local paged model without rebuilding"
        );

        // Updating analytics triggers one rebuild.
        run(
            &empty,
            LocalPagedFacets {
                analytics: Some(&analytics_b),
                ..snapshot_a
            },
        );
        run(
            &empty,
            LocalPagedFacets {
                analytics: Some(&analytics_b),
                ..snapshot_a
            },
        );
        assert_eq!(
            shared_state(&ctx, 133).lock().unwrap().local_paged_rebuilds,
            2
        );
        assert_eq!(
            shared_state(&ctx, 133)
                .lock()
                .unwrap()
                .model
                .paged_analytics
                .as_ref(),
            Some(&analytics_b)
        );

        // Updating protocol facets triggers one rebuild and re-ranks UDP above TCP.
        run(
            &empty,
            LocalPagedFacets {
                matching_frames: Some(300),
                protocol_facets: Some(&facets_b),
                analytics: Some(&analytics_b),
                ..snapshot_a
            },
        );
        let shared = shared_state(&ctx, 133);
        let state = shared.lock().unwrap();
        assert_eq!(state.local_paged_rebuilds, 3);
        assert_eq!(state.model.fields[&Field::Protocol][0].label, "UDP");
    }

    #[test]
    fn facet_labels_and_selected_rows_retranslate_live_between_en_and_zh() {
        use crate::i18n::Language;
        use protocol_analyzer_core::PacketDirection;

        struct ThreadLangReset;
        impl Drop for ThreadLangReset {
            fn drop(&mut self) {
                crate::theme::sync_thread_language(&egui::Context::default());
            }
        }
        let _reset = ThreadLangReset;

        assert_eq!(label(&V::Direction(true), Language::En), "Inbound");
        assert_eq!(label(&V::Direction(false), Language::En), "Outbound");
        assert_eq!(label(&V::Length(64, 1500), Language::En), "64–1500 bytes");
        assert_eq!(label(&V::Length(1501, u32::MAX), Language::En), "1501+ bytes");
        assert_eq!(
            label(&V::Interface(0, 2), Language::En),
            "Section 0 · Interface 2"
        );
        assert_eq!(
            label(&V::LinkType(1), Language::En),
            "Ethernet (LinkType 1)"
        );
        assert_eq!(label(&V::LinkType(101), Language::En), "LinkType 101");
        assert_eq!(label(&V::Truncated(true), Language::En), "Truncated");
        assert_eq!(label(&V::Truncated(false), Language::En), "Not truncated");

        let ctx = egui::Context::default();
        crate::i18n::set(&ctx, Language::En);
        let filter = PacketFilterSet::new(
            FilterMode::All,
            vec![
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Direction(PacketDirection::Inbound),
                },
                FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Truncated(true),
                },
            ],
        )
        .unwrap();
        sync_packet_filter(&ctx, 88, &filter);
        {
            let shared = shared_state(&ctx, 88);
            let state = shared.lock().unwrap();
            assert_eq!(state.model.fields[&Field::Direction][0].label, "Inbound");
            assert_eq!(state.model.fields[&Field::Feature][0].label, "Truncated");
        }

        // Switch live to ZhCn -> existing selected rows retranslate immediately.
        crate::i18n::set(&ctx, Language::ZhCn);
        {
            let shared = shared_state(&ctx, 88);
            let state = shared.lock().unwrap();
            assert_eq!(state.model.fields[&Field::Direction][0].label, "入站");
            assert_eq!(state.model.fields[&Field::Feature][0].label, "已截断");
        }

        // Switch back to En -> existing selected rows retranslate back to English.
        crate::i18n::set(&ctx, Language::En);
        {
            let shared = shared_state(&ctx, 88);
            let state = shared.lock().unwrap();
            assert_eq!(state.model.fields[&Field::Direction][0].label, "Inbound");
            assert_eq!(state.model.fields[&Field::Feature][0].label, "Truncated");
        }
    }
}
