//! Native screenshot presets. Go through the real commands and queries so
//! a stale count cannot be mistaken for the final filter layout.
use super::*;

impl Analyzer {
    pub(super) fn prepare_packet_probe(&mut self, ctx: &egui::Context, scenario: &str) {
        if scenario.starts_with("packets-") {
            self.switch_to_packets(ctx);
        } else {
            self.main_view = MainView::Topology;
        }
        if scenario.contains("udp") || scenario.contains("many") {
            let protocols: &[&str] = if scenario.contains("many") {
                &["ARP", "TCP", "UDP", "ICMP", "ICMPv6", "IPv4", "IPv6"]
            } else {
                &["UDP"]
            };
            let rows = protocols
                .iter()
                .map(|name| FilterCondition {
                    relation: FilterRelation::Is,
                    predicate: FilterPredicate::Protocol((*name).into()),
                })
                .collect();
            self.apply_packet_filters(
                PacketFilterSet::new(FilterMode::Any, rows)
                    .expect("known protocols in the visual check"),
            );
            if scenario.contains("pinned") {
                self.pin_applied_filter()
                    .expect("probe must create a real custom track");
                let id = self.custom_tracks.last().expect("new monitor").id;
                self.choose_custom_track(id);
            }
            workbench_integration::sync_packet_filter(
                ctx,
                self.session_generation,
                &self.packet_filters,
            );
        }
        self.filter_panel_open = scenario.contains("filters");
        if scenario.split('-').any(|part| part == "all") {
            let id = egui::Id::new(("show-all-packets", self.session_generation));
            ctx.data_mut(|data| data.insert_temp(id, true));
        }
    }
}
