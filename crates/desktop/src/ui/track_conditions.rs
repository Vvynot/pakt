//! Editing a saved monitor must not alter temporary packet filters. Render it
//! in one fixed row using the same overflow and hit targets as a live filter.
use super::workbench_bar as bar;
use crate::{
    packet_filter_ui as rules,
    source::packet_filter::{FilterPredicate, PacketFilterSet},
    theme,
};
use eframe::egui::{self, Ui};

struct Term {
    key: (usize, usize, usize),
    text: String,
    detail: String,
    inherited: bool,
}

fn terms(filter: &PacketFilterSet) -> Vec<Term> {
    let mut result = Vec::new();
    for (block, group) in filter.groups().enumerate() {
        for (row, terms) in group.iter().enumerate() {
            for (term, condition) in terms.iter().enumerate() {
                let text = rules::compact_condition_label(condition);
                let detail = rules::condition_label(condition);
                let inherited = matches!(
                    condition.predicate,
                    FilterPredicate::TransportFlow(_) | FilterPredicate::Application(_)
                );
                result.push(Term {
                    key: (block, row, term),
                    text,
                    detail,
                    inherited,
                });
            }
        }
    }
    result
}

pub(super) fn show(
    ui: &mut Ui,
    id: u64,
    name: &str,
    filter: &PacketFilterSet,
) -> Option<(String, PacketFilterSet)> {
    let lang = crate::i18n::current(ui.ctx());
    let edit_label = crate::i18n::t(lang, "Edit Track Criteria…", "编辑轨道条件…");
    let items = terms(filter);
    let mut row = bar::CompactBar::new(
        ui,
        ("track-criteria", id),
        bar::action_width(ui, edit_label),
    );
    let editable = rules::can_edit(filter);
    let edit = bar::action(&mut row.trailing, edit_label, editable)
        .on_disabled_hover_text(crate::i18n::t(
            lang,
            "This track preserves separate condition groups. Remove terms individually or edit in Track Manager.",
            "这条轨道保留了独立条件组。可单独移除条件，或在轨道管理中编辑。",
        ))
        .on_hover_text(crate::i18n::t(
            lang,
            "Edit track name and monitoring criteria",
            "更改轨道名称和监控条件",
        ));
    let mut open = edit.clicked();
    let mut update = None;
    let start = &mut row.leading;
    start
        .label(
            egui::RichText::new(crate::i18n::t(lang, "Track", "轨道"))
                .color(theme::MUTED)
                .size(theme::CAPTION_TEXT_SIZE),
        )
        .on_hover_text(if name.is_empty() {
            crate::i18n::t(lang, "Monitoring criteria for this track", "当前轨道的监控条件")
        } else {
            name
        });
    bar::tag_strip(
        start,
        &items,
        |term| &term.text,
        |ui, term| {
            if term.inherited || items.len() == 1 {
                let can_open = editable && !term.inherited;
                let clicked = if can_open {
                    theme::Disclosure::new(&term.text, theme::metrics::Size::Compact)
                        .show(ui, false)
                        .on_hover_text(format!(
                            "{} · {}",
                            term.detail,
                            crate::i18n::t(lang, "Edit track", "编辑轨道")
                        ))
                        .clicked()
                } else {
                    let label = egui::RichText::new(&term.text).size(theme::CAPTION_TEXT_SIZE);
                    ui.add_enabled(false, theme::compact_button(label).truncate())
                        .on_disabled_hover_text(format!(
                            "{} · {}",
                            term.detail,
                            crate::i18n::t(lang, "Original scope preserved", "保留原始范围")
                        ));
                    false
                };
                open |= clicked;
                return clicked;
            }
            if theme::filter_chip(
                ui,
                &term.text,
                &format!(
                    "{}\n{}",
                    term.detail,
                    crate::i18n::t(lang, "Remove from track", "从轨道中移除")
                ),
            )
            .clicked()
            {
                let (block, group, index) = term.key;
                update = rules::remove_track_filter_term(filter, block, group, index)
                    .map(|filter| (name.to_owned(), filter));
                return true;
            }
            false
        },
    );
    if editable {
        let edit = ui
            .push_id(("track-editor", id), |ui| {
                rules::show_named_popup(ui, edit.rect, open, name, filter)
            })
            .inner;
        if edit.is_some() {
            return edit;
        }
    }
    update
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::packet_filter::{FilterCondition, FilterMode, FilterRelation};
    #[test]
    fn a_single_removal_keeps_other_track_alternatives_and_the_full_intersection() {
        let term = |s: &str| FilterCondition {
            relation: FilterRelation::Is,
            predicate: FilterPredicate::Protocol(s.to_owned()),
        };
        let base = PacketFilterSet::new(FilterMode::Any, vec![term("TCP"), term("UDP")]).unwrap();
        let extra = PacketFilterSet::new(
            FilterMode::All,
            vec![FilterCondition {
                relation: FilterRelation::Is,
                predicate: FilterPredicate::ProcessId(8),
            }],
        )
        .unwrap();
        let track = base.intersect(&extra);
        let chips = terms(&track);
        assert_eq!(chips.len(), 3);
        let (group, row, condition) = chips.iter().find(|t| t.text == "UDP").unwrap().key;
        let after = rules::remove_track_filter_term(&track, group, row, condition).unwrap();
        assert_eq!(
            after,
            PacketFilterSet::new(FilterMode::All, vec![term("TCP")])
                .unwrap()
                .intersect(&extra)
        );
        assert!(rules::remove_track_filter_term(&extra, 0, 0, 0).is_none());
    }
}
