//! Exercise actual egui geometry. TextEdit's returned rect omits its margin,
//! so compare the registered pointer targets, including the field's border.
use super::{configure, controls, metrics::Size, surfaces, Disclosure};
use eframe::egui::{self, vec2, Context, Pos2, Rect};

fn draw(ctx: &Context, width: f32, scale: f32, render: impl Fn(&mut egui::Ui)) {
    let mut input = egui::RawInput {
        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(width, 500.))),
        ..Default::default()
    };
    input
        .viewports
        .get_mut(&egui::ViewportId::ROOT)
        .unwrap()
        .native_pixels_per_point = Some(scale);
    let _ = ctx.run(input, |ctx| {
        egui::CentralPanel::default()
            .frame(egui::Frame::new())
            .show(ctx, |ui| render(ui));
    });
}

fn verify_edges(reference: Rect, control: Rect, pixels: f32) {
    for (a, b) in [
        (reference.top(), control.top()),
        (reference.bottom(), control.bottom()),
    ] {
        assert!(
            (a - b).abs() * pixels <= 1.05,
            "{reference:?} vs {control:?} at {pixels} px/pt"
        );
    }
}

#[test]
fn chrome_fields_actions_combos_and_menus_share_click_boundaries() {
    for pixels in [1., 1.25, 1.75, 2., 2.2, 2.6] {
        let ctx = Context::default();
        ctx.style_mut(configure);
        // A field can have an empty hint, a cursor, or a very long host name.
        for default in ["", "remote.example:35207", &"z".repeat(128)] {
            draw(&ctx, 740., pixels, |ui| {
                for size in [Size::Regular, Size::Compact] {
                    ui.horizontal(|ui| {
                        size.apply(ui.spacing_mut());
                        let button = ui.add(size.button("Start"));
                        assert!((button.rect.height() - size.height()).abs() * pixels <= 1.);
                        let value = ui.add(
                            size.field(&mut default.to_owned())
                                .desired_width(130.)
                                .hint_text("Search"),
                        );
                        let field = ctx.read_response(value.id).unwrap();
                        let combo = controls::combo(ui.next_auto_id())
                            .width(70.)
                            .selected_text("TCP")
                            .show_ui(ui, |ui| {
                                ui.label("UDP");
                            })
                            .response;
                        let toggle = Disclosure::new("More", size).show(ui, false);
                        let menu = Disclosure::new("File", size).menu(ui, |_| {});
                        let status = controls::text_menu(ui, "Status", |_| {}).response;
                        let disabled = ui.add_enabled(false, size.button("Save"));
                        for item in [&field, &combo, &toggle, &menu, &status, &disabled] {
                            verify_edges(button.rect, item.rect, pixels);
                            assert!(item.interact_rect.width() >= item.rect.width() - 0.5);
                        }
                        let close = if size == Size::Compact {
                            Some(controls::dismiss(ui, "Clear"))
                        } else {
                            None
                        };
                        if let Some(close) = close {
                            verify_edges(button.rect, close.rect, pixels);
                        }
                    });
                }
            });
        }
    }
}

#[test]
fn section_headers_keep_their_bounds_when_opened() {
    for scale in [1., 1.25, 1.75, 2., 2.2, 2.6] {
        let ctx = Context::default();
        ctx.style_mut(configure);
        for size in [Size::Regular, Size::Compact] {
            let previous = std::cell::Cell::new(None);
            for open in [false, true, false] {
                draw(&ctx, 380., scale, |ui| {
                    size.apply(ui.spacing_mut());
                    let header = super::section(ui, "Connection details")
                        .open(Some(open))
                        .show(ui, |ui| ui.label("Local capture"))
                        .header_response;
                    assert!((header.rect.height() - size.height()).abs() * scale <= 1.05);
                    if let Some(old) = previous.replace(Some(header.rect)) {
                        verify_edges(old, header.rect, scale);
                    }
                });
            }
        }
    }
}

#[test]
fn chrome_exclusive_choices_use_one_row_even_in_a_narrow_form() {
    let ctx = Context::default();
    ctx.style_mut(configure);
    let options = [
        (10, "Record selected packets"),
        (11, "Stop after saving"),
        (12, "Cancel"),
    ];
    for pixels in [1., 2.6] {
        for width in [92., 156., 270., 680.] {
            draw(&ctx, width, pixels, |ui| {
                let mut active = 10;
                let bounds = ui
                    .scope(|ui| controls::choices(ui, &mut active, &options))
                    .response
                    .rect;
                assert_eq!(active, 10);
                assert!(
                    (bounds.height() - Size::Regular.height()).abs() * pixels <= 1.05,
                    "wrapped: {:?}",
                    bounds
                );
                assert!(bounds.right() <= width + 1., "overflow: {:?}", bounds);
            });
        }
    }
}

#[test]
fn chrome_confirmation_footer_wraps_whole_actions_instead_of_truncating_buttons() {
    let ctx = Context::default();
    ctx.style_mut(configure);
    for pixels in [1., 1.5, 2.6] {
        draw(&ctx, 223., pixels, |ui| {
            let targets = surfaces::actions(ui, |ui| {
                ["Cancel", "Stop and save", "Record in background"]
                    .map(|label| ui.add(controls::control_button(label)).rect)
            });
            verify_edges(targets[0], targets[1], pixels);
            assert!(targets[2].top() >= targets[1].bottom());
            for rect in targets {
                assert!(rect.right() <= 223. && rect.width() > 0.);
                assert!((rect.height() - Size::Regular.height()).abs() * pixels <= 1.);
            }
        });
    }
}
