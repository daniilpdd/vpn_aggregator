use eframe::egui::*;

pub const CANVAS: Color32 = Color32::from_rgb(244, 247, 250);
pub const NAV: Color32 = Color32::from_rgb(19, 32, 49);
pub const INK: Color32 = Color32::from_rgb(23, 39, 59);
pub const MUTED: Color32 = Color32::from_rgb(81, 100, 122);
pub const LINE: Color32 = Color32::from_rgb(216, 225, 233);
pub const TEAL: Color32 = Color32::from_rgb(0, 116, 104);
pub const MINT: Color32 = Color32::from_rgb(87, 229, 199);
pub const RED: Color32 = Color32::from_rgb(174, 49, 62);

pub fn theme(ctx: &Context) {
    let mut style = Style {
        visuals: Visuals::light(),
        ..Default::default()
    };
    style.visuals.override_text_color = Some(INK);
    style.visuals.extreme_bg_color = CANVAS;
    style.visuals.selection.bg_fill = Color32::from_rgb(171, 231, 221);
    style.visuals.widgets.inactive.bg_stroke = Stroke::new(1_f32, LINE);
    style.visuals.widgets.hovered.bg_stroke = Stroke::new(1_f32, TEAL);
    style.spacing.item_spacing = vec2(9., 10.);
    style.spacing.button_padding = vec2(12., 8.);
    style.spacing.interact_size.y = 30.;
    style
        .text_styles
        .insert(TextStyle::Body, FontId::proportional(15.));
    style
        .text_styles
        .insert(TextStyle::Button, FontId::proportional(15.));
    style
        .text_styles
        .insert(TextStyle::Monospace, FontId::monospace(14.));
    ctx.set_style(style);
}

pub fn card(ui: &mut Ui, body: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(Color32::WHITE)
        .stroke(Stroke::new(1_f32, LINE))
        .corner_radius(12)
        .inner_margin(18)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            body(ui);
        });
}
pub fn label(ui: &mut Ui, text: impl Into<String>) {
    ui.label(RichText::new(text).size(14.).color(MUTED));
}
pub fn title(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(19.).strong());
}
pub fn primary(ui: &mut Ui, text: &str) -> bool {
    ui.add(
        Button::new(RichText::new(text).color(Color32::WHITE))
            .fill(TEAL)
            .corner_radius(7),
    )
    .clicked()
}
pub fn secondary(ui: &mut Ui, text: &str) -> bool {
    ui.add(
        Button::new(RichText::new(text).color(TEAL))
            .fill(CANVAS)
            .stroke(Stroke::new(1_f32, LINE))
            .corner_radius(7),
    )
    .clicked()
}
pub fn remove(ui: &mut Ui) -> bool {
    ui.add(Button::new(RichText::new("Убрать").size(14.).color(RED)).frame(false))
        .clicked()
}
pub fn brand(ui: &mut Ui) {
    let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 52.), Sense::hover());
    let p = ui.painter();
    let c = r.left_center() + vec2(18., 0.);
    p.rect_filled(Rect::from_center_size(c, vec2(36., 36.)), 10, MINT);
    for dy in [-5., 4.] {
        p.line_segment(
            [c + vec2(-9., dy - 2.), c + vec2(0., dy + 3.)],
            Stroke::new(3_f32, NAV),
        );
        p.line_segment(
            [c + vec2(0., dy + 3.), c + vec2(9., dy - 2.)],
            Stroke::new(3_f32, NAV),
        );
    }
    p.text(
        c + vec2(30., -9.),
        Align2::LEFT_CENTER,
        "VPN",
        FontId::proportional(18.),
        Color32::WHITE,
    );
    p.text(
        c + vec2(30., 10.),
        Align2::LEFT_CENTER,
        "Aggregator",
        FontId::proportional(16.),
        MINT,
    );
}
pub fn nav(ui: &mut Ui, index: usize, name: &str, selected: bool) -> bool {
    let (r, res) = ui.allocate_exact_size(vec2(ui.available_width(), 43.), Sense::click());
    let p = ui.painter();
    let fg = if selected {
        MINT
    } else {
        Color32::from_rgb(201, 215, 230)
    };
    if selected || res.hovered() {
        p.rect_filled(
            r,
            8,
            if selected {
                Color32::from_rgb(32, 64, 76)
            } else {
                INK
            },
        );
    }
    let c = r.left_center() + vec2(22., 0.);
    let st = Stroke::new(1.6_f32, fg);
    match index {
        0 => {
            p.circle_stroke(c, 7., st);
            p.circle_filled(c, 3., fg);
        }
        1 => {
            for dy in [-6., 0., 6.] {
                p.circle_filled(c + vec2(-7., dy), 1.4, fg);
                p.line_segment([c + vec2(-2., dy), c + vec2(8., dy)], st);
            }
        }
        2 => {
            p.circle_stroke(c, 8., st);
            p.line_segment([c - vec2(8., 0.), c + vec2(8., 0.)], st);
            p.add(Shape::ellipse_stroke(c, vec2(3.5, 8.), st));
        }
        _ => {
            for dx in [-4.5, 4.5] {
                for dy in [-4.5, 4.5] {
                    p.rect_stroke(
                        Rect::from_center_size(c + vec2(dx, dy), vec2(6., 6.)),
                        1,
                        st,
                        StrokeKind::Middle,
                    );
                }
            }
        }
    }
    p.text(
        c + vec2(21., 0.),
        Align2::LEFT_CENTER,
        name,
        FontId::proportional(15.5),
        fg,
    );
    res.on_hover_cursor(CursorIcon::PointingHand).clicked()
}

pub fn status(ui: &mut Ui, active: bool) {
    let (color, fill, text) = if active {
        (TEAL, Color32::from_rgb(217, 245, 236), "Туннель запущен")
    } else {
        (MUTED, Color32::from_rgb(229, 236, 243), "Отключено")
    };
    Frame::new()
        .fill(fill)
        .corner_radius(16)
        .inner_margin(Margin::symmetric(11, 5))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(8., 8.), Sense::hover());
                ui.painter().circle_filled(r.center(), 4., color);
                ui.label(RichText::new(text).color(color).size(14.));
            });
        });
}
