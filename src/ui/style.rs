//! Тема, элементы управления и представление статистики.

use eframe::egui::*;
use vpn_aggregator::stats::{State, Stats};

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
            for (dy, dx) in [(-6., -3.), (0., 4.), (6., -2.)] {
                p.line_segment([c + vec2(-8., dy), c + vec2(8., dy)], st);
                p.circle_filled(c + vec2(dx, dy), 2.6, fg);
            }
        }
        3 => {
            p.line_segment([c + vec2(0., -8.), c + vec2(0., 4.)], st);
            for dx in [-5., 5.] {
                p.line_segment([c + vec2(dx, -1.), c + vec2(0., 4.)], st);
            }
            p.line_segment([c + vec2(-8., 8.), c + vec2(8., 8.)], st);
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

pub fn size(bytes: u64) -> String {
    let units = ["Б", "КиБ", "МиБ", "ГиБ", "ТиБ", "ПиБ", "ЭиБ"];
    if bytes < 1024 {
        return format!("{bytes} Б");
    }
    let mut value = bytes as f64;
    let mut index = 0;
    while value >= 1024. && index + 1 < units.len() {
        value /= 1024.;
        index += 1;
    }
    format!("{value:.2} {}", units[index])
}

fn handshake_time(seconds: u64) -> Option<(String, String)> {
    let local = chrono::DateTime::from_timestamp(i64::try_from(seconds).ok()?, 0)?
        .with_timezone(&chrono::Local);
    let elapsed = (chrono::Local::now() - local).num_seconds().max(0);
    let age = match elapsed {
        0..=59 => format!("{elapsed} с назад"),
        60..=3599 => format!("{} мин назад", elapsed / 60),
        _ => local.format("%d.%m.%Y").to_string(),
    };
    Some((local.format("%H:%M:%S").to_string(), age))
}

pub fn traffic(ui: &mut Ui, stats: Option<Stats>) {
    ui.columns(3, |cols| {
        label(&mut cols[0], "Последний handshake");
        let (time, age) = stats
            .and_then(|s| s.handshake)
            .and_then(handshake_time)
            .unwrap_or_else(|| {
                (
                    "—".into(),
                    if stats.is_some() {
                        "Ещё не было"
                    } else {
                        "Нет данных"
                    }
                    .into(),
                )
            });
        title(&mut cols[0], &time);
        label(&mut cols[0], age);
        for (i, name, n) in [
            (1, "Получено", stats.map(|s| s.rx)),
            (2, "Отправлено", stats.map(|s| s.tx)),
        ] {
            label(&mut cols[i], name);
            let value = n.map(size).unwrap_or_else(|| "—".into());
            title(&mut cols[i], &value);
            if let Some(bytes) = n {
                label(&mut cols[i], format!("{bytes} байт"));
            }
        }
    });
}

fn status_text(active: bool, stats: Option<Stats>) -> &'static str {
    if !active {
        return "Отключено";
    }
    let Some(s) = stats else {
        return "Нет данных WireGuard";
    };
    match s.state {
        State::Established => "Подключено",
        State::Expired => "Handshake устарел",
        State::Idle if s.tx > 0 => "Нет ответа",
        State::Idle => "Ожидание handshake",
    }
}

pub fn status(ui: &mut Ui, active: bool, stats: Option<Stats>) {
    let text = status_text(active, stats);
    let (color, fill) = if !active {
        (MUTED, Color32::from_rgb(229, 236, 243))
    } else if stats.is_some_and(|s| s.state == State::Established) {
        (TEAL, Color32::from_rgb(217, 245, 236))
    } else {
        (
            Color32::from_rgb(133, 76, 8),
            Color32::from_rgb(255, 239, 209),
        )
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

#[test]
fn dashboard_status_and_units() {
    assert_eq!(size(1023), "1023 Б");
    assert_eq!(size(1536), "1.50 КиБ");
    assert_eq!(size(1 << 32), "4.00 ГиБ");
    assert_eq!(status_text(false, None), "Отключено");
    assert_eq!(status_text(true, None), "Нет данных WireGuard");
    let s = Stats {
        state: State::Established,
        handshake: Some(1700000000),
        rx: 1,
        tx: 2,
    };
    assert_eq!(status_text(true, Some(s)), "Подключено");
    let mut waiting = Stats {
        state: State::Idle,
        handshake: None,
        tx: 0,
        rx: 0,
    };
    assert_eq!(status_text(true, Some(waiting)), "Ожидание handshake");
    waiting.tx = 1;
    assert_eq!(status_text(true, Some(waiting)), "Нет ответа");
    assert_eq!(
        status_text(
            true,
            Some(Stats {
                state: State::Expired,
                ..s
            })
        ),
        "Handshake устарел"
    );
}
