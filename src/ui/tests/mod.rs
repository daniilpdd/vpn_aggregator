//! Вспомогательные функции для тестов egui.

mod exit;
mod workflow;

use super::*;
use std::{sync::mpsc, time::Duration};

fn click_test_button(ctx: &Context, caption: &str, mut draw: impl FnMut(&Context)) {
    let mut frame = |events| {
        ctx.run(
            RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(960., 680.))),
                events,
                ..Default::default()
            },
            &mut draw,
        )
    };
    // A modal needs a sizing pass before its buttons can be located.
    frame(vec![]);
    let output = frame(vec![]);
    let pos = output
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            Shape::Text(t) if t.galley.text() == caption => Some(t.visual_bounding_rect().center()),
            _ => None,
        })
        .unwrap();
    for pressed in [true, false] {
        frame(vec![
            eframe::egui::Event::PointerMoved(pos),
            eframe::egui::Event::PointerButton {
                pos,
                button: PointerButton::Primary,
                pressed,
                modifiers: Modifiers::NONE,
            },
        ]);
    }
}

fn close_input() -> RawInput {
    let mut input = RawInput::default();
    input
        .viewports
        .get_mut(&ViewportId::ROOT)
        .unwrap()
        .events
        .push(ViewportEvent::Close);
    input
}

fn focus_input(focused: bool) -> RawInput {
    RawInput {
        focused,
        events: vec![eframe::egui::Event::WindowFocused(focused)],
        ..Default::default()
    }
}

fn queued_task(event: Event) -> Task {
    Task::completed(Operation::Lifecycle("test"), Ok(event))
}
