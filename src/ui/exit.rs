//! Скрытие окна, подтверждение выхода и ожидание сетевых операций.

use super::*;
use crate::app::task::finish_shutdown;
use std::time::Duration;

impl App {
    pub(super) fn begin_exit(&mut self) {
        instance::begin_exit();
        self.confirm_exit = false;
        if let Some(tray) = &self.tray {
            tray.update(&self.settings, true);
        }
        let session = self.session.take().map(|s| s.tunnel);
        let task = self.task.take();
        self.exiting = Some(std::thread::spawn(move || finish_shutdown(session, task)));
    }

    pub(super) fn exit_frame(&mut self, ctx: &Context) -> bool {
        let tray_exit = self.tray.as_ref().is_some_and(tray::Tray::exit_requested);
        self.handle_exit(ctx, tray_exit, |tray| tray.is_some_and(tray::Tray::hide))
    }

    pub(super) fn handle_exit(
        &mut self,
        ctx: &Context,
        tray_exit: bool,
        hide: impl FnOnce(Option<&tray::Tray>) -> bool,
    ) -> bool {
        let close = ctx.input(|i| i.viewport().close_requested());
        if self.exiting.is_none() {
            if !tray_exit {
                if close {
                    ctx.send_viewport_cmd(ViewportCommand::CancelClose);
                    self.confirm_exit = !hide(self.tray.as_ref());
                }
                // A hidden window may only get this frame to collect a worker result.
                return false;
            }
            self.begin_exit();
        }
        if self.exiting.as_ref().is_some_and(|job| job.is_finished()) {
            if !close {
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
        } else {
            if close {
                ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            }
            ctx.request_repaint_after(Duration::from_millis(40));
            CentralPanel::default().show(ctx, |ui| {
                ui.centered_and_justified(|ui| ui.heading("Завершаем работу VPN…"));
            });
        }
        true
    }

    pub(super) fn confirm_exit_without_tray(&mut self, ctx: &Context) {
        let response = Modal::new(Id::new("exit_without_tray")).show(ctx, |ui| {
            title(ui, "Значок в трее недоступен");
            label(ui, "Завершить работу приложения?");
            ui.horizontal(|ui| {
                if secondary(ui, "Отмена") {
                    ui.close();
                }
                if ui.button(RichText::new(EXIT_LABEL).color(RED)).clicked() {
                    self.begin_exit();
                    ctx.request_repaint();
                }
            });
        });
        if response.should_close() {
            self.confirm_exit = false;
        }
    }

    pub(super) fn shutdown(&mut self) -> Result<()> {
        let result = if let Some(job) = self.exiting.take() {
            job.join()
                .map_err(|_| anyhow::anyhow!("Поток отключения прерван"))?
        } else {
            finish_shutdown(self.session.take().map(|s| s.tunnel), self.task.take())
        };
        self.tray = None;
        result
    }
}
