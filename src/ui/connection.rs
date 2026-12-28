//! Экран подключения, выбор профиля и подтверждение маршрутов.

use super::profiles::picker;
use super::*;
use crate::app::connection;
use vpn_aggregator::engine::KillSwitch;

impl App {
    pub(super) fn dashboard(&mut self, ui: &mut Ui) {
        let Some(p) = self.settings.selected() else {
            if !self.load_failed && self.task.is_none() && primary(ui, "Создать профиль")
            {
                self.switch(Page::Profiles, ui.ctx());
            }
            return;
        };
        let id = p.id;
        let ready = p.config.is_some();
        card(ui, |ui| {
            title(ui, "Профиль");
            ui.add_space(6.);
            ui.horizontal_wrapped(|ui| {
                let chosen = picker(ui, &self.settings, id, "connect-profile");
                if chosen != id {
                    self.select_profile(ui.ctx(), chosen);
                    return;
                }
                if self.session.is_some() {
                    if primary(ui, "Отключить")
                        && let Some(s) = self.session.take()
                    {
                        self.lifecycle(ui.ctx(), "Отключение WireGuardNT", move || {
                            s.tunnel.disconnect()?;
                            Ok(Event::Message("Туннель остановлен.".into()))
                        });
                    }
                } else if ui
                    .add_enabled_ui(ready, |ui| primary(ui, "Подключить"))
                    .inner
                {
                    self.run(ui.ctx(), id, true);
                }
            });
            if !ready {
                label(ui, "Выберите конфигурацию WireGuard на вкладке «Профили».");
            }
        });
        ui.add_space(6.);
        card(ui, |ui| {
            title(ui, "Текущая сессия");
            ui.add_space(6.);
            traffic(ui, self.session.as_ref().and_then(|s| s.tunnel.stats()));
            if let Some(session) = &self.session {
                match session.tunnel.kill_switch() {
                    KillSwitch::Off => {}
                    KillSwitch::Active => {
                        ui.colored_label(
                            TEAL,
                            "Kill Switch включён. Прямой выход для трафика VPN заблокирован.",
                        );
                    }
                    KillSwitch::NoTunnel => {
                        ui.colored_label(RED, "Нет данных адаптера. Kill Switch сохраняет блокировку. Кнопка «Отключить» снимет её.");
                    }
                    KillSwitch::Unverified => {
                        ui.colored_label(
                            RED,
                            "Не удалось проверить Kill Switch. Трафик может идти напрямую.",
                        );
                    }
                }
            }
            if let Some(text) = self.session.as_ref().and_then(|s| s.tunnel.warning) {
                ui.colored_label(RED, text);
            }
        });
    }
    pub(super) fn select_profile(&mut self, ctx: &Context, id: u64) {
        self.request_selection(ctx, id, store::save);
    }
    pub(super) fn request_selection(
        &mut self,
        ctx: &Context,
        id: u64,
        save: impl FnOnce(&Profiles) -> Result<()> + Send + 'static,
    ) {
        if self.task.is_some()
            || self.confirm_exit
            || self.load_failed
            || self.review.is_some()
            || self.deleting.is_some()
            || self.confirm_delete
            || Some(id) == self.settings.selected
            || self.settings.get(id).is_err()
        {
            return;
        }
        let next = self.settings.clone();
        let reconnect = self.session.is_some();
        self.switching = Some(id);

        self.lifecycle(ctx, "Подготовка профиля", move || {
            connection::select(next, id, reconnect, save)
        });
    }

    pub(super) fn start_plan(&mut self, ctx: &Context, plan: engine::Plan) {
        let Some(id) = self.switching else {
            self.lifecycle(ctx, "Запуск туннеля", move || {
                Ok(Event::Connected(plan.connect()?))
            });
            return;
        };
        let next = self.settings.clone();
        let current = self.session.take();

        self.lifecycle(ctx, "Переключение туннеля", move || {
            connection::switch(next, id, current, plan)
        });
    }

    pub(super) fn run(&mut self, ctx: &Context, id: u64, activate: bool) {
        let settings = self.settings.clone();
        self.lifecycle(
            ctx,
            if activate {
                "Запуск туннеля"
            } else {
                "Проверка конфигурации"
            },
            move || connection::run(&settings, id, activate),
        );
    }

    pub(super) fn review_routes(&mut self, ctx: &Context) {
        let Some(plan) = self.review.as_deref() else {
            return;
        };
        let Some(routes) = plan.profile_routes() else {
            return;
        };
        let response = Modal::new(Id::new("profile_routes")).show(ctx, |ui| {
            ui.set_width(440.);
            title(ui, "Подключиться по правилам профиля?");
            if let Some(id) = self.switching {
                label(ui, format!("Профиль «{}». До подтверждения действует прежний туннель.", self.settings.get(id).unwrap().name));
            }
            label(ui, "Нет активных правил. Сети из AllowedIPs действуют для всех программ. Выключенные списки не исключают адреса из этих сетей.");
            if let Some(text) = &plan.profile_summary {
                ui.label(text);
            }
            if let Some(text) = plan.warning {
                ui.colored_label(RED, text);
            }
            show_nets(ui, routes);
            ui.horizontal(|ui| {
                if secondary(ui, "Отмена") {
                    ui.close();
                }
                primary(ui, "Подключить по профилю")
            }).inner
        });
        if response.inner {
            let plan = self.review.take().unwrap();
            self.start_plan(ctx, *plan);
        } else if response.should_close() {
            self.switching = None;
            self.review = None;
        }
    }
}
