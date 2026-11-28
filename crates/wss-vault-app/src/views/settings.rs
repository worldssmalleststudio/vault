use iced::widget::{
    Space, button, column, container, horizontal_rule, row, scrollable, text, text_input,
};
use iced::{Alignment, Element, Length};

use crate::app::{Message, WssVaultApp};
use crate::theme::{
    FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, ThemeMode, chip_button, elevated_card_container,
    ghost_button, hairline_rule, modal_card_container, primary_button, scrollable_style,
    secondary_button, text_input_style,
};
use crate::views::{
    SECRET_INPUT_LINE_HEIGHT, clipped_input, error_banner, field_label, ok_banner, redraw_guarded,
    section_heading,
};

pub fn view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let f = &app.settings_form;
    let s = &app.snapshot.settings;

    let header = row![
        column![
            text("Vault & Security Settings")
                .size(17)
                .font(FONT_SEMIBOLD)
                .color(p.ink_primary()),
            text("Auto-lock, clipboard hygiene, appearance, and master passphrase")
                .size(11)
                .color(p.ink_secondary()),
        ]
        .spacing(2)
        .width(Length::Fill),
        button(text("×").size(16))
            .padding([4, 10])
            .style(ghost_button(mode))
            .on_press(Message::CloseModal),
    ]
    .align_y(Alignment::Center);

    let vault_info = container(
        column![
            section_heading(mode, "ACTIVE VAULT"),
            field_label(mode, "File Path"),
            text(app.snapshot.file_path.as_deref().unwrap_or("—"))
                .size(12)
                .font(FONT_MONO)
                .color(p.ink_primary()),
            field_label(mode, "Encryption Profile"),
            text(
                app.snapshot
                    .kdf_summary
                    .as_deref()
                    .unwrap_or("Argon2id (64 MiB, t=3, p=4) + XChaCha20-Poly1305")
            )
            .size(12)
            .font(FONT_MONO)
            .color(p.ink_secondary()),
        ]
        .spacing(5),
    )
    .width(Length::Fill)
    .padding(14)
    .style(elevated_card_container(mode));

    let appearance = container(
        row![
            column![
                section_heading(mode, "APPEARANCE"),
                text(match mode {
                    ThemeMode::Dark => "Matte Carbon Dark (#111113 + Signal Yellow)",
                    ThemeMode::Light => "Porcelain Light (#F7F7F5 + Signal Yellow)",
                })
                .size(12)
                .color(p.ink_secondary()),
            ]
            .spacing(3)
            .width(Length::Fill),
            button(
                text(match mode {
                    ThemeMode::Dark => "Switch to Porcelain Light",
                    ThemeMode::Light => "Switch to Matte Carbon Dark",
                })
                .size(12)
                .font(FONT_MEDIUM),
            )
            .padding([8, 12])
            .style(secondary_button(mode))
            .on_press(Message::ToggleTheme),
        ]
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding(14)
    .style(elevated_card_container(mode));

    let timers = container(
        column![
            section_heading(mode, "AUTO-LOCK & CLIPBOARD"),
            field_label(mode, "Idle Auto-Lock Timeout"),
            row![
                lock_chip(mode, "1 min", 1, s.auto_lock_minutes),
                lock_chip(mode, "5 min", 5, s.auto_lock_minutes),
                lock_chip(mode, "15 min", 15, s.auto_lock_minutes),
                lock_chip(mode, "30 min", 30, s.auto_lock_minutes),
                lock_chip(mode, "Never", 0, s.auto_lock_minutes),
            ]
            .spacing(6),
            field_label(mode, "Smart Clipboard Auto-Clear"),
            row![
                clip_chip(mode, "10s", 10, s.clipboard_clear_seconds),
                clip_chip(mode, "20s", 20, s.clipboard_clear_seconds),
                clip_chip(mode, "30s", 30, s.clipboard_clear_seconds),
                clip_chip(mode, "60s", 60, s.clipboard_clear_seconds),
            ]
            .spacing(6),
        ]
        .spacing(8),
    )
    .width(Length::Fill)
    .padding(14)
    .style(elevated_card_container(mode));

    let passphrase_card = container(
        column![
            section_heading(mode, "CHANGE MASTER PASSPHRASE"),
            redraw_guarded(
                clipped_input(
                    mode,
                    text_input("Current master passphrase", &f.current_passphrase)
                        .secure(true)
                        .size(12)
                        .line_height(SECRET_INPUT_LINE_HEIGHT)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::SettingsCurrentPassChanged),
                ),
                true,
                &f.current_passphrase,
            ),
            redraw_guarded(
                clipped_input(
                    mode,
                    text_input("New master passphrase (min 8 chars)", &f.new_passphrase)
                        .secure(true)
                        .size(12)
                        .line_height(SECRET_INPUT_LINE_HEIGHT)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::SettingsNewPassChanged),
                ),
                true,
                &f.new_passphrase,
            ),
            redraw_guarded(
                clipped_input(
                    mode,
                    text_input("Confirm new master passphrase", &f.confirm_passphrase)
                        .secure(true)
                        .size(12)
                        .line_height(SECRET_INPUT_LINE_HEIGHT)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::SettingsConfirmPassChanged),
                ),
                true,
                &f.confirm_passphrase,
            ),
            button(text("Re-encrypt Vault with New Passphrase").size(12).font(FONT_SEMIBOLD))
                .padding([8, 14])
                .style(primary_button(mode))
                .on_press(Message::SettingsChangePassSubmit),
        ]
        .spacing(8),
    )
    .width(Length::Fill)
    .padding(14)
    .style(elevated_card_container(mode));

    let mut body = column![vault_info, appearance, timers, passphrase_card]
        .spacing(12)
        .width(Length::Fill);

    if let Some(ref ok) = f.status_message {
        body = body.push(ok_banner(mode, ok.clone()));
    }
    if let Some(ref err) = f.error {
        body = body.push(error_banner(mode, err.clone()));
    }

    let footer = row![
        Space::with_width(Length::Fill),
        button(text("Close").size(12).font(FONT_MEDIUM))
            .padding([8, 14])
            .style(secondary_button(mode))
            .on_press(Message::CloseModal),
    ];

    container(
        column![
            header,
            horizontal_rule(1).style(hairline_rule(mode)),
            scrollable(body.padding([0, 6]))
                .height(Length::Fill)
                .style(scrollable_style(mode)),
            horizontal_rule(1).style(hairline_rule(mode)),
            footer,
        ]
        .spacing(12)
        .width(Length::Fill)
        .height(Length::Fill),
    )
    .max_width(600)
    .max_height(660)
    .width(Length::Fill)
    .height(Length::Fill)
    .padding(20)
    .style(modal_card_container(mode))
    .into()
}

fn lock_chip<'a>(mode: ThemeMode, label: &'a str, mins: u32, current: u32) -> Element<'a, Message> {
    button(text(label).size(11).font(FONT_MEDIUM))
        .padding([5, 10])
        .style(chip_button(mode, mins == current))
        .on_press(Message::SettingsAutoLockChanged(mins))
        .into()
}

fn clip_chip<'a>(mode: ThemeMode, label: &'a str, secs: u32, current: u32) -> Element<'a, Message> {
    button(text(label).size(11).font(FONT_MEDIUM))
        .padding([5, 10])
        .style(chip_button(mode, secs == current))
        .on_press(Message::SettingsClipboardSecondsChanged(secs))
        .into()
}
