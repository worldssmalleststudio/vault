use iced::widget::{
    button, column, container, horizontal_rule, row, scrollable, text, text_input,
};
use iced::{Alignment, Element, Length, Padding};

use crate::app::{Message, WssVaultApp};
use crate::theme::{
    FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, ThemeMode, canvas_container, card_container,
    chip_button, hairline_rule, primary_button, scrollable_style, secondary_button,
    segmented_bar_container, segmented_item_button, text_input_style,
};
use crate::views::{
    SECRET_INPUT_LINE_HEIGHT, clipped_input, error_banner, field_label, ok_banner, redraw_guarded,
    section_heading,
};

const UI_SCALE_PRESETS: &[(&str, f64)] = &[
    ("90%", 0.90),
    ("95%", 0.95),
    ("100%", 1.00),
    ("110%", 1.10),
];

pub fn view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let f = &app.settings_form;
    let s = &app.snapshot.settings;
    let current_scale = app.prefs.effective_ui_scale();

    let header = column![
        text("Settings")
            .size(18)
            .font(FONT_SEMIBOLD)
            .color(p.ink_primary()),
        text("Interface scale, appearance, auto-lock, smart clipboard hygiene, and master passphrase.")
            .size(12.5)
            .color(p.ink_secondary()),
    ]
    .spacing(4);

    // Grouped Hairline Appearance & Interface Scale Card
    let theme_row = container(
        row![
            column![
                text("Theme")
                    .size(13)
                    .font(FONT_MEDIUM)
                    .color(p.ink_primary()),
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
            .padding([7, 12])
            .style(secondary_button(mode))
            .on_press(Message::ToggleTheme),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([12, 16]);

    let mut scale_seg_row = row![].spacing(2).align_y(Alignment::Center);
    for &(label, preset) in UI_SCALE_PRESETS {
        let active = (current_scale - preset).abs() < 0.005;
        scale_seg_row = scale_seg_row.push(
            button(text(label).size(12).font(FONT_MEDIUM))
                .padding([6, 11])
                .style(segmented_item_button(mode, active))
                .on_press(Message::SettingsUiScaleChanged(preset)),
        );
    }

    let scale_row = container(
        row![
            column![
                text("Interface Scale")
                    .size(13)
                    .font(FONT_MEDIUM)
                    .color(p.ink_primary()),
                text("Adjust overall UI density live — takes effect immediately with no restart.")
                    .size(12)
                    .color(p.ink_secondary()),
            ]
            .spacing(3)
            .width(Length::Fill),
            container(scale_seg_row)
                .padding(3)
                .style(segmented_bar_container(mode)),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([12, 16]);

    let portable_mode = app.is_portable_mode();
    let favicons_on = app.effective_fetch_favicons();
    let cached_count = app.favicons.cached_disk_count();

    let favicon_subtitle = if portable_mode {
        "Disabled automatically in Portable USB Mode so zero icon cache files are written to this host. Built-in offline brand icons stay active.".to_string()
    } else if cached_count > 0 {
        format!(
            "Fetches icons for sites not in the built-in offline pack using root domain only (cached locally, zero paths or credentials sent) · {cached_count} cached."
        )
    } else {
        "Fetches icons for sites not in the built-in offline pack using root domain only (cached locally, zero paths or credentials sent).".to_string()
    };

    let off_btn = {
        let b = button(text("Off").size(12).font(FONT_MEDIUM))
            .padding([6, 11])
            .style(segmented_item_button(mode, !favicons_on));
        if portable_mode {
            b
        } else {
            b.on_press(Message::SettingsFetchFaviconsToggled(false))
        }
    };
    let on_btn = {
        let b = button(text("On").size(12).font(FONT_MEDIUM))
            .padding([6, 11])
            .style(segmented_item_button(mode, favicons_on));
        if portable_mode {
            b
        } else {
            b.on_press(Message::SettingsFetchFaviconsToggled(true))
        }
    };

    let clear_cache_btn = {
        let b = button(text("Clear icon cache").size(11.5).font(FONT_MEDIUM))
            .padding([6, 10])
            .style(secondary_button(mode));
        if portable_mode {
            b
        } else {
            b.on_press(Message::SettingsClearFaviconCache)
        }
    };

    let favicons_row = container(
        row![
            column![
                text("Load website favicons")
                    .size(13)
                    .font(FONT_MEDIUM)
                    .color(p.ink_primary()),
                text(favicon_subtitle)
                    .size(12)
                    .color(p.ink_secondary()),
            ]
            .spacing(3)
            .width(Length::Fill),
            row![
                container(row![off_btn, on_btn].spacing(2).align_y(Alignment::Center))
                    .padding(3)
                    .style(segmented_bar_container(mode)),
                clear_cache_btn,
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([12, 16]);

    let appearance = container(
        column![
            theme_row,
            horizontal_rule(1).style(hairline_rule(mode)),
            scale_row,
            horizontal_rule(1).style(hairline_rule(mode)),
            favicons_row,
        ]
        .width(Length::Fill),
    )
    .width(Length::Fill)
    .style(card_container(mode));

    let vault_info = container(
        column![
            section_heading(mode, "Active Vault"),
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
        .spacing(6),
    )
    .width(Length::Fill)
    .padding([14, 16])
    .style(card_container(mode));

    let timers = container(
        column![
            section_heading(mode, "Auto-Lock & Clipboard"),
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
    .padding([14, 16])
    .style(card_container(mode));

    let passphrase_card = container(
        column![
            section_heading(mode, "Change Master Passphrase"),
            redraw_guarded(
                clipped_input(
                    mode,
                    text_input("Current master passphrase", &f.current_passphrase)
                        .secure(true)
                        .size(12.5)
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
                        .size(12.5)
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
                        .size(12.5)
                        .line_height(SECRET_INPUT_LINE_HEIGHT)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::SettingsConfirmPassChanged),
                ),
                true,
                &f.confirm_passphrase,
            ),
            button(
                text("Re-encrypt Vault with New Passphrase")
                    .size(12)
                    .font(FONT_SEMIBOLD),
            )
            .padding([7, 14])
            .style(primary_button(mode))
            .on_press(Message::SettingsChangePassSubmit),
        ]
        .spacing(10),
    )
    .width(Length::Fill)
    .padding([14, 16])
    .style(card_container(mode));

    let mut body = column![header, appearance, timers, vault_info, passphrase_card]
        .spacing(16)
        .max_width(840)
        .width(Length::Fill);

    if let Some(ref ok) = f.status_message {
        body = body.push(ok_banner(mode, ok.clone()));
    }
    if let Some(ref err) = f.error {
        body = body.push(error_banner(mode, err.clone()));
    }

    let centered = container(body).width(Length::Fill).align_x(Alignment::Center);

    container(
        scrollable(centered.padding(Padding {
            top: 20.0,
            right: 32.0,
            bottom: 26.0,
            left: 26.0,
        }))
        .height(Length::Fill)
        .style(scrollable_style(mode)),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .style(canvas_container(mode))
    .into()
}

fn lock_chip<'a>(mode: ThemeMode, label: &'a str, mins: u32, current: u32) -> Element<'a, Message> {
    button(text(label).size(11.5).font(FONT_MEDIUM))
        .padding([6, 11])
        .style(chip_button(mode, mins == current))
        .on_press(Message::SettingsAutoLockChanged(mins))
        .into()
}

fn clip_chip<'a>(mode: ThemeMode, label: &'a str, secs: u32, current: u32) -> Element<'a, Message> {
    button(text(label).size(11.5).font(FONT_MEDIUM))
        .padding([6, 11])
        .style(chip_button(mode, secs == current))
        .on_press(Message::SettingsClipboardSecondsChanged(secs))
        .into()
}
