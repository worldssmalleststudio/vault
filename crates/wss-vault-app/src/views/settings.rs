use iced::widget::{
    Space, button, column, container, horizontal_rule, row, text, text_input,
};
use iced::{Alignment, Element, Length};

use crate::app::{Message, WssVaultApp};
use crate::icons::{UiIcon, ui_icon, vault_icon};
use crate::theme::{
    FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, ThemeMode, badge_container, card_container,
    danger_button, hairline_rule, primary_button, secondary_button, segmented_bar_container,
    segmented_item_button, text_input_style, with_alpha,
};
use crate::views::{
    SECRET_INPUT_LINE_HEIGHT, centered_modal_shell, clipped_input, error_banner, field_label,
    ok_banner, pluralize, redraw_guarded, section_heading,
};

const UI_SCALE_PRESETS: &[(&str, f64)] = &[
    ("90%", 0.90),
    ("95%", 0.95),
    ("100%", 1.00),
    ("110%", 1.10),
];

const AUTO_LOCK_PRESETS: &[(&str, u32)] = &[
    ("5m", 300),
    ("15m", 900),
    ("30m", 1800),
    ("1h", 3600),
    ("Never", 0),
];

const CLIPBOARD_CLEAR_PRESETS: &[(&str, u64)] = &[
    ("20s", 20),
    ("30s", 30),
    ("60s", 60),
    ("2m", 120),
    ("Never", 0),
];

pub fn view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let f = &app.settings_form;
    let current_scale = app.prefs.effective_ui_scale();
    let auto_lock_secs = app.prefs.auto_lock_seconds;
    let clipboard_secs = app.prefs.clipboard_clear_seconds;
    let pin_enabled = app.vault.is_quick_pin_enabled();

    let header = column![
        text("Settings")
            .size(16)
            .font(FONT_SEMIBOLD)
            .color(p.ink_primary()),
        text("Security, Quick PIN, auto-lock, clipboard hygiene, appearance, and vaults.")
            .size(12)
            .color(p.ink_secondary()),
    ]
    .spacing(3);

    // =========================================================================
    // 1. SECURITY CARD (Quick PIN, Idle Auto-Lock, Clipboard Auto-Clear)
    // =========================================================================
    let pin_badge = if pin_enabled {
        container(
            text("Enabled · RAM only")
                .size(10.5)
                .font(FONT_MEDIUM)
                .color(p.status_ok()),
        )
        .padding([3, 9])
        .style(badge_container(
            p.status_ok_tint(),
            p.status_ok(),
            with_alpha(p.status_ok(), 0.35),
        ))
    } else {
        container(
            text("Off")
                .size(10.5)
                .font(FONT_MEDIUM)
                .color(p.ink_muted()),
        )
        .padding([3, 9])
        .style(badge_container(
            p.canvas(),
            p.ink_muted(),
            p.border_subtle(),
        ))
    };

    let mut quick_pin_col = column![
        row![
            column![
                text("Quick PIN Unlock")
                    .size(13)
                    .font(FONT_MEDIUM)
                    .color(p.ink_primary()),
                text("6+ digit PIN kept strictly in RAM (never written to disk). Clears on app exit or after 3 wrong attempts.")
                    .size(11.5)
                    .color(p.ink_secondary()),
            ]
            .spacing(3)
            .width(Length::Fill),
            pin_badge,
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    ]
    .spacing(10)
    .width(Length::Fill);

    if pin_enabled {
        quick_pin_col = quick_pin_col.push(
            row![
                button(text("Disable Quick PIN").size(12).font(FONT_MEDIUM))
                    .padding([7, 12])
                    .style(secondary_button(mode))
                    .on_press(Message::SettingsDisablePin),
                button(
                    row![
                        ui_icon(UiIcon::Lock, 12.0, p.status_danger()),
                        text("Full Lock Now").size(12).font(FONT_MEDIUM),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                )
                .padding([7, 12])
                .style(danger_button(mode))
                .on_press(Message::FullLockVault),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        );
    } else {
        let mut enable_btn = button(
            text(if f.pin_busy {
                "Enabling…"
            } else {
                "Enable Quick PIN"
            })
            .size(12)
            .font(FONT_SEMIBOLD),
        )
        .padding([7, 13])
        .style(primary_button(mode));
        if !f.pin_busy {
            enable_btn = enable_btn.on_press(Message::SettingsEnablePinSubmit);
        }

        quick_pin_col = quick_pin_col.push(
            row![
                redraw_guarded(
                    clipped_input(
                        mode,
                        text_input("New PIN (6+ digits)", &f.pin_input)
                            .secure(true)
                            .font(FONT_MONO)
                            .size(12.5)
                            .line_height(SECRET_INPUT_LINE_HEIGHT)
                            .padding([8, 10])
                            .style(text_input_style(mode))
                            .on_input(Message::SettingsPinChanged)
                            .width(Length::Fill),
                    ),
                    true,
                    &f.pin_input,
                ),
                redraw_guarded(
                    clipped_input(
                        mode,
                        text_input("Confirm PIN", &f.pin_confirm)
                            .secure(true)
                            .font(FONT_MONO)
                            .size(12.5)
                            .line_height(SECRET_INPUT_LINE_HEIGHT)
                            .padding([8, 10])
                            .style(text_input_style(mode))
                            .on_input(Message::SettingsPinConfirmChanged)
                            .on_submit(Message::SettingsEnablePinSubmit)
                            .width(Length::Fill),
                    ),
                    true,
                    &f.pin_confirm,
                ),
                enable_btn,
            ]
            .spacing(8)
            .align_y(Alignment::Center)
            .width(Length::Fill),
        );
    }

    let quick_pin_row = container(quick_pin_col)
        .width(Length::Fill)
        .padding([13, 16]);

    // Idle Auto-Lock segmented bar: 5m · 15m · 30m · 1h · Never
    let mut lock_seg_row = row![].spacing(2).align_y(Alignment::Center);
    for &(label, secs) in AUTO_LOCK_PRESETS {
        lock_seg_row = lock_seg_row.push(
            button(text(label).size(12).font(FONT_MEDIUM))
                .padding([6, 11])
                .style(segmented_item_button(mode, auto_lock_secs == secs))
                .on_press(Message::SettingsAutoLockChanged(secs)),
        );
    }

    let auto_lock_row = container(
        row![
            column![
                text("Idle Auto-Lock")
                    .size(13)
                    .font(FONT_MEDIUM)
                    .color(p.ink_primary()),
                text("Refreshes on every click and keystroke; locks only while idle.")
                    .size(11.5)
                    .color(p.ink_secondary()),
            ]
            .spacing(3)
            .width(Length::Fill),
            container(lock_seg_row)
                .padding(3)
                .style(segmented_bar_container(mode)),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([12, 16]);

    // Clipboard Auto-Clear segmented bar: 20s · 30s · 60s · 2m · Never
    let mut clip_seg_row = row![].spacing(2).align_y(Alignment::Center);
    for &(label, secs) in CLIPBOARD_CLEAR_PRESETS {
        clip_seg_row = clip_seg_row.push(
            button(text(label).size(12).font(FONT_MEDIUM))
                .padding([6, 11])
                .style(segmented_item_button(mode, clipboard_secs == secs))
                .on_press(Message::SettingsClipboardSecondsChanged(secs)),
        );
    }

    let clipboard_row = container(
        row![
            column![
                text("Clipboard Auto-Clear")
                    .size(13)
                    .font(FONT_MEDIUM)
                    .color(p.ink_primary()),
                text("Clears copied secrets automatically if the clipboard is unchanged.")
                    .size(11.5)
                    .color(p.ink_secondary()),
            ]
            .spacing(3)
            .width(Length::Fill),
            container(clip_seg_row)
                .padding(3)
                .style(segmented_bar_container(mode)),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([12, 16]);

    let security_section = column![
        section_heading(mode, "Security"),
        container(
            column![
                quick_pin_row,
                horizontal_rule(1).style(hairline_rule(mode)),
                auto_lock_row,
                horizontal_rule(1).style(hairline_rule(mode)),
                clipboard_row,
            ]
            .width(Length::Fill),
        )
        .width(Length::Fill)
        .style(card_container(mode)),
    ]
    .spacing(8)
    .width(Length::Fill);

    // =========================================================================
    // 2. APPEARANCE CARD (Theme, Interface Scale, Opt-in Website Favicons)
    // =========================================================================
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
                .size(11.5)
                .color(p.ink_secondary()),
            ]
            .spacing(3)
            .width(Length::Fill),
            button(
                text(match mode {
                    ThemeMode::Dark => "Switch to Light",
                    ThemeMode::Light => "Switch to Dark",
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
                text("Adjust overall UI density live with no restart.")
                    .size(11.5)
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
        "Disabled in Portable USB Mode so zero icon cache files are written to this host."
            .to_string()
    } else if cached_count > 0 {
        format!(
            "Loads root-domain icons for sites outside the offline pack · {cached_count} cached."
        )
    } else {
        "Loads root-domain icons for sites outside the offline pack (cached locally, opt-in)."
            .to_string()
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
        let b = button(text("Clear cache").size(11.5).font(FONT_MEDIUM))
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
                text("Website Favicons")
                    .size(13)
                    .font(FONT_MEDIUM)
                    .color(p.ink_primary()),
                text(favicon_subtitle)
                    .size(11.5)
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

    let appearance_section = column![
        section_heading(mode, "Appearance"),
        container(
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
        .style(card_container(mode)),
    ]
    .spacing(8)
    .width(Length::Fill);

    // =========================================================================
    // 3. VAULTS MANAGEMENT (Safe Multi-Step Delete — Zero Bare `×` in Sidebar!)
    // =========================================================================
    let mut vaults_list = column![].width(Length::Fill);
    let can_delete_vault = app.snapshot.vaults.len() > 1;
    let total_vaults = app.snapshot.vaults.len();
    for (idx, v) in app.snapshot.vaults.iter().enumerate() {
        let count = app
            .snapshot
            .items
            .iter()
            .filter(|i| i.vault_id == v.id)
            .count();
        let mut r = row![
            vault_icon(&v.icon, 14.0, p.ink_secondary()),
            text(&v.name)
                .size(13)
                .font(FONT_MEDIUM)
                .color(p.ink_primary()),
            text(pluralize(count, "item", "items"))
                .size(11.5)
                .font(FONT_MONO)
                .color(p.ink_muted()),
            Space::with_width(Length::Fill),
        ]
        .spacing(9)
        .align_y(Alignment::Center);

        if can_delete_vault {
            r = r.push(
                button(
                    row![
                        ui_icon(UiIcon::Trash, 11.5, p.status_danger()),
                        text("Delete…").size(11.5).font(FONT_MEDIUM),
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center),
                )
                .padding([5, 10])
                .style(danger_button(mode))
                .on_press(Message::RequestDeleteSubVault(v.id.clone())),
            );
        }

        vaults_list = vaults_list.push(container(r).width(Length::Fill).padding([10, 16]));
        if idx + 1 < total_vaults {
            vaults_list = vaults_list.push(horizontal_rule(1).style(hairline_rule(mode)));
        }
    }

    let vaults_section = column![
        section_heading(mode, "Vaults"),
        container(vaults_list)
            .width(Length::Fill)
            .style(card_container(mode)),
    ]
    .spacing(8)
    .width(Length::Fill);

    // =========================================================================
    // 4. ACTIVE VAULT & CHANGE MASTER PASSPHRASE
    // =========================================================================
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

    let mut body = column![
        security_section,
        appearance_section,
        vaults_section,
        vault_info,
        passphrase_card,
    ]
    .spacing(16)
    .width(Length::Fill);

    if let Some(ref ok) = f.status_message {
        body = body.push(ok_banner(mode, ok.clone()));
    }
    if let Some(ref err) = f.error {
        body = body.push(error_banner(mode, err.clone()));
    }

    centered_modal_shell(mode, header.into(), body.into(), 600.0, 660.0)
}
