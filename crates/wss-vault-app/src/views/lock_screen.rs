use std::path::Path;

use iced::widget::{
    Space, button, checkbox, column, container, progress_bar, row, scrollable, stack, text,
    text_input,
};
use iced::{Alignment, Element, Length};

use wss_vault_core::sync::config::WebDavAuthMode;
use wss_vault_core::sync::detect::DetectedFolderKind;

use crate::app::{LockTab, Message, SyncProviderTab, WssVaultApp};
use crate::theme::{
    FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, ThemeMode, badge_container, canvas_container,
    card_container, chip_button, elevated_card_container, ghost_button, link_button,
    primary_button, scrollable_style, secondary_button, strength_bar_style, text_input_style,
    with_alpha,
};
use crate::views::{
    SECRET_INPUT_LINE_HEIGHT, brand_svg, clipped_input, error_banner, field_label, redraw_guarded,
};

pub fn view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let f = &app.lock_form;

    let card_shell: Element<'_, Message> = match f.tab {
        LockTab::Create => view_create(app),
        LockTab::Unlock => view_unlock(app),
        LockTab::RestoreCloud => view_restore_cloud(app),
    };

    let centered_canvas = container(card_shell)
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .padding(24)
        .style(canvas_container(mode));

    let theme_toggle = container(
        button(
            text(match mode {
                ThemeMode::Dark => "Light",
                ThemeMode::Light => "Dark",
            })
            .size(12)
            .font(FONT_MEDIUM),
        )
        .padding([6, 10])
        .style(ghost_button(mode))
        .on_press(Message::ToggleTheme),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .align_x(Alignment::End)
    .align_y(Alignment::Start)
    .padding(18);

    stack![centered_canvas, theme_toggle]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
}

fn view_create(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let f = &app.lock_form;

    let mut header = column![
        brand_svg(38.0),
        text("WSS Vault")
            .size(18)
            .font(FONT_SEMIBOLD)
            .color(p.ink_primary()),
        text("Create a master passphrase to lock your vault.")
            .size(12.5)
            .color(p.ink_secondary())
            .align_x(Alignment::Center),
    ]
    .spacing(8)
    .align_x(Alignment::Center)
    .width(Length::Fill);

    if f.portable_info.is_some() {
        header = header.push(portable_badge(mode));
    }

    let mut form = column![].spacing(14).width(Length::Fill);

    // Input 1: Master passphrase + clean thin strength bar
    let mut pass_col = column![
        passphrase_input_row(
            mode,
            "Master passphrase",
            &f.passphrase,
            f.show_passphrase,
            Message::LockPassphraseChanged,
            Message::LockSubmit,
        ),
    ]
    .spacing(6)
    .width(Length::Fill);

    if !f.passphrase.is_empty() {
        let strength = app.passphrase_strength();
        let label_color = if strength.score < 40 {
            p.status_danger()
        } else if strength.score < 70 {
            p.status_warn()
        } else {
            p.status_ok()
        };
        pass_col = pass_col.push(
            row![
                progress_bar(0.0..=100.0, strength.score as f32)
                    .height(Length::Fixed(4.0))
                    .width(Length::Fill)
                    .style(strength_bar_style(mode, strength.score)),
                text(strength.label)
                    .size(11)
                    .font(FONT_MEDIUM)
                    .color(label_color),
            ]
            .spacing(10)
            .align_y(Alignment::Center)
            .width(Length::Fill),
        );
    }

    form = form.push(pass_col);

    // Input 2: Confirm passphrase
    form = form.push(redraw_guarded(
        clipped_input(
            mode,
            text_input("Confirm passphrase", &f.confirm_passphrase)
                .secure(!f.show_passphrase)
                .size(13)
                .line_height(SECRET_INPUT_LINE_HEIGHT)
                .padding([11, 12])
                .style(text_input_style(mode))
                .on_input(Message::LockConfirmPassphraseChanged)
                .on_submit(Message::LockSubmit)
                .width(Length::Fill),
        ),
        !f.show_passphrase,
        &f.confirm_passphrase,
    ));

    // Progressive disclosure: save location hidden until "Change" is clicked
    let save_summary = if f.portable_info.is_some() {
        "Save to Portable USB".to_string()
    } else {
        format!("Save to {}", friendly_save_folder(&f.vault_path))
    };

    form = form.push(
        row![
            text(save_summary).size(12).color(p.ink_muted()),
            text("·").size(12).color(p.ink_muted()),
            button(
                text(if f.show_advanced_path {
                    "Hide"
                } else {
                    "Change"
                })
                .size(12)
                .font(FONT_MEDIUM),
            )
            .padding([2, 4])
            .style(link_button(mode))
            .on_press(Message::LockToggleAdvancedPath),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    );

    if f.show_advanced_path {
        form = form.push(path_picker_row(
            mode,
            &f.vault_path,
            Message::LockPickCreateFolder,
        ));
    }

    if let Some(ref err) = f.error {
        form = form.push(error_banner(mode, err.clone()));
    }

    let cta_label = if f.busy {
        "Creating Vault…"
    } else {
        "Create Vault"
    };
    form = form.push(primary_cta(mode, cta_label, f.busy, Message::LockSubmit));
    form = form.push(quiet_security_caption(mode));

    let card = container(
        column![header, form]
            .spacing(22)
            .width(Length::Fill),
    )
    .max_width(410)
    .width(Length::Fill)
    .padding(28)
    .style(card_container(mode));

    let footer_links = row![
        button(text("Open existing vault").size(12).font(FONT_MEDIUM))
            .padding([4, 6])
            .style(link_button(mode))
            .on_press(Message::LockTabSelected(LockTab::Unlock)),
        text("·").size(12).color(p.ink_muted()),
        button(text("Restore from cloud").size(12).font(FONT_MEDIUM))
            .padding([4, 6])
            .style(link_button(mode))
            .on_press(Message::LockTabSelected(LockTab::RestoreCloud)),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    column![card, footer_links]
        .spacing(16)
        .align_x(Alignment::Center)
        .max_width(410)
        .width(Length::Fill)
        .into()
}

fn view_unlock(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let f = &app.lock_form;

    let quick_pin_available = app.vault.is_quick_pin_enabled();
    if f.quick_pin_mode && quick_pin_available {
        return view_quick_pin_unlock(app);
    }

    let filename = vault_filename(&f.vault_path);

    let mut header = column![
        brand_svg(38.0),
        text("WSS Vault")
            .size(18)
            .font(FONT_SEMIBOLD)
            .color(p.ink_primary()),
        row![
            text(filename).size(12).color(p.ink_secondary()),
            text("·").size(12).color(p.ink_muted()),
            button(
                text(if f.show_advanced_path {
                    "Done"
                } else {
                    "Switch"
                })
                .size(12)
                .font(FONT_MEDIUM),
            )
            .padding([2, 4])
            .style(link_button(mode))
            .on_press(Message::LockToggleAdvancedPath),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    ]
    .spacing(8)
    .align_x(Alignment::Center)
    .width(Length::Fill);

    if f.portable_info.is_some() {
        header = header.push(portable_badge(mode));
    }

    let mut form = column![].spacing(14).width(Length::Fill);

    // Progressive disclosure: only shown when user clicks "Switch"
    if f.show_advanced_path {
        let mut switcher = column![
            field_label(mode, "Vault file"),
            path_picker_row(mode, &f.vault_path, Message::LockPickVaultFile),
        ]
        .spacing(8)
        .width(Length::Fill);

        if !f.recent_vaults.is_empty() {
            let mut recent_col = column![field_label(mode, "Recent")].spacing(4);
            for recent in f.recent_vaults.iter().take(3) {
                let active = &f.vault_path == recent;
                let label = format!(
                    "{} · {}",
                    vault_filename(recent),
                    friendly_save_folder(recent)
                );
                recent_col = recent_col.push(
                    button(
                        text(label)
                            .size(11)
                            .font(if active { FONT_MEDIUM } else { crate::theme::FONT_SANS })
                            .color(if active {
                                p.ink_primary()
                            } else {
                                p.ink_secondary()
                            }),
                    )
                    .width(Length::Fill)
                    .padding([6, 10])
                    .style(chip_button(mode, active))
                    .on_press(Message::LockRecentVaultSelected(recent.clone())),
                );
            }
            switcher = switcher.push(recent_col);
        }

        form = form.push(
            container(switcher)
                .padding(12)
                .width(Length::Fill)
                .style(elevated_card_container(mode)),
        );
    }

    // Single clean input: Master passphrase
    form = form.push(passphrase_input_row(
        mode,
        "Master passphrase",
        &f.passphrase,
        f.show_passphrase,
        Message::LockPassphraseChanged,
        Message::LockSubmit,
    ));

    if let Some(ref err) = f.error {
        form = form.push(error_banner(mode, err.clone()));
    }

    let cta_label = if f.busy { "Unlocking…" } else { "Unlock" };
    form = form.push(primary_cta(mode, cta_label, f.busy, Message::LockSubmit));
    if quick_pin_available {
        form = form.push(
            container(
                button(text("Unlock with Quick PIN").size(12).font(FONT_MEDIUM))
                    .padding([4, 6])
                    .style(link_button(mode))
                    .on_press(Message::LockSwitchToQuickPin),
            )
            .width(Length::Fill)
            .align_x(Alignment::Center),
        );
    }
    form = form.push(quiet_security_caption(mode));

    let card = container(
        column![header, form]
            .spacing(22)
            .width(Length::Fill),
    )
    .max_width(410)
    .width(Length::Fill)
    .padding(28)
    .style(card_container(mode));

    let footer_links = row![
        button(text("Create new vault").size(12).font(FONT_MEDIUM))
            .padding([4, 6])
            .style(link_button(mode))
            .on_press(Message::LockTabSelected(LockTab::Create)),
        text("·").size(12).color(p.ink_muted()),
        button(text("Restore from cloud").size(12).font(FONT_MEDIUM))
            .padding([4, 6])
            .style(link_button(mode))
            .on_press(Message::LockTabSelected(LockTab::RestoreCloud)),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    column![card, footer_links]
        .spacing(16)
        .align_x(Alignment::Center)
        .max_width(410)
        .width(Length::Fill)
        .into()
}

fn view_quick_pin_unlock(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let f = &app.lock_form;
    let filename = vault_filename(&f.vault_path);
    let pin_status = app.vault.quick_pin_status();

    let header = column![
        brand_svg(38.0),
        text("WSS Vault")
            .size(18)
            .font(FONT_SEMIBOLD)
            .color(p.ink_primary()),
        text(format!("Enter your Quick PIN · {filename}"))
            .size(12.5)
            .color(p.ink_secondary())
            .align_x(Alignment::Center),
    ]
    .spacing(8)
    .align_x(Alignment::Center)
    .width(Length::Fill);

    let mut form = column![].spacing(14).width(Length::Fill);

    form = form.push(
        row![
            redraw_guarded(
                clipped_input(
                    mode,
                    text_input("Quick PIN (6+ digits)", &f.quick_pin_input)
                        .secure(!f.show_quick_pin)
                        .font(FONT_MONO)
                        .size(14)
                        .line_height(SECRET_INPUT_LINE_HEIGHT)
                        .padding([11, 12])
                        .style(text_input_style(mode))
                        .on_input(Message::LockPinChanged)
                        .on_submit(Message::LockPinSubmit)
                        .width(Length::Fill),
                ),
                !f.show_quick_pin,
                &f.quick_pin_input,
            ),
            button(
                text(if f.show_quick_pin { "Hide" } else { "Show" })
                    .size(12)
                    .font(FONT_MEDIUM),
            )
            .padding([10, 10])
            .style(ghost_button(mode))
            .on_press(Message::LockToggleShowPin),
        ]
        .spacing(6)
        .align_y(Alignment::Center)
        .width(Length::Fill),
    );

    if let Some(ref err) = f.error {
        form = form.push(error_banner(mode, err.clone()));
    }

    let cta_label = if f.busy { "Unlocking…" } else { "Unlock" };
    form = form.push(primary_cta(mode, cta_label, f.busy, Message::LockPinSubmit));

    let attempts_note = if pin_status.failed_attempts > 0 {
        format!(
            "{} of {} attempts remaining · RAM-only Quick Lock",
            pin_status.remaining_attempts, pin_status.max_attempts
        )
    } else {
        "In-memory Quick Lock · clears on app exit or 3 wrong attempts.".to_string()
    };
    form = form.push(
        text(attempts_note)
            .size(11)
            .color(p.ink_muted())
            .align_x(Alignment::Center)
            .width(Length::Fill),
    );

    let card = container(
        column![header, form]
            .spacing(22)
            .width(Length::Fill),
    )
    .max_width(410)
    .width(Length::Fill)
    .padding(28)
    .style(card_container(mode));

    let footer_links = row![
        button(text("Use master passphrase").size(12).font(FONT_MEDIUM))
            .padding([4, 6])
            .style(link_button(mode))
            .on_press(Message::LockSwitchToPassphrase),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    column![card, footer_links]
        .spacing(16)
        .align_x(Alignment::Center)
        .max_width(410)
        .width(Length::Fill)
        .into()
}

fn view_restore_cloud(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let f = &app.lock_form;

    let back_row = row![
        button(text("← Back").size(12).font(FONT_MEDIUM))
            .padding([2, 4])
            .style(link_button(mode))
            .on_press(Message::LockBackFromRestore),
        Space::with_width(Length::Fill),
    ]
    .align_y(Alignment::Center)
    .width(Length::Fill);

    let header = row![
        brand_svg(32.0),
        column![
            text("Restore from cloud")
                .size(18)
                .font(FONT_SEMIBOLD)
                .color(p.ink_primary()),
            text("Pull an encrypted vault from a folder, USB, S3, or WebDAV.")
                .size(12)
                .color(p.ink_secondary()),
        ]
        .spacing(2)
        .width(Length::Fill),
    ]
    .spacing(12)
    .align_y(Alignment::Center)
    .width(Length::Fill);

    let mut form = column![].spacing(14).width(Length::Fill);

    // 3-button source selector
    let provider_tabs = row![
        source_chip(
            mode,
            "Cloud Folder / USB",
            f.restore_provider == SyncProviderTab::Folder,
            SyncProviderTab::Folder,
        ),
        source_chip(
            mode,
            "S3 / R2",
            f.restore_provider == SyncProviderTab::S3,
            SyncProviderTab::S3,
        ),
        source_chip(
            mode,
            "WebDAV",
            f.restore_provider == SyncProviderTab::WebDav,
            SyncProviderTab::WebDav,
        ),
    ]
    .spacing(6)
    .width(Length::Fill);

    form = form.push(provider_tabs);
    form = form.push(restore_provider_section(app));

    // Passphrase input
    form = form.push(passphrase_input_row(
        mode,
        "Master passphrase",
        &f.passphrase,
        f.show_passphrase,
        Message::LockPassphraseChanged,
        Message::RestoreSubmit,
    ));

    // Collapsed Advanced save location toggle
    form = form.push(
        row![
            text(format!("Save locally to {}", friendly_save_folder(&f.vault_path)))
                .size(11)
                .color(p.ink_muted()),
            text("·").size(11).color(p.ink_muted()),
            button(
                text(if f.show_advanced_path {
                    "Hide"
                } else {
                    "Advanced save location"
                })
                .size(11)
                .font(FONT_MEDIUM),
            )
            .padding([2, 4])
            .style(link_button(mode))
            .on_press(Message::LockToggleAdvancedPath),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    );

    if f.show_advanced_path {
        form = form.push(path_picker_row(
            mode,
            &f.vault_path,
            Message::LockPickCreateFolder,
        ));
    }

    if let Some(ref err) = f.error {
        form = form.push(error_banner(mode, err.clone()));
    }

    let cta_label = if f.busy {
        "Restoring Vault…"
    } else {
        "Restore & Unlock"
    };
    form = form.push(primary_cta(mode, cta_label, f.busy, Message::RestoreSubmit));
    form = form.push(quiet_security_caption(mode));

    container(
        scrollable(
            column![back_row, header, form]
                .spacing(16)
                .width(Length::Fill),
        )
        .style(scrollable_style(mode)),
    )
    .max_width(440)
    .width(Length::Fill)
    .padding(26)
    .style(card_container(mode))
    .into()
}

fn portable_badge<'a>(mode: ThemeMode) -> Element<'a, Message> {
    let p = mode.palette();
    container(
        text("Portable USB")
            .size(11)
            .font(FONT_MEDIUM)
            .color(p.status_ok()),
    )
    .padding([3, 10])
    .style(badge_container(
        p.status_ok_tint(),
        p.status_ok(),
        with_alpha(p.status_ok(), 0.4),
    ))
    .into()
}

fn passphrase_input_row<'a>(
    mode: ThemeMode,
    placeholder: &'a str,
    value: &'a str,
    show: bool,
    on_input: fn(String) -> Message,
    on_submit: Message,
) -> Element<'a, Message> {
    row![
        redraw_guarded(
            clipped_input(
                mode,
                text_input(placeholder, value)
                    .secure(!show)
                    .size(13)
                    .line_height(SECRET_INPUT_LINE_HEIGHT)
                    .padding([11, 12])
                    .style(text_input_style(mode))
                    .on_input(on_input)
                    .on_submit(on_submit)
                    .width(Length::Fill),
            ),
            !show,
            value,
        ),
        button(
            text(if show { "Hide" } else { "Show" })
                .size(12)
                .font(FONT_MEDIUM),
        )
        .padding([10, 10])
        .style(ghost_button(mode))
        .on_press(Message::LockToggleShowPassphrase),
    ]
    .spacing(6)
    .align_y(Alignment::Center)
    .width(Length::Fill)
    .into()
}

pub(crate) fn path_picker_row<'a>(
    mode: ThemeMode,
    vault_path: &'a str,
    browse_msg: Message,
) -> Element<'a, Message> {
    row![
        clipped_input(
            mode,
            text_input("~/Documents/WSSVault/wss-vault.wssvault", vault_path)
                .font(FONT_MONO)
                .size(11)
                .padding([9, 10])
                .style(text_input_style(mode))
                .on_input(Message::LockVaultPathChanged)
                .width(Length::Fill),
        ),
        button(text("Browse").size(12).font(FONT_MEDIUM))
            .padding([9, 12])
            .style(secondary_button(mode))
            .on_press(browse_msg),
    ]
    .spacing(8)
    .align_y(Alignment::Center)
    .width(Length::Fill)
    .into()
}

fn primary_cta<'a>(
    mode: ThemeMode,
    label: &'a str,
    busy: bool,
    on_press: Message,
) -> Element<'a, Message> {
    let mut cta = button(
        text(label)
            .size(13)
            .font(FONT_SEMIBOLD)
            .align_x(Alignment::Center)
            .width(Length::Fill),
    )
    .width(Length::Fill)
    .padding([11, 14])
    .style(primary_button(mode));

    if !busy {
        cta = cta.on_press(on_press);
    }

    cta.into()
}

fn quiet_security_caption<'a>(mode: ThemeMode) -> Element<'a, Message> {
    let p = mode.palette();
    text("Encrypted locally with your passphrase — zero cloud lock-in.")
        .size(11)
        .color(p.ink_muted())
        .align_x(Alignment::Center)
        .width(Length::Fill)
        .into()
}

fn source_chip<'a>(
    mode: ThemeMode,
    label: &'a str,
    active: bool,
    tab: SyncProviderTab,
) -> Element<'a, Message> {
    button(
        text(label)
            .size(11)
            .font(if active { FONT_SEMIBOLD } else { FONT_MEDIUM })
            .align_x(Alignment::Center)
            .width(Length::Fill),
    )
    .width(Length::Fill)
    .padding([8, 8])
    .style(chip_button(mode, active))
    .on_press(Message::RestoreProviderSelected(tab))
    .into()
}

fn restore_provider_section(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let f = &app.lock_form;

    let mut section = column![].spacing(8).width(Length::Fill);

    match f.restore_provider {
        SyncProviderTab::Folder => {
            if !f.detected_folders.is_empty() {
                let mut chips = row![].spacing(6).align_y(Alignment::Center);
                for folder in f.detected_folders.iter().take(4) {
                    let prefix = match folder.kind {
                        DetectedFolderKind::Cloud => "Cloud",
                        DetectedFolderKind::Usb => "USB",
                        DetectedFolderKind::Fallback => "Local",
                    };
                    let tag = if folder.existing_vault_found {
                        format!("{prefix}: {} (Found)", folder.label)
                    } else {
                        format!("{prefix}: {}", folder.label)
                    };
                    let is_selected = f.restore_folder_path == folder.folder_path;
                    chips = chips.push(
                        button(text(tag).size(11).font(FONT_MEDIUM))
                            .padding([5, 9])
                            .style(chip_button(mode, is_selected))
                            .on_press(Message::RestoreFolderPathChanged(
                                folder.folder_path.clone(),
                            )),
                    );
                }
                section = section.push(
                    column![
                        field_label(mode, "Detected folders"),
                        scrollable(chips)
                            .direction(scrollable::Direction::Horizontal(
                                scrollable::Scrollbar::new().width(4).scroller_width(4),
                            ))
                            .style(scrollable_style(mode)),
                    ]
                    .spacing(5),
                );
            }

            section = section.push(
                row![
                    clipped_input(
                        mode,
                        text_input("Cloud or USB folder path", &f.restore_folder_path)
                            .font(FONT_MONO)
                            .size(11)
                            .padding([8, 10])
                            .style(text_input_style(mode))
                            .on_input(Message::RestoreFolderPathChanged)
                            .width(Length::Fill),
                    ),
                    button(text("Browse").size(11).font(FONT_MEDIUM))
                        .padding([8, 12])
                        .style(secondary_button(mode))
                        .on_press(Message::RestorePickFolder),
                ]
                .spacing(6),
            );
            section = section.push(clipped_input(
                mode,
                text_input("wss-vault.wssvault", &f.restore_folder_filename)
                    .font(FONT_MONO)
                    .size(11)
                    .padding([8, 10])
                    .style(text_input_style(mode))
                    .on_input(Message::RestoreFolderFilenameChanged),
            ));
        }
        SyncProviderTab::S3 => {
            section = section.push(
                row![
                    preset_chip(mode, "Cloudflare R2", Message::RestoreS3PresetApplied("r2")),
                    preset_chip(mode, "AWS S3", Message::RestoreS3PresetApplied("s3")),
                    preset_chip(mode, "Backblaze B2", Message::RestoreS3PresetApplied("b2")),
                    preset_chip(mode, "MinIO", Message::RestoreS3PresetApplied("minio")),
                ]
                .spacing(6),
            );
            section = section.push(clipped_input(
                mode,
                text_input(
                    "https://<account-id>.r2.cloudflarestorage.com",
                    &f.restore_s3_endpoint,
                )
                .size(12)
                .padding([8, 10])
                .style(text_input_style(mode))
                .on_input(Message::RestoreS3EndpointChanged),
            ));
            section = section.push(
                row![
                    clipped_input(
                        mode,
                        text_input("Region", &f.restore_s3_region)
                            .size(12)
                            .padding([8, 10])
                            .style(text_input_style(mode))
                            .on_input(Message::RestoreS3RegionChanged)
                            .width(Length::FillPortion(1)),
                    ),
                    clipped_input(
                        mode,
                        text_input("Bucket", &f.restore_s3_bucket)
                            .size(12)
                            .padding([8, 10])
                            .style(text_input_style(mode))
                            .on_input(Message::RestoreS3BucketChanged)
                            .width(Length::FillPortion(2)),
                    ),
                ]
                .spacing(6),
            );
            section = section.push(clipped_input(
                mode,
                text_input("Object key (wss-vault.wssvault)", &f.restore_s3_key)
                    .size(12)
                    .padding([8, 10])
                    .style(text_input_style(mode))
                    .on_input(Message::RestoreS3KeyChanged),
            ));
            section = section.push(
                row![
                    clipped_input(
                        mode,
                        text_input("Access Key ID", &f.restore_s3_access_key)
                            .size(12)
                            .padding([8, 10])
                            .style(text_input_style(mode))
                            .on_input(Message::RestoreS3AccessKeyChanged)
                            .width(Length::Fill),
                    ),
                    redraw_guarded(
                        clipped_input(
                            mode,
                            text_input("Secret Access Key", &f.restore_s3_secret_key)
                                .secure(true)
                                .size(12)
                                .line_height(SECRET_INPUT_LINE_HEIGHT)
                                .padding([8, 10])
                                .style(text_input_style(mode))
                                .on_input(Message::RestoreS3SecretKeyChanged)
                                .width(Length::Fill),
                        ),
                        true,
                        &f.restore_s3_secret_key,
                    ),
                ]
                .spacing(6),
            );
            section = section.push(
                checkbox("Path-style URL (for R2 / B2 / MinIO)", f.restore_s3_path_style)
                    .size(14)
                    .text_size(11)
                    .style(crate::theme::checkbox_style(mode))
                    .on_toggle(Message::RestoreS3PathStyleToggled),
            );
        }
        SyncProviderTab::WebDav => {
            section = section.push(
                row![
                    preset_chip(
                        mode,
                        "Nextcloud",
                        Message::RestoreWebDavPresetApplied("nextcloud"),
                    ),
                    preset_chip(
                        mode,
                        "Hetzner",
                        Message::RestoreWebDavPresetApplied("hetzner"),
                    ),
                    preset_chip(
                        mode,
                        "Koofr",
                        Message::RestoreWebDavPresetApplied("koofr"),
                    ),
                ]
                .spacing(6),
            );
            section = section.push(clipped_input(
                mode,
                text_input(
                    "https://cloud.example.com/dav/wss-vault.wssvault",
                    &f.restore_webdav_url,
                )
                .size(12)
                .padding([8, 10])
                .style(text_input_style(mode))
                .on_input(Message::RestoreWebDavUrlChanged),
            ));
            section = section.push(
                row![
                    button(text("Basic Auth").size(11))
                        .padding([5, 10])
                        .style(chip_button(
                            mode,
                            f.restore_webdav_auth == WebDavAuthMode::Basic,
                        ))
                        .on_press(Message::RestoreWebDavAuthChanged(WebDavAuthMode::Basic)),
                    button(text("Bearer Token").size(11))
                        .padding([5, 10])
                        .style(chip_button(
                            mode,
                            f.restore_webdav_auth == WebDavAuthMode::Bearer,
                        ))
                        .on_press(Message::RestoreWebDavAuthChanged(WebDavAuthMode::Bearer)),
                    Space::with_width(Length::Fill),
                ]
                .spacing(6),
            );
            if f.restore_webdav_auth == WebDavAuthMode::Basic {
                section = section.push(
                    row![
                        clipped_input(
                            mode,
                            text_input("Username", &f.restore_webdav_user)
                                .size(12)
                                .padding([8, 10])
                                .style(text_input_style(mode))
                                .on_input(Message::RestoreWebDavUserChanged)
                                .width(Length::Fill),
                        ),
                        redraw_guarded(
                            clipped_input(
                                mode,
                                text_input("App Password", &f.restore_webdav_pass)
                                    .secure(true)
                                    .size(12)
                                    .line_height(SECRET_INPUT_LINE_HEIGHT)
                                    .padding([8, 10])
                                    .style(text_input_style(mode))
                                    .on_input(Message::RestoreWebDavPassChanged)
                                    .width(Length::Fill),
                            ),
                            true,
                            &f.restore_webdav_pass,
                        ),
                    ]
                    .spacing(6),
                );
            } else {
                section = section.push(redraw_guarded(
                    clipped_input(
                        mode,
                        text_input("Bearer Access Token", &f.restore_webdav_pass)
                            .secure(true)
                            .size(12)
                            .line_height(SECRET_INPUT_LINE_HEIGHT)
                            .padding([8, 10])
                            .style(text_input_style(mode))
                            .on_input(Message::RestoreWebDavPassChanged),
                    ),
                    true,
                    &f.restore_webdav_pass,
                ));
            }
        }
    }

    container(section)
        .padding(12)
        .width(Length::Fill)
        .style(elevated_card_container(mode))
        .into()
}

fn preset_chip<'a>(mode: ThemeMode, label: &'a str, msg: Message) -> Element<'a, Message> {
    button(text(label).size(11).font(FONT_MEDIUM))
        .padding([4, 8])
        .style(secondary_button(mode))
        .on_press(msg)
        .into()
}

pub fn vault_filename(raw: &str) -> String {
    Path::new(raw.trim())
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("wss-vault.wssvault")
        .to_string()
}

pub fn friendly_save_folder(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "Documents/WSSVault".to_string();
    }
    let parent = Path::new(trimmed)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| trimmed.to_string());

    if let Ok(home) = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE")) {
        if !home.is_empty() {
            if let Some(rest) = parent.strip_prefix(&home) {
                let cleaned = rest.trim_start_matches(['/', '\\']);
                if !cleaned.is_empty() {
                    return cleaned.to_string();
                }
            }
        }
    }

    let parts: Vec<&str> = Path::new(&parent)
        .components()
        .filter_map(|c| c.as_os_str().to_str())
        .filter(|s| !s.is_empty() && *s != "/" && *s != "\\")
        .collect();
    if parts.len() >= 2 {
        format!("{}/{}", parts[parts.len() - 2], parts[parts.len() - 1])
    } else if let Some(last) = parts.last() {
        (*last).to_string()
    } else {
        "Documents/WSSVault".to_string()
    }
}
