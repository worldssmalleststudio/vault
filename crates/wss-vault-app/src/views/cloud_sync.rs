use iced::widget::{
    Space, button, checkbox, column, container, horizontal_rule, row, scrollable, text, text_input,
};
use iced::{Alignment, Element, Length};

use wss_vault_core::sync::config::WebDavAuthMode;
use wss_vault_core::sync::engine::{CloudSyncState, UsbMirrorState};

use crate::app::{CloudSyncForm, Message, SyncProviderTab, WssVaultApp};
use crate::theme::{
    FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, ThemeMode, badge_container, checkbox_style, chip_button,
    danger_button, elevated_card_container, ghost_button, hairline_rule, modal_card_container,
    primary_button, scrollable_style, secondary_button, text_input_style, with_alpha,
};
use crate::views::{
    SECRET_INPUT_LINE_HEIGHT, clipped_input, error_banner, field_label, format_relative_sync_time,
    ok_banner, redraw_guarded,
};

pub fn view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let Some(ref f) = app.cloud_sync_form else {
        return Space::with_width(0).into();
    };

    let header = row![
        column![
            text("3-2-1 Zero-Knowledge Sync")
                .size(17)
                .font(FONT_SEMIBOLD)
                .color(p.ink_primary()),
            text("Local Primary + BYOC Cloud + Optional USB Pendrive Mirror · Sync credentials stay encrypted locally")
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

    // Header 3-2-1 Health Strip (3 compact pill badges)
    let local_badge = health_pill(
        mode,
        "1. Local Disk",
        if app.sync_status.local_ok {
            "Active ✓".to_string()
        } else {
            "Locked".to_string()
        },
        PillTone::Ok,
    );

    let (cloud_status_text, cloud_tone) = match &app.sync_status.cloud_state {
        CloudSyncState::Disabled => ("Off".to_string(), PillTone::Muted),
        CloudSyncState::Syncing => ("Syncing…".to_string(), PillTone::Accent),
        CloudSyncState::Synced { at } => (
            format!("Synced · {}", format_relative_sync_time(at.as_deref())),
            PillTone::Ok,
        ),
        CloudSyncState::Offline { .. } => ("Offline".to_string(), PillTone::Warn),
        CloudSyncState::Error { .. } => ("Error".to_string(), PillTone::Danger),
    };
    let cloud_badge = health_pill(mode, "2. BYOC Cloud", cloud_status_text, cloud_tone);

    let (usb_status_text, usb_tone) = match &app.sync_status.usb_state {
        UsbMirrorState::Disabled => ("Off".to_string(), PillTone::Muted),
        UsbMirrorState::Synced { at, .. } => {
            let suffix = if at.is_some() {
                format!("Synced · {}", format_relative_sync_time(at.as_deref()))
            } else {
                "Connected".to_string()
            };
            (suffix, PillTone::Ok)
        }
        UsbMirrorState::Unplugged { .. } => ("Unplugged".to_string(), PillTone::Warn),
        UsbMirrorState::Error { .. } => ("Error".to_string(), PillTone::Danger),
    };
    let usb_badge = health_pill(mode, "3. USB Mirror", usb_status_text, usb_tone);

    let health_strip = row![local_badge, cloud_badge, usb_badge]
        .spacing(8)
        .width(Length::Fill);

    let mut body = column![health_strip].spacing(12).width(Length::Fill);

    // =========================================================================
    // SECTION 1 — BYOC CLOUD TARGET (COPY #2)
    // =========================================================================
    let mut cloud_section = column![
        row![
            column![
                text("Section 1 · BYOC Cloud Target")
                    .size(13)
                    .font(FONT_SEMIBOLD)
                    .color(p.ink_primary()),
                text("Sync encrypted vault to your own S3/R2/B2 bucket, WebDAV server, or cloud-synced folder")
                    .size(11)
                    .color(p.ink_secondary()),
            ]
            .spacing(2)
            .width(Length::Fill),
            checkbox("Enable Cloud", f.cloud_enabled)
                .size(15)
                .text_size(12)
                .style(checkbox_style(mode))
                .on_toggle(Message::SyncCloudEnabledToggled),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    ]
    .spacing(10);

    if f.cloud_enabled {
        let provider_tabs = row![
            tab_btn(
                mode,
                "Cloud Folder",
                f.provider_tab == SyncProviderTab::Folder,
                SyncProviderTab::Folder,
            ),
            tab_btn(
                mode,
                "S3 / R2 / B2",
                f.provider_tab == SyncProviderTab::S3,
                SyncProviderTab::S3,
            ),
            tab_btn(
                mode,
                "WebDAV",
                f.provider_tab == SyncProviderTab::WebDav,
                SyncProviderTab::WebDav,
            ),
        ]
        .spacing(8)
        .width(Length::Fill);

        cloud_section = cloud_section.push(provider_tabs);

        match f.provider_tab {
            SyncProviderTab::Folder => {
                cloud_section = cloud_section.push(cloud_folder_tab(mode, f));
            }
            SyncProviderTab::S3 => {
                cloud_section = cloud_section.push(s3_tab(mode, f));
            }
            SyncProviderTab::WebDav => {
                cloud_section = cloud_section.push(webdav_tab(mode, f));
            }
        }
    } else {
        cloud_section = cloud_section.push(
            text("BYOC Cloud target is disabled. Enable it above to sync across devices via S3/R2, WebDAV, or a cloud folder.")
                .size(11)
                .color(p.ink_muted()),
        );
    }

    body = body.push(
        container(cloud_section)
            .width(Length::Fill)
            .padding(14)
            .style(elevated_card_container(mode)),
    );

    // =========================================================================
    // SECTION 2 — USB PENDRIVE MIRROR (OPTIONAL 3RD COPY)
    // =========================================================================
    let mut usb_section = column![
        row![
            column![
                text("Section 2 · USB Pendrive Mirror (Optional 3rd Copy)")
                    .size(13)
                    .font(FONT_SEMIBOLD)
                    .color(p.ink_primary()),
                text("Safely syncs whenever plugged in; skips quietly when unplugged.")
                    .size(11)
                    .color(p.ink_secondary()),
            ]
            .spacing(2)
            .width(Length::Fill),
            checkbox("Enable USB Mirror", f.usb_enabled)
                .size(15)
                .text_size(12)
                .style(checkbox_style(mode))
                .on_toggle(Message::SyncUsbEnabledToggled),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    ]
    .spacing(10);

    if f.usb_enabled {
        let usb_chips_header = row![
            field_label(mode, "Auto-Detected Mounted USB Drives"),
            Space::with_width(Length::Fill),
            button(text("Refresh Drives").size(11).font(FONT_MEDIUM))
                .padding([3, 8])
                .style(ghost_button(mode))
                .on_press(Message::SyncRefreshUsbDrives),
        ]
        .align_y(Alignment::Center);
        usb_section = usb_section.push(usb_chips_header);

        if f.detected_usb_drives.is_empty() {
            usb_section = usb_section.push(
                text("No removable USB drive detected right now. Plug in your pendrive and click Refresh Drives, or enter a path below.")
                    .size(11)
                    .color(p.ink_muted()),
            );
        } else {
            let mut chips = column![].spacing(6);
            for d in f.detected_usb_drives.iter().take(4) {
                let active = f.usb_folder_path == d.folder_path;
                let suffix = if d.existing_vault_found {
                    " · Existing vault"
                } else if d.is_recommended {
                    " · Detected"
                } else {
                    ""
                };
                chips = chips.push(
                    button(
                        row![
                            text(format!("{}{suffix}", d.label))
                                .size(12)
                                .font(FONT_MEDIUM)
                                .width(Length::Fill),
                            text(&d.folder_path)
                                .size(10)
                                .font(FONT_MONO)
                                .color(p.ink_muted()),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    )
                    .width(Length::Fill)
                    .padding([8, 10])
                    .style(chip_button(mode, active))
                    .on_press(Message::SyncUsbChipSelected {
                        folder_path: d.folder_path.clone(),
                        label: d.label.clone(),
                    }),
                );
            }
            usb_section = usb_section.push(chips);
        }

        usb_section = usb_section.push(
            column![
                field_label(mode, "USB Mirror Folder Path"),
                row![
                    clipped_input(
                        mode,
                        text_input("/run/media/user/VAULT/Vault", &f.usb_folder_path)
                            .font(FONT_MONO)
                            .size(12)
                            .padding([8, 10])
                            .style(text_input_style(mode))
                            .on_input(Message::SyncUsbPathChanged)
                            .width(Length::Fill),
                    ),
                    button(text("Browse").size(12).font(FONT_MEDIUM))
                        .padding([8, 12])
                        .style(secondary_button(mode))
                        .on_press(Message::SyncPickUsbFolder),
                ]
                .spacing(8),
                field_label(mode, "USB Mirror Filename"),
                clipped_input(
                    mode,
                    text_input("wss-vault.wssvault", &f.usb_file_name)
                        .font(FONT_MONO)
                        .size(12)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::SyncUsbFilenameChanged),
                ),
            ]
            .spacing(6),
        );
    }

    body = body.push(
        container(usb_section)
            .width(Length::Fill)
            .padding(14)
            .style(elevated_card_container(mode)),
    );

    // Auto-sync cadence settings (+ Disable All when active)
    let mut cadence_top = row![
        checkbox(
            "Auto-sync after saving changes (2.5s debounce)",
            f.auto_sync_on_save
        )
        .size(15)
        .text_size(12)
        .style(checkbox_style(mode))
        .on_toggle(Message::SyncAutoSaveToggled),
        Space::with_width(Length::Fill),
    ]
    .align_y(Alignment::Center);

    if app.sync_status.enabled {
        cadence_top = cadence_top.push(
            button(text("Disable All").size(11).font(FONT_MEDIUM))
                .padding([5, 10])
                .style(danger_button(mode))
                .on_press(Message::SyncDisableClicked),
        );
    }

    body = body.push(
        container(
            column![
                cadence_top,
                row![
                    text("Periodic Sync Interval:")
                        .size(11)
                        .font(FONT_MEDIUM)
                        .color(p.ink_secondary()),
                    interval_chip(mode, "Off", 0, f.auto_sync_interval_secs),
                    interval_chip(mode, "1 min", 60, f.auto_sync_interval_secs),
                    interval_chip(mode, "5 min", 300, f.auto_sync_interval_secs),
                    interval_chip(mode, "15 min", 900, f.auto_sync_interval_secs),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            ]
            .spacing(10),
        )
        .width(Length::Fill)
        .padding(12)
        .style(elevated_card_container(mode)),
    );

    if let Some(ref tr) = f.test_result {
        let msg = if tr.remote_exists {
            format!("Connected · {} (existing remote vault detected)", tr.message)
        } else {
            format!("Connected · {} (ready for initial encrypted upload)", tr.message)
        };
        body = body.push(ok_banner(mode, msg));
    }

    if let Some(ref err) = f.error {
        body = body.push(error_banner(mode, err.clone()));
    }

    // Footer: Test Cloud + Sync Now | Close + Save & Sync All (Signal Yellow CTA)
    let mut test_btn = button(
        text(if f.testing { "Testing…" } else { "Test Cloud" })
            .size(12)
            .font(FONT_MEDIUM),
    )
    .padding([9, 14])
    .style(secondary_button(mode));
    if f.cloud_enabled && !f.testing && !f.syncing {
        test_btn = test_btn.on_press(Message::SyncTestConnection);
    }

    let mut sync_now_btn = button(text("Sync Now").size(12).font(FONT_MEDIUM))
        .padding([9, 14])
        .style(secondary_button(mode));
    if app.sync_status.enabled && !f.testing && !f.syncing {
        sync_now_btn = sync_now_btn.on_press(Message::SyncNowClicked);
    }

    let mut save_btn = button(
        text(if f.syncing {
            "Syncing…"
        } else {
            "Save & Sync All"
        })
        .size(12)
        .font(FONT_SEMIBOLD),
    )
    .padding([9, 16])
    .style(primary_button(mode));
    if !f.testing && !f.syncing {
        save_btn = save_btn.on_press(Message::SyncSaveAndRun);
    }

    let footer = row![
        test_btn,
        sync_now_btn,
        Space::with_width(Length::Fill),
        button(text("Close").size(12).font(FONT_MEDIUM))
            .padding([9, 14])
            .style(secondary_button(mode))
            .on_press(Message::CloseModal),
        save_btn,
    ]
    .spacing(8)
    .align_y(Alignment::Center);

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
    .max_width(700)
    .max_height(700)
    .width(Length::Fill)
    .height(Length::Fill)
    .padding(20)
    .style(modal_card_container(mode))
    .into()
}

#[derive(Clone, Copy)]
enum PillTone {
    Ok,
    Accent,
    Warn,
    Danger,
    Muted,
}

fn health_pill<'a>(
    mode: ThemeMode,
    title: &'a str,
    status: String,
    tone: PillTone,
) -> Element<'a, Message> {
    let p = mode.palette();
    let (bg, fg, border_col) = match tone {
        PillTone::Ok => (p.status_ok_tint(), p.status_ok(), with_alpha(p.status_ok(), 0.4)),
        PillTone::Accent => (
            p.accent_tint(),
            p.accent_highlight(),
            with_alpha(p.accent_highlight(), 0.45),
        ),
        PillTone::Warn => (
            p.status_warn_tint(),
            p.status_warn(),
            with_alpha(p.status_warn(), 0.45),
        ),
        PillTone::Danger => (
            p.status_danger_tint(),
            p.status_danger(),
            with_alpha(p.status_danger(), 0.45),
        ),
        PillTone::Muted => (p.elevated(), p.ink_muted(), p.border_subtle()),
    };

    container(
        column![
            text(title).size(10).font(FONT_MEDIUM).color(p.ink_secondary()),
            text(status).size(11).font(FONT_SEMIBOLD).color(fg),
        ]
        .spacing(1)
        .align_x(Alignment::Center)
        .width(Length::Fill),
    )
    .width(Length::Fill)
    .padding([7, 10])
    .style(badge_container(bg, fg, border_col))
    .into()
}

fn tab_btn<'a>(
    mode: ThemeMode,
    label: &'a str,
    active: bool,
    tab: SyncProviderTab,
) -> Element<'a, Message> {
    button(
        text(label)
            .size(12)
            .font(if active { FONT_SEMIBOLD } else { FONT_MEDIUM })
            .align_x(Alignment::Center)
            .width(Length::Fill),
    )
    .width(Length::Fill)
    .padding([8, 10])
    .style(chip_button(mode, active))
    .on_press(Message::SyncProviderTabSelected(tab))
    .into()
}

fn interval_chip<'a>(
    mode: ThemeMode,
    label: &'a str,
    secs: u64,
    current: u64,
) -> Element<'a, Message> {
    button(text(label).size(11).font(FONT_MEDIUM))
        .padding([4, 9])
        .style(chip_button(mode, secs == current))
        .on_press(Message::SyncIntervalChanged(secs))
        .into()
}

fn cloud_folder_tab<'a>(mode: ThemeMode, f: &'a CloudSyncForm) -> Element<'a, Message> {
    let mut col = column![].spacing(10);

    if !f.detected_cloud_folders.is_empty() {
        let mut chips = column![field_label(
            mode,
            "Smart-Detected Cloud Folders (Syncthing, Nextcloud, Google Drive, Dropbox, OneDrive)"
        )]
        .spacing(6);
        for d in f.detected_cloud_folders.iter().take(5) {
            let active = f.folder_path == d.folder_path;
            let suffix = if d.existing_vault_found {
                " · Existing vault"
            } else if d.is_recommended {
                " · Recommended"
            } else {
                ""
            };
            chips = chips.push(
                button(
                    row![
                        text(format!("[Cloud] {}{suffix}", d.label))
                            .size(12)
                            .font(FONT_MEDIUM)
                            .width(Length::Fill),
                        text(&d.folder_path)
                            .size(10)
                            .font(FONT_MONO)
                            .color(mode.palette().ink_muted()),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([8, 10])
                .style(chip_button(mode, active))
                .on_press(Message::SyncFolderChipSelected(d.folder_path.clone())),
            );
        }
        col = col.push(chips);
    }

    col = col.push(
        column![
            field_label(mode, "Cloud Synced Folder Path"),
            row![
                clipped_input(
                    mode,
                    text_input("/home/user/Nextcloud/WSSVault", &f.folder_path)
                        .font(FONT_MONO)
                        .size(12)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::SyncFolderPathChanged)
                        .width(Length::Fill),
                ),
                button(text("Browse").size(12).font(FONT_MEDIUM))
                    .padding([8, 12])
                    .style(secondary_button(mode))
                    .on_press(Message::SyncPickFolder),
            ]
            .spacing(8),
            field_label(mode, "Remote Vault Filename"),
            clipped_input(
                mode,
                text_input("wss-vault.wssvault", &f.folder_filename)
                    .font(FONT_MONO)
                    .size(12)
                    .padding([8, 10])
                    .style(text_input_style(mode))
                    .on_input(Message::SyncFolderFilenameChanged),
            ),
        ]
        .spacing(6),
    );

    col.into()
}

fn s3_tab<'a>(mode: ThemeMode, f: &'a CloudSyncForm) -> Element<'a, Message> {
    let secret_placeholder = if f.s3_has_existing_secret {
        "•••••••• (leave blank to keep stored secret)"
    } else {
        "Secret Access Key"
    };

    column![
        field_label(mode, "Quick Provider Presets"),
        row![
            preset_btn(mode, "Cloudflare R2", Message::SyncS3PresetApplied("r2")),
            preset_btn(mode, "AWS S3", Message::SyncS3PresetApplied("s3")),
            preset_btn(mode, "Backblaze B2", Message::SyncS3PresetApplied("b2")),
            preset_btn(mode, "MinIO / Custom", Message::SyncS3PresetApplied("minio")),
        ]
        .spacing(6),
        field_label(mode, "Endpoint URL"),
        clipped_input(
            mode,
            text_input("https://<account-id>.r2.cloudflarestorage.com", &f.s3_endpoint)
                .font(FONT_MONO)
                .size(12)
                .padding([8, 10])
                .style(text_input_style(mode))
                .on_input(Message::SyncS3EndpointChanged),
        ),
        row![
            column![
                field_label(mode, "Region"),
                clipped_input(
                    mode,
                    text_input("auto", &f.s3_region)
                        .size(12)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::SyncS3RegionChanged),
                ),
            ]
            .spacing(4)
            .width(Length::FillPortion(1)),
            column![
                field_label(mode, "Bucket"),
                clipped_input(
                    mode,
                    text_input("my-vault-bucket", &f.s3_bucket)
                        .size(12)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::SyncS3BucketChanged),
                ),
            ]
            .spacing(4)
            .width(Length::FillPortion(2)),
            column![
                field_label(mode, "Object Key"),
                clipped_input(
                    mode,
                    text_input("wss-vault.wssvault", &f.s3_object_key)
                        .font(FONT_MONO)
                        .size(12)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::SyncS3KeyChanged),
                ),
            ]
            .spacing(4)
            .width(Length::FillPortion(2)),
        ]
        .spacing(8),
        row![
            column![
                field_label(mode, "Access Key ID"),
                clipped_input(
                    mode,
                    text_input("AKIA…", &f.s3_access_key_id)
                        .font(FONT_MONO)
                        .size(12)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::SyncS3AccessKeyChanged),
                ),
            ]
            .spacing(4)
            .width(Length::Fill),
            column![
                field_label(mode, "Secret Access Key"),
                redraw_guarded(
                    clipped_input(
                        mode,
                        text_input(secret_placeholder, &f.s3_secret_access_key)
                            .secure(true)
                            .size(12)
                            .line_height(SECRET_INPUT_LINE_HEIGHT)
                            .padding([8, 10])
                            .style(text_input_style(mode))
                            .on_input(Message::SyncS3SecretKeyChanged),
                    ),
                    true,
                    &f.s3_secret_access_key,
                ),
            ]
            .spacing(4)
            .width(Length::Fill),
        ]
        .spacing(8),
        checkbox("Force path-style URL (recommended for R2, B2, MinIO)", f.s3_force_path_style)
            .size(14)
            .text_size(11)
            .style(checkbox_style(mode))
            .on_toggle(Message::SyncS3PathStyleToggled),
    ]
    .spacing(8)
    .into()
}

fn webdav_tab<'a>(mode: ThemeMode, f: &'a CloudSyncForm) -> Element<'a, Message> {
    let pass_placeholder = if f.webdav_has_existing_secret {
        "•••••••• (leave blank to keep stored credential)"
    } else if f.webdav_auth_mode == WebDavAuthMode::Bearer {
        "Bearer Access Token"
    } else {
        "App Password"
    };

    let mut col = column![
        field_label(mode, "Quick Provider Presets"),
        row![
            preset_btn(mode, "Nextcloud", Message::SyncWebDavPresetApplied("nextcloud")),
            preset_btn(mode, "Hetzner Box", Message::SyncWebDavPresetApplied("hetzner")),
            preset_btn(mode, "Koofr", Message::SyncWebDavPresetApplied("koofr")),
        ]
        .spacing(6),
        field_label(mode, "WebDAV File URL"),
        clipped_input(
            mode,
            text_input(
                "https://cloud.example.com/remote.php/dav/files/<user>/WSSVault/wss-vault.wssvault",
                &f.webdav_url
            )
            .font(FONT_MONO)
            .size(12)
            .padding([8, 10])
            .style(text_input_style(mode))
            .on_input(Message::SyncWebDavUrlChanged),
        ),
        row![
            button(text("Basic Auth").size(11).font(FONT_MEDIUM))
                .padding([5, 10])
                .style(chip_button(mode, f.webdav_auth_mode == WebDavAuthMode::Basic))
                .on_press(Message::SyncWebDavAuthChanged(WebDavAuthMode::Basic)),
            button(text("Bearer Token").size(11).font(FONT_MEDIUM))
                .padding([5, 10])
                .style(chip_button(mode, f.webdav_auth_mode == WebDavAuthMode::Bearer))
                .on_press(Message::SyncWebDavAuthChanged(WebDavAuthMode::Bearer)),
        ]
        .spacing(6),
    ]
    .spacing(8);

    if f.webdav_auth_mode == WebDavAuthMode::Basic {
        col = col.push(
            row![
                column![
                    field_label(mode, "Username"),
                    clipped_input(
                        mode,
                        text_input("username", &f.webdav_username)
                            .size(12)
                            .padding([8, 10])
                            .style(text_input_style(mode))
                            .on_input(Message::SyncWebDavUserChanged),
                    ),
                ]
                .spacing(4)
                .width(Length::Fill),
                column![
                    field_label(mode, "Password / App Password"),
                    redraw_guarded(
                        clipped_input(
                            mode,
                            text_input(pass_placeholder, &f.webdav_password)
                                .secure(true)
                                .size(12)
                                .line_height(SECRET_INPUT_LINE_HEIGHT)
                                .padding([8, 10])
                                .style(text_input_style(mode))
                                .on_input(Message::SyncWebDavPassChanged),
                        ),
                        true,
                        &f.webdav_password,
                    ),
                ]
                .spacing(4)
                .width(Length::Fill),
            ]
            .spacing(8),
        );
    } else {
        col = col.push(
            column![
                field_label(mode, "Bearer Access Token"),
                redraw_guarded(
                    clipped_input(
                        mode,
                        text_input(pass_placeholder, &f.webdav_password)
                            .secure(true)
                            .size(12)
                            .line_height(SECRET_INPUT_LINE_HEIGHT)
                            .padding([8, 10])
                            .style(text_input_style(mode))
                            .on_input(Message::SyncWebDavPassChanged),
                    ),
                    true,
                    &f.webdav_password,
                ),
            ]
            .spacing(4),
        );
    }

    col.into()
}

fn preset_btn<'a>(mode: ThemeMode, label: &'a str, msg: Message) -> Element<'a, Message> {
    button(text(label).size(11).font(FONT_MEDIUM))
        .padding([5, 10])
        .style(secondary_button(mode))
        .on_press(msg)
        .into()
}
