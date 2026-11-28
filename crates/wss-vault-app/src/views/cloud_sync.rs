use iced::widget::{
    Space, button, checkbox, column, container, horizontal_rule, row, scrollable, text, text_input,
};
use iced::{Alignment, Element, Length, Padding};

use wss_vault_core::sync::config::{SyncBrand, SyncDestinationKind, WebDavAuthMode};
use wss_vault_core::sync::engine::{DestinationStatus, DestinationSyncState};

use crate::app::{Message, SyncDestinationForm, SyncProviderTab, WssVaultApp};
use crate::icons::{UiIcon, sync_brand_tile, ui_icon};
use crate::theme::{
    FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, ThemeMode, badge_container, canvas_container,
    card_container, checkbox_style, chip_button, elevated_card_container,
    ghost_button, hairline_rule, primary_button, scrollable_style, secondary_button,
    source_tile_button, text_input_style, with_alpha,
};
use crate::views::{
    SECRET_INPUT_LINE_HEIGHT, clipped_input, error_banner, field_label, format_relative_sync_time,
    ok_banner, redraw_guarded,
};

pub fn view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let st = &app.sync_status;

    let mut sync_all_btn = button(
        row![
            ui_icon(UiIcon::Sync, 13.0, p.accent_cta_ink()),
            text(if st.syncing { "Syncing…" } else { "Sync All" })
                .size(12)
                .font(FONT_SEMIBOLD),
        ]
        .spacing(6)
        .align_y(Alignment::Center),
    )
    .padding([7, 14])
    .style(primary_button(mode));

    if st.enabled && !st.syncing {
        sync_all_btn = sync_all_btn.on_press(Message::SyncNowClicked);
    }

    let header = row![
        column![
            text("Sync")
                .size(18)
                .font(FONT_SEMIBOLD)
                .color(p.ink_primary()),
            text("Connect as many cloud providers and offline USB/folder mirrors as you want. Everything is encrypted before it leaves your PC.")
                .size(12.5)
                .color(p.ink_secondary()),
        ]
        .spacing(4)
        .width(Length::Fill),
        sync_all_btn,
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    let clouds: Vec<&DestinationStatus> = st
        .destinations
        .iter()
        .filter(|d| d.kind == SyncDestinationKind::Cloud)
        .collect();
    let mirrors: Vec<&DestinationStatus> = st
        .destinations
        .iter()
        .filter(|d| d.kind == SyncDestinationKind::OfflineMirror)
        .collect();

    let mut body = column![header].spacing(18).width(Length::Fill);

    if let Some(ref err) = app.sync_page_error {
        body = body.push(error_banner(mode, err.clone()));
    }

    // Inline Add / Edit Destination Form when active
    if let Some(ref form) = app.sync_editor {
        body = body.push(destination_editor_card(app, form));
    }

    // Section 1: Cloud Providers (Unlimited)
    body = body.push(destination_section(
        mode,
        UiIcon::Cloud,
        format!("CLOUD PROVIDERS ({})", clouds.len()),
        "+ Add Cloud",
        Message::SyncStartAddDestination(SyncDestinationKind::Cloud),
        &clouds,
        "No cloud providers connected yet. Add Cloudflare R2, AWS S3, Backblaze B2, Nextcloud WebDAV, or any cloud-synced folder.",
        st.syncing,
    ));

    // Section 2: Offline & USB Mirrors (Unlimited)
    body = body.push(destination_section(
        mode,
        UiIcon::Usb,
        format!("OFFLINE & USB MIRRORS ({})", mirrors.len()),
        "+ Add Mirror",
        Message::SyncStartAddDestination(SyncDestinationKind::OfflineMirror),
        &mirrors,
        "No offline mirrors connected yet. Add as many USB pendrives or Syncthing/local mirror folders as you want.",
        st.syncing,
    ));

    // Auto-Sync & Cadence Card
    let cadence_card = container(
        column![
            checkbox(
                "Auto-sync after saving changes (2.5s debounce)",
                st.auto_sync_on_save
            )
            .size(15)
            .text_size(12)
            .style(checkbox_style(mode))
            .on_toggle(Message::SyncAutoSaveToggled),
            row![
                text("Periodic Sync Interval:")
                    .size(11.5)
                    .font(FONT_MEDIUM)
                    .color(p.ink_secondary()),
                interval_chip(mode, "Off", 0, st.auto_sync_interval_secs),
                interval_chip(mode, "1 min", 60, st.auto_sync_interval_secs),
                interval_chip(mode, "5 min", 300, st.auto_sync_interval_secs),
                interval_chip(mode, "15 min", 900, st.auto_sync_interval_secs),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        ]
        .spacing(10),
    )
    .width(Length::Fill)
    .padding([13, 15])
    .style(card_container(mode));

    body = body.push(cadence_card);

    // Primary local vault E2EE footer note
    let local_path = app
        .snapshot
        .file_path
        .as_deref()
        .unwrap_or("~/Documents/WSSVault/wss-vault.wssvault");
    body = body.push(
        column![
            horizontal_rule(1).style(hairline_rule(mode)),
            row![
                ui_icon(UiIcon::Server, 12.0, p.ink_muted()),
                text("Primary local vault:")
                    .size(11.5)
                    .color(p.ink_muted()),
                text(local_path)
                    .size(11)
                    .font(FONT_MONO)
                    .color(p.ink_secondary()),
                text("· All targets merge safely without overwriting")
                    .size(11.5)
                    .color(p.ink_muted()),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        ]
        .spacing(10),
    );

    let centered = container(body.max_width(840).width(Length::Fill))
        .width(Length::Fill)
        .align_x(Alignment::Center);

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

#[allow(clippy::too_many_arguments)]
fn destination_section<'a>(
    mode: ThemeMode,
    icon: UiIcon,
    title: String,
    add_label: &'a str,
    add_msg: Message,
    destinations: &[&'a DestinationStatus],
    empty_hint: &'a str,
    global_syncing: bool,
) -> Element<'a, Message> {
    let p = mode.palette();

    let sec_head = row![
        row![
            ui_icon(icon, 13.0, p.ink_muted()),
            text(title)
                .size(10.5)
                .font(FONT_MEDIUM)
                .color(p.ink_muted()),
        ]
        .spacing(6)
        .align_y(Alignment::Center)
        .width(Length::Fill),
        button(text(add_label).size(12).font(FONT_MEDIUM))
            .padding([6, 11])
            .style(secondary_button(mode))
            .on_press(add_msg),
    ]
    .align_y(Alignment::Center);

    let mut list_col = column![].width(Length::Fill);

    if destinations.is_empty() {
        list_col = list_col.push(
            container(text(empty_hint).size(12).color(p.ink_muted())).padding([16, 15]),
        );
    } else {
        let total = destinations.len();
        for (idx, dest) in destinations.iter().enumerate() {
            list_col = list_col.push(destination_row(mode, dest, global_syncing));
            if idx + 1 < total {
                list_col = list_col.push(horizontal_rule(1).style(hairline_rule(mode)));
            }
        }
    }

    column![
        sec_head,
        container(list_col)
            .width(Length::Fill)
            .style(card_container(mode)),
    ]
    .spacing(8)
    .width(Length::Fill)
    .into()
}

fn destination_row<'a>(
    mode: ThemeMode,
    dest: &'a DestinationStatus,
    global_syncing: bool,
) -> Element<'a, Message> {
    let p = mode.palette();

    let (status_label, bg, fg, border_col) = match &dest.state {
        DestinationSyncState::Disabled => (
            "Paused".to_string(),
            p.elevated(),
            p.ink_muted(),
            p.border_subtle(),
        ),
        DestinationSyncState::Syncing => (
            "Syncing…".to_string(),
            p.accent_tint(),
            p.ink_primary(),
            with_alpha(p.accent_highlight(), 0.4),
        ),
        DestinationSyncState::Synced { at } => {
            let lbl = match at {
                Some(ts) => format!("Synced · {}", format_relative_sync_time(Some(ts.as_str()))),
                None => "Ready".to_string(),
            };
            (lbl, p.status_ok_tint(), p.status_ok(), with_alpha(p.status_ok(), 0.3))
        }
        DestinationSyncState::Unplugged => (
            "Unplugged · auto-syncs on plug".to_string(),
            p.status_warn_tint(),
            p.status_warn(),
            with_alpha(p.status_warn(), 0.35),
        ),
        DestinationSyncState::Offline { .. } => (
            "Offline · saved locally".to_string(),
            p.status_warn_tint(),
            p.status_warn(),
            with_alpha(p.status_warn(), 0.35),
        ),
        DestinationSyncState::Error { .. } => (
            "Sync Error".to_string(),
            p.status_danger_tint(),
            p.status_danger(),
            with_alpha(p.status_danger(), 0.35),
        ),
    };

    let status_pill = container(
        text(status_label)
            .size(11)
            .font(FONT_MEDIUM)
            .color(fg),
    )
    .padding([3, 9])
    .style(badge_container(bg, fg, border_col));

    let provider_pill = container(
        text(&dest.provider_badge)
            .size(10.5)
            .font(FONT_MEDIUM)
            .color(p.ink_secondary()),
    )
    .padding([2, 7])
    .style(badge_container(
        p.canvas(),
        p.ink_secondary(),
        p.border_subtle(),
    ));

    let mut right = row![status_pill].spacing(6).align_y(Alignment::Center);

    if dest.enabled && !global_syncing && !matches!(dest.state, DestinationSyncState::Unplugged) {
        right = right.push(
            button(text("Sync").size(11).font(FONT_MEDIUM))
                .padding([5, 9])
                .style(secondary_button(mode))
                .on_press(Message::SyncSingleDestination(dest.id.clone())),
        );
    }

    right = right.push(
        button(text("Edit").size(11).font(FONT_MEDIUM))
            .padding([5, 9])
            .style(secondary_button(mode))
            .on_press(Message::SyncStartEditDestination(dest.id.clone())),
    );
    right = right.push(
        button(ui_icon(UiIcon::Trash, 12.0, p.status_danger()))
            .padding([5, 7])
            .style(ghost_button(mode))
            .on_press(Message::SyncRemoveDestination(dest.id.clone())),
    );

    let mut detail_col = column![
        row![
            text(&dest.name)
                .size(13)
                .font(FONT_MEDIUM)
                .color(p.ink_primary()),
            provider_pill,
        ]
        .spacing(8)
        .align_y(Alignment::Center),
        text(&dest.target_summary)
            .size(11)
            .font(FONT_MONO)
            .color(p.ink_secondary()),
    ]
    .spacing(3)
    .width(Length::Fill);

    if let DestinationSyncState::Error { message } = &dest.state {
        detail_col = detail_col.push(
            text(message)
                .size(10.5)
                .color(p.status_danger()),
        );
    }

    container(
        row![
            sync_brand_tile(dest.brand, mode, 34.0),
            detail_col,
            right,
        ]
        .spacing(12)
        .align_y(Alignment::Center)
        .width(Length::Fill),
    )
    .padding([12, 16])
    .width(Length::Fill)
    .into()
}

fn destination_editor_card<'a>(
    app: &'a WssVaultApp,
    f: &'a SyncDestinationForm,
) -> Element<'a, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();

    let heading = match (f.editing_id.is_some(), f.kind) {
        (true, SyncDestinationKind::Cloud) => "Edit Cloud Provider",
        (false, SyncDestinationKind::Cloud) => "Add Cloud Provider",
        (true, SyncDestinationKind::OfflineMirror) => "Edit Offline / USB Mirror",
        (false, SyncDestinationKind::OfflineMirror) => "Add Offline / USB Mirror",
    };

    let header = row![
        sync_brand_tile(f.brand, mode, 32.0),
        column![
            text(heading)
                .size(14.5)
                .font(FONT_SEMIBOLD)
                .color(p.ink_primary()),
            text("Choose a brand preset or enter custom connection details")
                .size(11.5)
                .color(p.ink_secondary()),
        ]
        .spacing(2)
        .width(Length::Fill),
        button(ui_icon(UiIcon::Close, 14.0, p.ink_secondary()))
            .padding([5, 7])
            .style(ghost_button(mode))
            .on_press(Message::SyncCancelEditDestination),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    let mut col = column![header, horizontal_rule(1).style(hairline_rule(mode))]
        .spacing(12)
        .width(Length::Fill);

    // 1-Click Brand Presets with real brand icon tiles!
    let presets: &[SyncBrand] = match f.kind {
        SyncDestinationKind::Cloud => &[
            SyncBrand::CloudflareR2,
            SyncBrand::AwsS3,
            SyncBrand::BackblazeB2,
            SyncBrand::MinioS3,
            SyncBrand::NextcloudWebDav,
            SyncBrand::GenericWebDav,
            SyncBrand::GoogleDriveFolder,
        ],
        SyncDestinationKind::OfflineMirror => &[
            SyncBrand::UsbDrive,
            SyncBrand::SyncthingFolder,
            SyncBrand::LocalFolder,
        ],
    };

    let mut preset_grid = column![field_label(mode, "Quick Provider Presets")].spacing(6);
    for chunk in presets.chunks(4) {
        let mut r = row![].spacing(8).width(Length::Fill);
        for &brand in chunk {
            let selected = f.brand == brand;
            r = r.push(
                button(
                    row![
                        sync_brand_tile(brand, mode, 26.0),
                        text(brand.display_name())
                            .size(11.5)
                            .font(FONT_MEDIUM)
                            .color(p.ink_primary()),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([7, 9])
                .style(source_tile_button(mode, selected))
                .on_press(Message::SyncDestBrandSelected(brand)),
            );
        }
        while chunk.len() < 4 && f.kind == SyncDestinationKind::Cloud {
            // Balance 2nd row gracefully
            break;
        }
        preset_grid = preset_grid.push(r);
    }
    col = col.push(preset_grid);

    // Destination Display Name + Enabled checkbox
    col = col.push(
        row![
            column![
                field_label(mode, "Display Name"),
                clipped_input(
                    mode,
                    text_input("e.g. Cloudflare R2, Keychain VAULT USB", &f.name)
                        .size(12)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::SyncDestNameChanged)
                        .width(Length::Fill),
                ),
            ]
            .spacing(4)
            .width(Length::Fill),
            container(
                checkbox("Enabled", f.enabled)
                    .size(15)
                    .text_size(12)
                    .style(checkbox_style(mode))
                    .on_toggle(Message::SyncDestEnabledToggled),
            )
            .padding(iced::Padding {
                top: 18.0,
                right: 0.0,
                bottom: 0.0,
                left: 8.0,
            }),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    );

    // Provider-specific fields
    match f.provider_tab {
        SyncProviderTab::S3 => {
            col = col.push(s3_fields(mode, f));
        }
        SyncProviderTab::WebDav => {
            col = col.push(webdav_fields(mode, f));
        }
        SyncProviderTab::Folder => {
            col = col.push(folder_fields(app, f));
        }
    }

    if let Some(ref tr) = f.test_result {
        let msg = if tr.remote_exists {
            format!("Connected · {} (existing remote vault found)", tr.message)
        } else {
            format!(
                "Connected · {} (ready for initial encrypted upload)",
                tr.message
            )
        };
        col = col.push(ok_banner(mode, msg));
    }

    if let Some(ref err) = f.error {
        col = col.push(error_banner(mode, err.clone()));
    }

    let mut test_btn = button(
        text(if f.testing {
            "Testing…"
        } else {
            "Test Connection"
        })
        .size(12)
        .font(FONT_MEDIUM),
    )
    .padding([8, 14])
    .style(secondary_button(mode));
    if !f.testing && !app.sync_status.syncing {
        test_btn = test_btn.on_press(Message::SyncTestDestination);
    }

    let mut save_btn = button(text("Save & Sync").size(12).font(FONT_SEMIBOLD))
        .padding([8, 16])
        .style(primary_button(mode));
    if !f.testing && !app.sync_status.syncing {
        save_btn = save_btn.on_press(Message::SyncSaveDestinationAndSync);
    }

    let actions = row![
        test_btn,
        Space::with_width(Length::Fill),
        button(text("Cancel").size(12).font(FONT_MEDIUM))
            .padding([8, 14])
            .style(secondary_button(mode))
            .on_press(Message::SyncCancelEditDestination),
        save_btn,
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    col = col.push(horizontal_rule(1).style(hairline_rule(mode)));
    col = col.push(actions);

    container(col)
        .width(Length::Fill)
        .padding(16)
        .style(elevated_card_container(mode))
        .into()
}

fn folder_fields<'a>(
    app: &'a WssVaultApp,
    f: &'a SyncDestinationForm,
) -> Element<'a, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let mut col = column![].spacing(10);

    let is_usb_mode = f.kind == SyncDestinationKind::OfflineMirror && f.is_removable_usb;
    let detected = if is_usb_mode {
        &app.detected_usb_drives
    } else if f.kind == SyncDestinationKind::Cloud {
        &app.detected_cloud_folders
    } else {
        &app.detected_usb_drives
    };

    if f.kind == SyncDestinationKind::OfflineMirror {
        col = col.push(
            row![
                checkbox(
                    "Removable USB drive (skip quietly when unplugged, never create ghost folders)",
                    f.is_removable_usb
                )
                .size(14)
                .text_size(11.5)
                .style(checkbox_style(mode))
                .on_toggle(Message::SyncDestRemovableUsbToggled),
                Space::with_width(Length::Fill),
                button(text("Refresh Drives").size(11).font(FONT_MEDIUM))
                    .padding([4, 9])
                    .style(ghost_button(mode))
                    .on_press(Message::SyncRefreshDrives),
            ]
            .align_y(Alignment::Center),
        );
    }

    if !detected.is_empty() {
        let label = if is_usb_mode {
            "Detected Mounted USB Drives"
        } else {
            "Smart-Detected Cloud & Sync Folders"
        };
        let mut chips = column![field_label(mode, label)].spacing(5);
        for d in detected.iter().take(4) {
            let active = f.folder_path == d.folder_path;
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
                .padding([7, 10])
                .style(chip_button(mode, active))
                .on_press(Message::SyncFolderChipSelected {
                    folder_path: d.folder_path.clone(),
                    label: d.label.clone(),
                    is_usb: is_usb_mode,
                }),
            );
        }
        col = col.push(chips);
    }

    let path_placeholder = if is_usb_mode {
        "/run/media/user/VAULT/Vault"
    } else {
        "/home/user/Sync/WSSVault"
    };

    col = col.push(
        column![
            field_label(mode, "Folder Path"),
            row![
                clipped_input(
                    mode,
                    text_input(path_placeholder, &f.folder_path)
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
            field_label(mode, "Vault Filename"),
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

fn s3_fields<'a>(mode: ThemeMode, f: &'a SyncDestinationForm) -> Element<'a, Message> {
    let secret_placeholder = if f.s3_has_existing_secret {
        "•••••••• (leave blank to keep stored secret)"
    } else {
        "Secret Access Key"
    };

    column![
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
            .text_size(11.5)
            .style(checkbox_style(mode))
            .on_toggle(Message::SyncS3PathStyleToggled),
    ]
    .spacing(8)
    .into()
}

fn webdav_fields<'a>(mode: ThemeMode, f: &'a SyncDestinationForm) -> Element<'a, Message> {
    let pass_placeholder = if f.webdav_has_existing_secret {
        "•••••••• (leave blank to keep stored credential)"
    } else if f.webdav_auth_mode == WebDavAuthMode::Bearer {
        "Bearer Access Token"
    } else {
        "App Password"
    };

    let mut col = column![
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
