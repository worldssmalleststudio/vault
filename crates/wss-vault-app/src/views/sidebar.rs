use iced::widget::{Space, button, column, container, horizontal_rule, row, scrollable, text, text_input};
use iced::{Alignment, Element, Length};

use wss_vault_core::sync::engine::{CloudSyncState, UsbMirrorState};
use wss_vault_core::vault::models::ItemType;

use crate::app::{Message, SidebarFilter, WssVaultApp};
use crate::theme::{
    FONT_MEDIUM, FONT_SEMIBOLD, ThemeMode, VAULT_COLOR_PRESETS, dot_container,
    elevated_card_container, ghost_button, hairline_rule, hex_color, nav_item_button,
    primary_button, scrollable_style, secondary_button, sidebar_container, text_input_style,
};
use crate::views::{brand_svg, clipped_input, format_relative_sync_time, section_heading};

pub fn view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();

    // Brand Header with M2 SVG
    let subtitle = if app.lock_form.portable_info.is_some() {
        "Portable USB Mode"
    } else {
        "Zero-Knowledge Vault"
    };

    let header = row![
        brand_svg(30.0),
        column![
            text("WSS Vault")
                .size(15)
                .font(FONT_SEMIBOLD)
                .color(p.ink_primary()),
            text(subtitle).size(11).color(p.ink_muted()),
        ]
        .spacing(1),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    // Counts
    let total_count = app.snapshot.items.len();
    let fav_count = app.snapshot.items.iter().filter(|i| i.favorite).count();
    let login_count = app
        .snapshot
        .items
        .iter()
        .filter(|i| i.item_type == ItemType::Login)
        .count();
    let auth_count = app
        .snapshot
        .items
        .iter()
        .filter(|i| i.item_type == ItemType::Authenticator || i.data.otp_config().is_some())
        .count();
    let bank_count = app
        .snapshot
        .items
        .iter()
        .filter(|i| i.item_type == ItemType::BankCard)
        .count();
    let note_count = app
        .snapshot
        .items
        .iter()
        .filter(|i| i.item_type == ItemType::SecureNote)
        .count();

    let categories = column![
        section_heading(mode, "CATEGORIES"),
        nav_row(mode, "All Items", total_count, app.filter == SidebarFilter::All, SidebarFilter::All),
        nav_row(mode, "Favorites", fav_count, app.filter == SidebarFilter::Favorites, SidebarFilter::Favorites),
        nav_row(mode, "Logins", login_count, app.filter == SidebarFilter::Logins, SidebarFilter::Logins),
        nav_row(
            mode,
            "Authenticator",
            auth_count,
            app.filter == SidebarFilter::Authenticator,
            SidebarFilter::Authenticator,
        ),
        nav_row(
            mode,
            "Bank & Cards",
            bank_count,
            app.filter == SidebarFilter::BankCards,
            SidebarFilter::BankCards,
        ),
        nav_row(
            mode,
            "Secure Notes",
            note_count,
            app.filter == SidebarFilter::SecureNotes,
            SidebarFilter::SecureNotes,
        ),
    ]
    .spacing(3);

    // Sub-Vaults list
    let mut vaults_col = column![
        row![
            section_heading(mode, "VAULTS"),
            Space::with_width(Length::Fill),
            button(text(if app.adding_sub_vault { "×" } else { "+ New" }).size(11).font(FONT_MEDIUM))
                .padding([2, 6])
                .style(ghost_button(mode))
                .on_press(Message::ToggleAddSubVault),
        ]
        .align_y(Alignment::Center),
    ]
    .spacing(3);

    if app.adding_sub_vault {
        let mut color_row = row![].spacing(5).align_y(Alignment::Center);
        for &(_name, hex) in VAULT_COLOR_PRESETS {
            let is_sel = app.new_sub_vault_color.eq_ignore_ascii_case(hex);
            color_row = color_row.push(
                button(
                    container(Space::with_width(0))
                        .width(Length::Fixed(12.0))
                        .height(Length::Fixed(12.0))
                        .style(dot_container(hex_color(hex))),
                )
                .padding(if is_sel { 3 } else { 2 })
                .style(crate::theme::chip_button(mode, is_sel))
                .on_press(Message::NewSubVaultColorSelected(hex.to_string())),
            );
        }

        vaults_col = vaults_col.push(
            container(
                column![
                    clipped_input(
                        mode,
                        text_input("Vault name…", &app.new_sub_vault_name)
                            .size(12)
                            .padding([6, 8])
                            .style(text_input_style(mode))
                            .on_input(Message::NewSubVaultNameChanged)
                            .on_submit(Message::CreateSubVaultSubmit),
                    ),
                    color_row,
                    button(
                        text("Create Vault")
                            .size(11)
                            .font(FONT_SEMIBOLD)
                            .align_x(Alignment::Center)
                            .width(Length::Fill),
                    )
                    .width(Length::Fill)
                    .padding([6, 8])
                    .style(primary_button(mode))
                    .on_press(Message::CreateSubVaultSubmit),
                ]
                .spacing(6),
            )
            .padding(8)
            .style(elevated_card_container(mode)),
        );
    }

    for v in &app.snapshot.vaults {
        let count = app
            .snapshot
            .items
            .iter()
            .filter(|i| i.vault_id == v.id)
            .count();
        let active = app.filter == SidebarFilter::SubVault(v.id.clone());
        let dot = container(Space::with_width(0))
            .width(Length::Fixed(8.0))
            .height(Length::Fixed(8.0))
            .style(dot_container(hex_color(&v.color_tag)));

        let mut row_content = row![
            dot,
            text(&v.name)
                .size(13)
                .font(if active { FONT_MEDIUM } else { crate::theme::FONT_SANS })
                .width(Length::Fill),
            text(count.to_string()).size(11).color(p.ink_muted()),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if app.snapshot.vaults.len() > 1 && active {
            row_content = row_content.push(
                button(text("×").size(12))
                    .padding([0, 4])
                    .style(ghost_button(mode))
                    .on_press(Message::DeleteSubVault(v.id.clone())),
            );
        }

        vaults_col = vaults_col.push(
            button(row_content)
                .width(Length::Fill)
                .padding([8, 10])
                .style(nav_item_button(mode, active))
                .on_press(Message::SelectFilter(SidebarFilter::SubVault(v.id.clone()))),
        );
    }

    // 3-2-1 Multi-Target Sync Status Pill (Local + BYOC Cloud + Optional USB Mirror)
    let (sync_dot_col, sync_title, sync_sub) = if !app.sync_status.enabled {
        (
            p.ink_muted(),
            "3-2-1 Sync Off".to_string(),
            "Local encrypted only".to_string(),
        )
    } else if app.sync_status.syncing {
        (
            p.accent_highlight(),
            "Syncing 3-2-1…".to_string(),
            "Updating configured copies".to_string(),
        )
    } else {
        let mut parts: Vec<String> = vec!["Local".to_string()];

        match &app.sync_status.cloud_state {
            CloudSyncState::Disabled => {}
            CloudSyncState::Synced { .. } => parts.push("Cloud ✓".to_string()),
            CloudSyncState::Syncing => parts.push("Cloud …".to_string()),
            CloudSyncState::Offline { .. } => parts.push("Cloud !".to_string()),
            CloudSyncState::Error { .. } => parts.push("Cloud ×".to_string()),
        }

        match &app.sync_status.usb_state {
            UsbMirrorState::Disabled => {}
            UsbMirrorState::Synced { .. } => parts.push("USB ✓".to_string()),
            UsbMirrorState::Unplugged { .. } => parts.push("USB ○".to_string()),
            UsbMirrorState::Error { .. } => parts.push("USB ×".to_string()),
        }

        let has_error = matches!(app.sync_status.cloud_state, CloudSyncState::Error { .. })
            || matches!(app.sync_status.usb_state, UsbMirrorState::Error { .. });
        let cloud_offline = matches!(app.sync_status.cloud_state, CloudSyncState::Offline { .. });
        let usb_unplugged = matches!(app.sync_status.usb_state, UsbMirrorState::Unplugged { .. });
        let usb_only = !app.sync_status.cloud_enabled;

        let dot = if has_error {
            p.status_danger()
        } else if cloud_offline || (usb_only && usb_unplugged) {
            p.status_warn()
        } else {
            p.status_ok()
        };

        let sub = if has_error {
            "Sync error · click to review".to_string()
        } else if cloud_offline {
            "Cloud offline · saved locally".to_string()
        } else if usb_unplugged {
            if app.sync_status.cloud_enabled {
                format!(
                    "Cloud {} · USB unplugged",
                    format_relative_sync_time(app.sync_status.last_synced_at.as_deref())
                )
            } else {
                "USB unplugged · will sync".to_string()
            }
        } else {
            let ts = app
                .sync_status
                .last_synced_at
                .as_deref()
                .or(app.sync_status.last_usb_synced_at.as_deref());
            format!("Synced · {}", format_relative_sync_time(ts))
        };

        (dot, parts.join(" · "), sub)
    };

    let mut sync_pill_row = row![
        container(Space::with_width(0))
            .width(Length::Fixed(8.0))
            .height(Length::Fixed(8.0))
            .style(dot_container(sync_dot_col)),
        column![
            text(sync_title)
                .size(12)
                .font(FONT_MEDIUM)
                .color(p.ink_primary()),
            text(sync_sub).size(10).color(p.ink_muted()),
        ]
        .spacing(1)
        .width(Length::Fill),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    if app.sync_status.enabled && !app.sync_status.syncing {
        sync_pill_row = sync_pill_row.push(
            button(text("Sync").size(10).font(FONT_MEDIUM))
                .padding([3, 7])
                .style(secondary_button(mode))
                .on_press(Message::SyncNowClicked),
        );
    }

    let sync_pill = button(sync_pill_row)
        .width(Length::Fill)
        .padding([8, 10])
        .style(secondary_button(mode))
        .on_press(Message::OpenCloudSyncModal);

    // Bottom Utility Actions
    let footer = column![
        sync_pill,
        row![
            button(
                text("Import")
                    .size(11)
                    .font(FONT_SEMIBOLD)
                    .align_x(Alignment::Center)
                    .width(Length::Fill),
            )
            .width(Length::Fill)
            .padding([7, 8])
            .style(secondary_button(mode))
            .on_press(Message::OpenUniversalImportModal),
            button(
                text("Backup")
                    .size(11)
                    .font(FONT_MEDIUM)
                    .align_x(Alignment::Center)
                    .width(Length::Fill),
            )
            .width(Length::Fill)
            .padding([7, 8])
            .style(secondary_button(mode))
            .on_press(Message::OpenExportBackupModal),
        ]
        .spacing(6),
        row![
            button(
                text(match mode {
                    ThemeMode::Dark => "Light Mode",
                    ThemeMode::Light => "Dark Mode",
                })
                .size(11)
                .font(FONT_MEDIUM)
                .align_x(Alignment::Center)
                .width(Length::Fill),
            )
            .width(Length::Fill)
            .padding([6, 6])
            .style(ghost_button(mode))
            .on_press(Message::ToggleTheme),
            button(
                text("Settings")
                    .size(11)
                    .font(FONT_MEDIUM)
                    .align_x(Alignment::Center)
                    .width(Length::Fill),
            )
            .width(Length::Fill)
            .padding([6, 6])
            .style(ghost_button(mode))
            .on_press(Message::OpenSettingsModal),
        ]
        .spacing(4),
        row![
            button(
                text("Ctrl+K")
                    .size(11)
                    .font(FONT_MEDIUM)
                    .align_x(Alignment::Center)
                    .width(Length::Fill),
            )
            .width(Length::FillPortion(1))
            .padding([7, 8])
            .style(secondary_button(mode))
            .on_press(Message::ToggleCommandPalette),
            button(
                text("Lock Vault")
                    .size(11)
                    .font(FONT_SEMIBOLD)
                    .align_x(Alignment::Center)
                    .width(Length::Fill),
            )
            .width(Length::FillPortion(2))
            .padding([7, 8])
            .style(secondary_button(mode))
            .on_press(Message::LockVault),
        ]
        .spacing(6),
    ]
    .spacing(8);

    let scroll_nav = scrollable(
        column![
            categories,
            horizontal_rule(1).style(hairline_rule(mode)),
            vaults_col,
        ]
        .spacing(14)
        .width(Length::Fill),
    )
    .height(Length::Fill)
    .style(scrollable_style(mode));

    container(
        column![
            header,
            horizontal_rule(1).style(hairline_rule(mode)),
            scroll_nav,
            horizontal_rule(1).style(hairline_rule(mode)),
            footer,
        ]
        .spacing(12)
        .width(Length::Fill)
        .height(Length::Fill),
    )
    .width(Length::Fixed(236.0))
    .height(Length::Fill)
    .padding(14)
    .style(sidebar_container(mode))
    .into()
}

fn nav_row<'a>(
    mode: ThemeMode,
    label: &'a str,
    count: usize,
    active: bool,
    filter: SidebarFilter,
) -> Element<'a, Message> {
    let p = mode.palette();
    button(
        row![
            text(label)
                .size(13)
                .font(if active { FONT_MEDIUM } else { crate::theme::FONT_SANS })
                .width(Length::Fill),
            text(count.to_string()).size(11).color(p.ink_muted()),
        ]
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([8, 10])
    .style(nav_item_button(mode, active))
    .on_press(Message::SelectFilter(filter))
    .into()
}
