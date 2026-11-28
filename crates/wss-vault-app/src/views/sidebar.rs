use iced::widget::{Space, button, column, container, horizontal_rule, row, scrollable, text, text_input};
use iced::{Alignment, Element, Length, Padding};

use wss_vault_core::vault::models::ItemType;

use crate::app::{ActiveModal, MainPage, Message, SidebarFilter, WssVaultApp};
use crate::icons::{UiIcon, VAULT_ICON_CHOICES, ui_icon, vault_icon};
use crate::theme::{
    FONT_MEDIUM, FONT_MONO, FONT_SANS, FONT_SEMIBOLD, ThemeMode, chip_button,
    elevated_card_container, ghost_button, hairline_rule, lock_footer_button, mini_chip_container,
    nav_item_button, primary_button, scrollable_style, sidebar_container, sync_card_button,
    text_input_style, with_alpha,
};
use crate::views::{brand_svg, clipped_input, format_relative_sync_time};

pub fn view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();

    // Top Brand Header: M2 SVG + WSS Vault + quiet Light/Dark icon toggle
    let theme_icon = match mode {
        ThemeMode::Dark => UiIcon::Sun,
        ThemeMode::Light => UiIcon::Moon,
    };

    let mut brand_left = row![
        brand_svg(22.0),
        text("WSS Vault")
            .size(14)
            .font(FONT_SEMIBOLD)
            .color(p.ink_primary()),
    ]
    .spacing(9)
    .align_y(Alignment::Center);

    if app.lock_form.portable_info.is_some() {
        brand_left = brand_left.push(
            container(
                text("USB")
                    .size(9)
                    .font(FONT_SEMIBOLD)
                    .color(p.status_ok()),
            )
            .padding([2, 5])
            .style(mini_chip_container(
                p.status_ok_tint(),
                p.status_ok(),
                with_alpha(p.status_ok(), 0.35),
            )),
        );
    }

    let header = row![
        brand_left,
        Space::with_width(Length::Fill),
        button(ui_icon(theme_icon, 14.0, p.ink_secondary()))
            .padding([5, 6])
            .style(ghost_button(mode))
            .on_press(Message::ToggleTheme),
    ]
    .padding([2, 4])
    .align_y(Alignment::Center);

    // Category Counts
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

    let on_workspace = app.main_page == MainPage::Workspace;
    let on_auth = app.main_page == MainPage::Authenticator;

    let categories = column![
        nav_row(
            mode,
            UiIcon::Grid,
            "All Items",
            total_count,
            on_workspace && app.filter == SidebarFilter::All,
            SidebarFilter::All,
        ),
        nav_row(
            mode,
            UiIcon::Clock,
            "Authenticator",
            auth_count,
            on_auth || (on_workspace && app.filter == SidebarFilter::Authenticator),
            SidebarFilter::Authenticator,
        ),
        nav_row(
            mode,
            UiIcon::Key,
            "Logins",
            login_count,
            on_workspace && app.filter == SidebarFilter::Logins,
            SidebarFilter::Logins,
        ),
        nav_row(
            mode,
            UiIcon::Card,
            "Bank & Cards",
            bank_count,
            on_workspace && app.filter == SidebarFilter::BankCards,
            SidebarFilter::BankCards,
        ),
        nav_row(
            mode,
            UiIcon::Doc,
            "Notes & IDs",
            note_count,
            on_workspace && app.filter == SidebarFilter::SecureNotes,
            SidebarFilter::SecureNotes,
        ),
        nav_row(
            mode,
            UiIcon::Star,
            "Favorites",
            fav_count,
            on_workspace && app.filter == SidebarFilter::Favorites,
            SidebarFilter::Favorites,
        ),
    ]
    .spacing(3);

    // Vaults section (crisp vector SVG icons, ZERO dots!)
    let mut vaults_col = column![
        row![
            text("VAULTS")
                .size(10.5)
                .font(FONT_MEDIUM)
                .color(p.ink_muted()),
            Space::with_width(Length::Fill),
            button(ui_icon(
                if app.adding_sub_vault {
                    UiIcon::Close
                } else {
                    UiIcon::Plus
                },
                12.0,
                p.ink_secondary(),
            ))
            .padding([3, 5])
            .style(ghost_button(mode))
            .on_press(Message::ToggleAddSubVault),
        ]
        .padding([4, 10])
        .align_y(Alignment::Center),
    ]
    .spacing(3);

    if app.adding_sub_vault {
        let mut icon_row_1 = row![].spacing(4).align_y(Alignment::Center);
        let mut icon_row_2 = row![].spacing(4).align_y(Alignment::Center);
        for (idx, &(key, ico)) in VAULT_ICON_CHOICES.iter().enumerate() {
            let is_sel = app.new_sub_vault_icon == key;
            let tint = if is_sel {
                p.ink_primary()
            } else {
                p.ink_secondary()
            };
            let btn = button(ui_icon(ico, 13.0, tint))
                .padding([5, 7])
                .style(chip_button(mode, is_sel))
                .on_press(Message::NewSubVaultIconSelected(key.to_string()));
            if idx < 4 {
                icon_row_1 = icon_row_1.push(btn);
            } else {
                icon_row_2 = icon_row_2.push(btn);
            }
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
                    icon_row_1,
                    icon_row_2,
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
        let active = on_workspace && app.filter == SidebarFilter::SubVault(v.id.clone());
        let ico_color = if active {
            p.ink_primary()
        } else {
            p.ink_secondary()
        };

        let row_content = row![
            vault_icon(&v.icon, 14.0, ico_color),
            text(&v.name)
                .size(12.5)
                .font(if active { FONT_MEDIUM } else { FONT_SANS })
                .width(Length::Fill),
            text(count.to_string())
                .size(11)
                .font(FONT_MONO)
                .color(p.ink_muted()),
        ]
        .spacing(9)
        .align_y(Alignment::Center);

        vaults_col = vaults_col.push(
            button(row_content)
                .width(Length::Fill)
                .padding([7, 10])
                .style(nav_item_button(mode, active))
                .on_press(Message::SelectFilter(SidebarFilter::SubVault(v.id.clone()))),
        );
    }

    // Quiet, compact Icon-based Sync Card (ZERO dots!)
    let sync_card = build_sync_footer_card(app);

    // Clean, airy full-width utility stack matching the Workspace Sidebar nav style
    let utility_stack = column![
        util_nav_row(
            mode,
            UiIcon::Import,
            "Import",
            app.active_modal == Some(ActiveModal::UniversalImport),
            Message::OpenUniversalImportModal,
        ),
        util_nav_row(
            mode,
            UiIcon::Backup,
            "Export & Backup",
            app.active_modal == Some(ActiveModal::ExportBackup),
            Message::OpenExportBackupModal,
        ),
        util_nav_row(
            mode,
            UiIcon::Settings,
            "Settings",
            app.active_modal == Some(ActiveModal::Settings),
            Message::OpenSettingsModal,
        ),
    ]
    .spacing(3)
    .width(Length::Fill);

    // Distinct, misclick-safe Lock button separated by a 1px hairline divider + extra breathing room
    let lock_label = if app.vault.is_quick_pin_enabled() {
        "Quick Lock"
    } else {
        "Lock Vault"
    };
    let lock_section = column![
        Space::with_height(Length::Fixed(2.0)),
        horizontal_rule(1).style(hairline_rule(mode)),
        Space::with_height(Length::Fixed(4.0)),
        button(
            row![
                ui_icon(UiIcon::Lock, 13.5, p.ink_primary()),
                text(lock_label)
                    .size(12.5)
                    .font(FONT_MEDIUM)
                    .color(p.ink_primary())
                    .width(Length::Fill),
                text("Ctrl+L")
                    .size(10)
                    .font(FONT_MONO)
                    .color(p.ink_muted()),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding([8, 10])
        .style(lock_footer_button(mode))
        .on_press(Message::LockVault),
    ]
    .spacing(2)
    .width(Length::Fill);

    let scroll_nav = scrollable(
        column![categories, vaults_col]
            .spacing(12)
            .padding(Padding {
                top: 0.0,
                right: 4.0,
                bottom: 0.0,
                left: 0.0,
            })
            .width(Length::Fill),
    )
    .height(Length::Fill)
    .style(scrollable_style(mode));

    container(
        column![
            header,
            scroll_nav,
            sync_card,
            utility_stack,
            lock_section,
        ]
        .spacing(8)
        .width(Length::Fill)
        .height(Length::Fill),
    )
    .width(Length::Fixed(226.0))
    .height(Length::Fill)
    .padding([14, 12])
    .style(sidebar_container(mode))
    .into()
}

fn nav_row<'a>(
    mode: ThemeMode,
    icon: UiIcon,
    label: &'a str,
    count: usize,
    active: bool,
    filter: SidebarFilter,
) -> Element<'a, Message> {
    let p = mode.palette();
    let ico_color = if active {
        p.ink_primary()
    } else {
        p.ink_secondary()
    };

    button(
        row![
            ui_icon(icon, 14.0, ico_color),
            text(label)
                .size(12.5)
                .font(FONT_MEDIUM)
                .width(Length::Fill),
            text(count.to_string())
                .size(11)
                .font(FONT_MONO)
                .color(p.ink_muted()),
        ]
        .spacing(9)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([7, 10])
    .style(nav_item_button(mode, active))
    .on_press(Message::SelectFilter(filter))
    .into()
}

fn build_sync_footer_card(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let st = &app.sync_status;
    let is_active = app.active_modal == Some(ActiveModal::Sync);

    let time_label = if st.syncing {
        "Syncing…".to_string()
    } else if !st.enabled {
        "Local only".to_string()
    } else if st.has_error() {
        "Attention".to_string()
    } else if st.has_offline() {
        "Offline".to_string()
    } else {
        format_relative_sync_time(st.last_synced_at.as_deref())
    };

    let sync_icon_color = if st.syncing {
        p.accent_highlight()
    } else if st.has_error() {
        p.status_danger()
    } else if st.has_offline() {
        p.status_warn()
    } else if st.enabled {
        p.status_ok()
    } else {
        p.ink_secondary()
    };

    let top_row = row![
        ui_icon(UiIcon::Sync, 13.0, sync_icon_color),
        text("Sync")
            .size(12)
            .font(FONT_MEDIUM)
            .color(p.ink_primary())
            .width(Length::Fill),
        text(time_label).size(10.5).color(p.ink_muted()),
    ]
    .spacing(6)
    .align_y(Alignment::Center);

    let clouds = st.cloud_count();
    let mirrors = st.mirror_count();
    let mut chips = row![].spacing(5).align_y(Alignment::Center);

    if clouds == 0 && mirrors == 0 {
        chips = chips.push(
            container(
                row![
                    ui_icon(UiIcon::Plus, 10.0, p.ink_secondary()),
                    text("Add targets")
                        .size(10.5)
                        .font(FONT_MEDIUM)
                        .color(p.ink_secondary()),
                ]
                .spacing(4)
                .align_y(Alignment::Center),
            )
            .padding([3, 7])
            .style(mini_chip_container(
                p.canvas(),
                p.ink_secondary(),
                p.border_subtle(),
            )),
        );
    } else {
        if clouds > 0 {
            let all_ok = st.synced_cloud_count() == clouds && !st.has_error() && !st.has_offline();
            let (bg, fg, border) = if st.has_error() {
                (
                    p.status_danger_tint(),
                    p.status_danger(),
                    with_alpha(p.status_danger(), 0.35),
                )
            } else if st.has_offline() {
                (
                    p.status_warn_tint(),
                    p.status_warn(),
                    with_alpha(p.status_warn(), 0.35),
                )
            } else if all_ok {
                (
                    p.status_ok_tint(),
                    p.status_ok(),
                    with_alpha(p.status_ok(), 0.3),
                )
            } else {
                (p.canvas(), p.ink_secondary(), p.border_subtle())
            };
            let lbl = if clouds == 1 {
                "1 Cloud".to_string()
            } else {
                format!("{clouds} Clouds")
            };
            chips = chips.push(
                container(
                    row![
                        ui_icon(UiIcon::Cloud, 11.0, fg),
                        text(lbl).size(10.5).font(FONT_MEDIUM).color(fg),
                    ]
                    .spacing(4)
                    .align_y(Alignment::Center),
                )
                .padding([3, 7])
                .style(mini_chip_container(bg, fg, border)),
            );
        }

        if mirrors > 0 {
            let all_synced = st.synced_mirror_count() == mirrors;
            let (bg, fg, border) = if all_synced {
                (
                    p.status_ok_tint(),
                    p.status_ok(),
                    with_alpha(p.status_ok(), 0.3),
                )
            } else if st.unplugged_mirror_count() > 0 {
                (
                    p.status_warn_tint(),
                    p.status_warn(),
                    with_alpha(p.status_warn(), 0.3),
                )
            } else {
                (p.canvas(), p.ink_secondary(), p.border_subtle())
            };
            let lbl = if mirrors == 1 {
                "1 Mirror".to_string()
            } else {
                format!("{mirrors} Mirrors")
            };
            chips = chips.push(
                container(
                    row![
                        ui_icon(UiIcon::Usb, 11.0, fg),
                        text(lbl).size(10.5).font(FONT_MEDIUM).color(fg),
                    ]
                    .spacing(4)
                    .align_y(Alignment::Center),
                )
                .padding([3, 7])
                .style(mini_chip_container(bg, fg, border)),
            );
        }
    }

    button(
        column![
            top_row,
            horizontal_rule(1).style(hairline_rule(mode)),
            chips,
        ]
        .spacing(7)
        .width(Length::Fill),
    )
    .width(Length::Fill)
    .padding(10)
    .style(sync_card_button(mode, is_active))
    .on_press(Message::OpenCloudSyncModal)
    .into()
}

fn util_nav_row<'a>(
    mode: ThemeMode,
    icon: UiIcon,
    label: &'a str,
    active: bool,
    msg: Message,
) -> Element<'a, Message> {
    let p = mode.palette();
    let tint = if active {
        p.ink_primary()
    } else {
        p.ink_secondary()
    };

    button(
        row![
            ui_icon(icon, 14.0, tint),
            text(label)
                .size(12.5)
                .font(FONT_MEDIUM)
                .width(Length::Fill),
        ]
        .spacing(9)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([7, 10])
    .style(nav_item_button(mode, active))
    .on_press(msg)
    .into()
}
