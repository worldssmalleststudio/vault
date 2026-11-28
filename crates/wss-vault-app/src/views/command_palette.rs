use iced::widget::{button, column, container, horizontal_rule, row, scrollable, text, text_input};
use iced::{Alignment, Element, Length, Padding};

use wss_vault_core::vault::models::ItemType;

use crate::app::{Message, PaletteAction, SidebarFilter, WssVaultApp};
use crate::icons::{UiIcon, ui_icon};
use crate::theme::{
    FONT_MEDIUM, FONT_SEMIBOLD, hairline_rule, modal_card_container, nav_item_button,
    scrollable_style, text_input_style,
};
use crate::views::{clipped_input, item_type_label, section_heading};

pub fn view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let q = app.palette_query.trim().to_ascii_lowercase();

    let mut quick_actions: Vec<(&str, &str, PaletteAction)> = vec![
        ("New Login", "Create password + optional TOTP", PaletteAction::NewItem(ItemType::Login)),
        ("New 2FA Authenticator", "Add TOTP / HOTP code", PaletteAction::NewItem(ItemType::Authenticator)),
        ("New Bank / Card", "Store card, CVV, PIN, netbanking", PaletteAction::NewItem(ItemType::BankCard)),
        ("New Secure Note", "Store IDs, keys, recovery notes", PaletteAction::NewItem(ItemType::SecureNote)),
        ("Open Authenticator Grid", "Live 2FA codes & QR scanner", PaletteAction::GoToFilter(SidebarFilter::Authenticator)),
        ("Import Passwords / 2FA (Proton Pass, Google Chrome, Bitwarden, 1Password, KeePass...)", "Universal offline importer (CSV, JSON, ZIP, .1pux, .kdbx, Aegis, 2FAS, Ente)", PaletteAction::OpenUniversalImport),
        ("Sync Destinations", "Connect unlimited cloud providers & offline USB/folder mirrors", PaletteAction::OpenCloudSync),
        ("Sync All Now", "Run encrypted convergence across all configured destinations", PaletteAction::SyncNow),
        ("Export & Backup", "Portable .wssvault & KeePass .kdbx", PaletteAction::OpenExportBackup),
        ("Settings", "Auto-lock, clipboard, passphrase", PaletteAction::OpenSettings),
        ("Toggle Website Favicons", "Opt-in online favicons for sites outside offline pack", PaletteAction::ToggleFavicons),
        ("Toggle Light / Dark Theme", "Porcelain Light ↔ Matte Carbon", PaletteAction::ToggleTheme),
        ("Lock Vault", "Quick Lock (if PIN set) or Full Lock", PaletteAction::LockVault),
        ("Full Lock Vault", "Clear Quick PIN & require Master Passphrase", PaletteAction::FullLockVault),
    ];

    quick_actions.retain(|(title, desc, _)| {
        q.is_empty()
            || title.to_ascii_lowercase().contains(&q)
            || desc.to_ascii_lowercase().contains(&q)
    });

    let matching_items: Vec<_> = app
        .snapshot
        .items
        .iter()
        .filter(|i| q.is_empty() || i.title.to_ascii_lowercase().contains(&q))
        .take(8)
        .collect();

    let mut list = column![].spacing(4).width(Length::Fill);

    if !matching_items.is_empty() {
        list = list.push(section_heading(mode, "VAULT ITEMS"));
        for item in matching_items {
            list = list.push(
                button(
                    row![
                        text(&item.title)
                            .size(13)
                            .font(FONT_MEDIUM)
                            .color(p.ink_primary())
                            .width(Length::Fill),
                        text(item_type_label(item.item_type))
                            .size(11)
                            .color(p.ink_muted()),
                    ]
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([8, 10])
                .style(nav_item_button(mode, false))
                .on_press(Message::PaletteRunAction(PaletteAction::SelectItem(
                    item.id.clone(),
                ))),
            );
        }
    }

    if !quick_actions.is_empty() {
        list = list.push(section_heading(mode, "ACTIONS"));
        for (title, desc, action) in quick_actions {
            list = list.push(
                button(
                    row![
                        text(title)
                            .size(13)
                            .font(FONT_MEDIUM)
                            .color(p.ink_primary())
                            .width(Length::Fill),
                        text(desc).size(11).color(p.ink_muted()),
                    ]
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([8, 10])
                .style(nav_item_button(mode, false))
                .on_press(Message::PaletteRunAction(action)),
            );
        }
    }

    container(
        column![
            row![
                ui_icon(UiIcon::Search, 14.0, p.ink_secondary()),
                text("Command Palette")
                    .size(14)
                    .font(FONT_SEMIBOLD)
                    .color(p.ink_primary())
                    .width(Length::Fill),
                text("Esc to close").size(11).color(p.ink_muted()),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            clipped_input(
                mode,
                text_input("Type a command or search vault items…", &app.palette_query)
                    .size(12.5)
                    .padding([9, 11])
                    .style(text_input_style(mode))
                    .on_input(Message::PaletteQueryChanged),
            ),
            horizontal_rule(1).style(hairline_rule(mode)),
            scrollable(list.padding(Padding {
                top: 0.0,
                right: 10.0,
                bottom: 0.0,
                left: 0.0,
            }))
            .height(Length::Fill)
            .style(scrollable_style(mode)),
        ]
        .spacing(10)
        .width(Length::Fill)
        .height(Length::Fill),
    )
    .max_width(560)
    .max_height(500)
    .width(Length::Fill)
    .height(Length::Fill)
    .padding(18)
    .style(modal_card_container(mode))
    .into()
}
