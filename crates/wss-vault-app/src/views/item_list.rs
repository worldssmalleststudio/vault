use iced::widget::{Space, button, column, container, horizontal_rule, row, scrollable, text, text_input};
use iced::{Alignment, Element, Length, Padding};

use wss_vault_core::vault::models::{ItemData, ItemType, VaultItemView};

use crate::app::{Message, SidebarFilter, WssVaultApp};
use crate::icons::{UiIcon, ui_icon};
use crate::theme::{
    FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, hairline_rule, list_pane_container, list_row_button,
    mini_chip_container, primary_button, scrollable_style, secondary_button, text_input_style,
    with_alpha,
};
use crate::views::{clipped_input, monogram_badge};

pub fn view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let items = app.filtered_items();

    let default_new_type = match app.filter {
        SidebarFilter::BankCards => ItemType::BankCard,
        SidebarFilter::SecureNotes => ItemType::SecureNote,
        SidebarFilter::Authenticator => ItemType::Authenticator,
        _ => ItemType::Login,
    };

    // Draft v2 header: Clipped search box + Ctrl K keycap button + 30x30 Signal Yellow "+" button
    let top_bar = row![
        clipped_input(
            mode,
            text_input("Search vault…", &app.search_query)
                .size(12)
                .padding([7, 9])
                .style(text_input_style(mode))
                .on_input(Message::SearchChanged)
                .width(Length::Fill),
        ),
        button(
            text("Ctrl K")
                .size(10)
                .font(FONT_MONO)
                .color(p.ink_muted()),
        )
        .padding([6, 7])
        .style(secondary_button(mode))
        .on_press(Message::ToggleCommandPalette),
        button(
            container(ui_icon(UiIcon::Plus, 15.0, p.accent_cta_ink()))
                .width(Length::Fixed(30.0))
                .height(Length::Fixed(30.0))
                .align_x(Alignment::Center)
                .align_y(Alignment::Center),
        )
        .padding(0)
        .style(primary_button(mode))
        .on_press(Message::OpenNewItem(default_new_type)),
    ]
    .spacing(6)
    .padding([12, 12])
    .align_y(Alignment::Center);

    let list_body: Element<'_, Message> = if items.is_empty() {
        container(
            column![
                text("No matching items")
                    .size(13.5)
                    .font(FONT_MEDIUM)
                    .color(p.ink_secondary()),
                text("Click + or press Ctrl+N to add a login, 2FA code, card, or note.")
                    .size(11.5)
                    .color(p.ink_muted())
                    .align_x(Alignment::Center),
            ]
            .spacing(6)
            .align_x(Alignment::Center),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .padding(20)
        .into()
    } else {
        let mut col = column![]
            .spacing(4)
            .padding(Padding {
                top: 8.0,
                right: 12.0,
                bottom: 10.0,
                left: 8.0,
            })
            .width(Length::Fill);
        for item in items {
            let selected = app.selected_item_id.as_deref() == Some(item.id.as_str());
            let vault_name = app
                .snapshot
                .vaults
                .iter()
                .find(|v| v.id == item.vault_id)
                .map(|v| v.name.as_str());
            let subtitle = item_subtitle(item, vault_name);
            let has_totp = item.data.otp_config().is_some();

            let mut title_row = row![
                text(&item.title)
                    .size(13)
                    .font(if selected { FONT_SEMIBOLD } else { FONT_MEDIUM })
                    .color(p.ink_primary())
                    .width(Length::Fill),
            ]
            .spacing(5)
            .align_y(Alignment::Center);

            if item.favorite {
                title_row = title_row.push(ui_icon(UiIcon::StarFilled, 11.0, p.accent_highlight()));
            }

            if has_totp {
                title_row = title_row.push(
                    container(
                        text("2FA")
                            .size(10)
                            .font(FONT_MONO)
                            .color(p.ink_primary()),
                    )
                    .padding([2, 5])
                    .style(mini_chip_container(
                        p.accent_tint(),
                        p.ink_primary(),
                        with_alpha(p.accent_highlight(), 0.25),
                    )),
                );
            }

            let row_body = row![
                monogram_badge(mode, &item.title, 32.0),
                column![
                    title_row,
                    text(subtitle).size(11.5).color(p.ink_secondary()),
                ]
                .spacing(2)
                .width(Length::Fill),
            ]
            .spacing(10)
            .align_y(Alignment::Center)
            .width(Length::Fill);

            col = col.push(
                button(row_body)
                    .width(Length::Fill)
                    .padding([10, 12])
                    .style(list_row_button(mode, selected))
                    .on_press(Message::SelectItem(item.id.clone())),
            );
        }

        scrollable(col)
            .height(Length::Fill)
            .style(scrollable_style(mode))
            .into()
    };

    container(
        column![
            top_bar,
            horizontal_rule(1).style(hairline_rule(mode)),
            list_body,
            Space::with_height(0),
        ]
        .width(Length::Fill)
        .height(Length::Fill),
    )
    .width(Length::Fixed(286.0))
    .height(Length::Fill)
    .style(list_pane_container(mode))
    .into()
}

fn item_subtitle(item: &VaultItemView, vault_name: Option<&str>) -> String {
    match &item.data {
        ItemData::Login(l) => {
            if !l.email.is_empty() {
                l.email.clone()
            } else if !l.username.is_empty() {
                l.username.clone()
            } else if let Some(u) = l.urls.first() {
                u.clone()
            } else {
                "Login".to_string()
            }
        }
        ItemData::Authenticator(a) => {
            if !a.otp.account_name.is_empty() {
                a.otp.account_name.clone()
            } else if !a.otp.issuer.is_empty() {
                a.otp.issuer.clone()
            } else {
                "Authenticator".to_string()
            }
        }
        ItemData::BankCard(b) => {
            let suffix = vault_name.map(|v| format!(" · {v}")).unwrap_or_default();
            if !b.card_number.trim().is_empty() {
                let digits: String = b.card_number.chars().filter(|c| c.is_ascii_digit()).collect();
                if digits.len() >= 4 {
                    return format!("•••• {}{suffix}", &digits[digits.len() - 4..]);
                }
            }
            if !b.institution_name.is_empty() {
                format!("{}{suffix}", b.institution_name)
            } else if !b.account_holder.is_empty() {
                format!("{}{suffix}", b.account_holder)
            } else {
                format!("Bank & Card{suffix}")
            }
        }
        ItemData::SecureNote(s) => {
            let suffix = vault_name.map(|v| format!(" · {v}")).unwrap_or_default();
            if !item.attachments.is_empty() {
                let n = item.attachments.len();
                format!(
                    "{n} encrypted file{}{suffix}",
                    if n == 1 { "" } else { "s" }
                )
            } else if !s.document_type.is_empty() {
                format!("{}{suffix}", s.document_type)
            } else {
                format!("Secure Note{suffix}")
            }
        }
    }
}
