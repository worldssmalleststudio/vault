use iced::widget::{Space, button, column, container, horizontal_rule, row, scrollable, text, text_input};
use iced::{Alignment, Element, Length};

use wss_vault_core::vault::models::{ItemData, ItemType, VaultItemView};

use crate::app::{Message, SidebarFilter, WssVaultApp};
use crate::theme::{
    FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, badge_container, hairline_rule, list_row_button,
    primary_button, scrollable_style, sidebar_container, text_input_style, with_alpha,
};
use crate::views::{clipped_input, format_otp_code, item_type_label};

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

    let top_bar = row![
        clipped_input(
            mode,
            text_input("Search vault…", &app.search_query)
                .size(13)
                .padding([8, 10])
                .style(text_input_style(mode))
                .on_input(Message::SearchChanged)
                .width(Length::Fill),
        ),
        button(text("+ New").size(12).font(FONT_SEMIBOLD))
            .padding([8, 12])
            .style(primary_button(mode))
            .on_press(Message::OpenNewItem(default_new_type)),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let list_body: Element<'_, Message> = if items.is_empty() {
        container(
            column![
                text("No items here yet")
                    .size(14)
                    .font(FONT_MEDIUM)
                    .color(p.ink_secondary()),
                text("Click + New or press Ctrl+N to store a login, 2FA code, card, or note.")
                    .size(12)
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
        let mut col = column![].spacing(4).width(Length::Fill);
        for item in items {
            let selected = app.selected_item_id.as_deref() == Some(item.id.as_str());
            let subtitle = item_subtitle(item);
            let live_otp = app.live_otp_for_item(&item.id);

            let mut title_row = row![
                text(&item.title)
                    .size(13)
                    .font(if selected { FONT_SEMIBOLD } else { FONT_MEDIUM })
                    .color(p.ink_primary())
                    .width(Length::Fill),
            ]
            .spacing(6)
            .align_y(Alignment::Center);

            if item.favorite {
                title_row = title_row.push(text("★").size(12).color(p.accent_highlight()));
            }

            let mut meta_row = row![
                text(subtitle).size(11).color(p.ink_secondary()).width(Length::Fill),
                container(
                    text(item_type_label(item.item_type))
                        .size(10)
                        .font(FONT_MEDIUM)
                        .color(p.ink_muted()),
                )
                .padding([2, 6])
                .style(badge_container(
                    p.canvas(),
                    p.ink_muted(),
                    p.border_subtle(),
                )),
            ]
            .spacing(6)
            .align_y(Alignment::Center);

            if let Some(otp) = live_otp {
                meta_row = meta_row.push(
                    container(
                        text(format_otp_code(&otp.live.code))
                            .size(10)
                            .font(FONT_MONO)
                            .color(p.accent_highlight()),
                    )
                    .padding([2, 6])
                    .style(badge_container(
                        p.accent_tint(),
                        p.accent_highlight(),
                        with_alpha(p.accent_highlight(), 0.35),
                    )),
                );
            }

            col = col.push(
                button(column![title_row, meta_row].spacing(4).width(Length::Fill))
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
        .spacing(10)
        .width(Length::Fill)
        .height(Length::Fill),
    )
    .width(Length::Fixed(310.0))
    .height(Length::Fill)
    .padding(12)
    .style(sidebar_container(mode))
    .into()
}

fn item_subtitle(item: &VaultItemView) -> String {
    match &item.data {
        ItemData::Login(l) => {
            if !l.username.is_empty() {
                l.username.clone()
            } else if !l.email.is_empty() {
                l.email.clone()
            } else if let Some(u) = l.urls.first() {
                u.clone()
            } else {
                "Login".to_string()
            }
        }
        ItemData::Authenticator(a) => {
            if !a.otp.account_name.is_empty() {
                a.otp.account_name.clone()
            } else {
                a.otp.issuer.clone()
            }
        }
        ItemData::BankCard(b) => {
            if !b.institution_name.is_empty() {
                b.institution_name.clone()
            } else if !b.account_holder.is_empty() {
                b.account_holder.clone()
            } else {
                "Bank / Card".to_string()
            }
        }
        ItemData::SecureNote(s) => {
            if !s.document_type.is_empty() {
                s.document_type.clone()
            } else {
                "Secure Note".to_string()
            }
        }
    }
}
