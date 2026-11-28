use iced::widget::{
    Space, button, column, container, horizontal_rule, progress_bar, row, scrollable, text,
    text_input,
};
use iced::{Alignment, Element, Length};

use wss_vault_core::otp::rfc::OtpType;
use wss_vault_core::vault::models::{ItemType, LiveOtpEntry};

use crate::app::{Message, WssVaultApp};
use crate::theme::{
    FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, ThemeMode, canvas_container, card_container,
    elevated_card_container, hairline_rule, otp_progress_style, primary_button, scrollable_style,
    secondary_button, text_input_style,
};
use crate::views::{clipped_input, format_otp_code};

pub fn view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();

    let header = row![
        column![
            text("2FA Authenticator")
                .size(20)
                .font(FONT_SEMIBOLD)
                .color(p.ink_primary()),
            text("Live RFC 6238 TOTP & RFC 4226 HOTP codes · Zero cloud dependency")
                .size(12)
                .color(p.ink_secondary()),
        ]
        .spacing(2)
        .width(Length::Fill),
        button(text("Screen QR").size(12).font(FONT_SEMIBOLD))
            .padding([8, 12])
            .style(primary_button(mode))
            .on_press(Message::CaptureScreenQr),
        button(text("Image QR").size(12).font(FONT_MEDIUM))
            .padding([8, 12])
            .style(secondary_button(mode))
            .on_press(Message::PickQrImageFile),
        button(text("Paste URI").size(12).font(FONT_MEDIUM))
            .padding([8, 12])
            .style(secondary_button(mode))
            .on_press(Message::ToggleOtpUriInput),
        button(text("+ Manual").size(12).font(FONT_MEDIUM))
            .padding([8, 12])
            .style(secondary_button(mode))
            .on_press(Message::OpenNewItem(ItemType::Authenticator)),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let search_bar = clipped_input(
        mode,
        text_input("Filter 2FA accounts by issuer or account…", &app.search_query)
            .size(13)
            .padding([9, 12])
            .style(text_input_style(mode))
            .on_input(Message::SearchChanged),
    );

    let mut top_section = column![header, search_bar].spacing(12).width(Length::Fill);

    if app.show_otp_uri_input {
        top_section = top_section.push(
            container(
                column![
                    text("Paste an `otpauth://` URI or Google Authenticator `otpauth-migration://` export URI:")
                        .size(12)
                        .color(p.ink_secondary()),
                    row![
                        clipped_input(
                            mode,
                            text_input("otpauth://totp/… or otpauth-migration://offline?data=…", &app.otp_uri_input)
                                .font(FONT_MONO)
                                .size(12)
                                .padding([8, 10])
                                .style(text_input_style(mode))
                                .on_input(Message::OtpUriInputChanged)
                                .on_submit(Message::ImportOtpUriSubmit)
                                .width(Length::Fill),
                        ),
                        button(text("Import").size(12).font(FONT_SEMIBOLD))
                            .padding([8, 14])
                            .style(primary_button(mode))
                            .on_press(Message::ImportOtpUriSubmit),
                    ]
                    .spacing(8),
                ]
                .spacing(8),
            )
            .width(Length::Fill)
            .padding(14)
            .style(elevated_card_container(mode)),
        );
    }

    let query = app.search_query.trim().to_ascii_lowercase();
    let entries: Vec<&LiveOtpEntry> = app
        .live_otps
        .iter()
        .filter(|e| {
            query.is_empty()
                || e.title.to_ascii_lowercase().contains(&query)
                || e.issuer.to_ascii_lowercase().contains(&query)
                || e.account_name.to_ascii_lowercase().contains(&query)
        })
        .collect();

    let grid_content: Element<'_, Message> = if entries.is_empty() {
        container(
            column![
                text("No 2FA accounts yet")
                    .size(16)
                    .font(FONT_SEMIBOLD)
                    .color(p.ink_primary()),
                text("Use Screen QR (slurp + grim), upload a QR image, paste a Google Auth migration URI, or enter a Base32 secret manually.")
                    .size(13)
                    .color(p.ink_secondary())
                    .align_x(Alignment::Center),
            ]
            .spacing(8)
            .align_x(Alignment::Center),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .padding(32)
        .into()
    } else {
        // Clean 2-column responsive card grid
        let mut grid_rows = column![].spacing(12).width(Length::Fill);
        let mut idx = 0;
        while idx < entries.len() {
            let mut r = row![].spacing(12).width(Length::Fill);
            r = r.push(otp_card(mode, entries[idx]));
            if idx + 1 < entries.len() {
                r = r.push(otp_card(mode, entries[idx + 1]));
            } else {
                r = r.push(Space::with_width(Length::Fill));
            }
            grid_rows = grid_rows.push(r);
            idx += 2;
        }
        scrollable(grid_rows.padding([0, 6]))
            .height(Length::Fill)
            .style(scrollable_style(mode))
            .into()
    };

    container(
        column![
            top_section,
            horizontal_rule(1).style(hairline_rule(mode)),
            grid_content,
        ]
        .spacing(14)
        .width(Length::Fill)
        .height(Length::Fill),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .padding(24)
    .style(canvas_container(mode))
    .into()
}

fn otp_card<'a>(mode: ThemeMode, entry: &'a LiveOtpEntry) -> Element<'a, Message> {
    let p = mode.palette();
    let live = &entry.live;
    let urgent = live.otp_type == OtpType::Totp && live.remaining_seconds <= 5;
    let ratio = if live.period > 0 {
        (live.remaining_seconds as f32) / (live.period as f32)
    } else {
        1.0
    };

    let heading = if !entry.issuer.is_empty() {
        entry.issuer.as_str()
    } else {
        entry.title.as_str()
    };
    let sub = if !entry.account_name.is_empty() {
        entry.account_name.as_str()
    } else {
        entry.title.as_str()
    };

    let mut actions = row![
        button(text("Copy").size(12).font(FONT_SEMIBOLD))
            .padding([6, 12])
            .style(primary_button(mode))
            .on_press(Message::CopySecret {
                label: format!("2FA ({heading})"),
                value: live.code.clone(),
            }),
    ]
    .spacing(6);

    if live.otp_type == OtpType::Hotp {
        actions = actions.push(
            button(text("Next").size(11).font(FONT_MEDIUM))
                .padding([6, 10])
                .style(secondary_button(mode))
                .on_press(Message::IncrementHotp(entry.item_id.clone())),
        );
    }

    let mut col = column![
        row![
            column![
                text(heading)
                    .size(14)
                    .font(FONT_SEMIBOLD)
                    .color(p.ink_primary()),
                text(sub).size(11).color(p.ink_secondary()),
            ]
            .spacing(2)
            .width(Length::Fill),
            actions,
        ]
        .spacing(8)
        .align_y(Alignment::Center),
        text(format_otp_code(&live.code))
            .size(28)
            .font(FONT_MONO)
            .color(if urgent {
                p.status_warn()
            } else {
                p.ink_primary()
            }),
    ]
    .spacing(10);

    if live.otp_type == OtpType::Totp {
        col = col.push(
            progress_bar(0.0..=1.0, ratio)
                .height(Length::Fixed(4.0))
                .style(otp_progress_style(mode, urgent)),
        );
        col = col.push(
            row![
                text(format!("{}s remaining", live.remaining_seconds))
                    .size(11)
                    .font(FONT_MONO)
                    .color(if urgent { p.status_warn() } else { p.ink_muted() }),
                Space::with_width(Length::Fill),
                text(format!("Next: {}", format_otp_code(&live.next_code)))
                    .size(11)
                    .font(FONT_MONO)
                    .color(p.ink_muted()),
            ]
            .align_y(Alignment::Center),
        );
    } else {
        col = col.push(
            text(format!("HOTP Counter #{}", live.counter))
                .size(11)
                .font(FONT_MONO)
                .color(p.ink_muted()),
        );
    }

    container(col)
        .width(Length::Fill)
        .padding(16)
        .style(card_container(mode))
        .into()
}
