use iced::widget::{
    Space, button, column, container, horizontal_rule, row, scrollable, stack, text, text_input,
};
use iced::{Alignment, Element, Length, Padding};

use wss_vault_core::otp::rfc::OtpType;
use wss_vault_core::vault::models::{ItemType, LiveOtpEntry};

use crate::app::{Message, WssVaultApp};
use crate::icons::{UiIcon, totp_countdown_ring_svg, ui_icon};
use crate::theme::{
    FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, canvas_container, card_container,
    elevated_card_container, hairline_rule, primary_button, scrollable_style, secondary_button,
    text_input_style,
};
use crate::views::{clipped_input, format_otp_code, otp_entry_badge};

pub fn view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let clear_secs = app.prefs.clipboard_clear_seconds;
    let subtitle = if clear_secs == 0 {
        "Click Copy on any card · clipboard auto-clear off".to_string()
    } else {
        format!("Click Copy on any card · clears clipboard in {clear_secs}s")
    };

    let header = row![
        column![
            text("Authenticator")
                .size(18)
                .font(FONT_SEMIBOLD)
                .color(p.ink_primary()),
            text(subtitle)
                .size(12.5)
                .color(p.ink_secondary()),
        ]
        .spacing(3)
        .width(Length::Fill),
        button(text("Import QR").size(12).font(FONT_MEDIUM))
            .padding([7, 12])
            .style(secondary_button(mode))
            .on_press(Message::PickQrImageFile),
        button(text("Paste URI").size(12).font(FONT_MEDIUM))
            .padding([7, 12])
            .style(secondary_button(mode))
            .on_press(Message::ToggleOtpUriInput),
        button(text("+ Manual").size(12).font(FONT_MEDIUM))
            .padding([7, 12])
            .style(secondary_button(mode))
            .on_press(Message::OpenNewItem(ItemType::Authenticator)),
        button(text("Scan Screen QR").size(12).font(FONT_SEMIBOLD))
            .padding([7, 14])
            .style(primary_button(mode))
            .on_press(Message::CaptureScreenQr),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let search_bar = clipped_input(
        mode,
        text_input("Filter 2FA accounts by issuer or account…", &app.search_query)
            .size(12)
            .padding([7, 10])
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
                ui_icon(UiIcon::Clock, 28.0, p.ink_muted()),
                text("No 2FA accounts yet")
                    .size(16)
                    .font(FONT_SEMIBOLD)
                    .color(p.ink_primary()),
                text("Scan a QR code on screen, import a QR image, paste an otpauth:// URI, or add a Base32 secret manually.")
                    .size(12.5)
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
        let mut grid_rows = column![].spacing(12).width(Length::Fill);
        let mut idx = 0;
        while idx < entries.len() {
            let mut r = row![].spacing(12).width(Length::Fill);
            r = r.push(otp_card(app, entries[idx]));
            if idx + 1 < entries.len() {
                r = r.push(otp_card(app, entries[idx + 1]));
            } else {
                r = r.push(Space::with_width(Length::Fill));
            }
            grid_rows = grid_rows.push(r);
            idx += 2;
        }
        scrollable(grid_rows.padding(Padding {
            top: 0.0,
            right: 14.0,
            bottom: 12.0,
            left: 0.0,
        }))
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
        .spacing(16)
        .width(Length::Fill)
        .height(Length::Fill),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .padding(Padding {
        top: 20.0,
        right: 18.0,
        bottom: 20.0,
        left: 26.0,
    })
    .style(canvas_container(mode))
    .into()
}

fn otp_card<'a>(app: &'a WssVaultApp, entry: &'a LiveOtpEntry) -> Element<'a, Message> {
    let mode = app.theme_mode;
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

    // Draft v2 crisp circular countdown ring with centered monospace seconds
    let right_indicator: Element<'a, Message> = if live.otp_type == OtpType::Totp {
        let ring = totp_countdown_ring_svg(mode, ratio, urgent, 30.0);
        let secs = container(
            text(format!("{}", live.remaining_seconds))
                .size(9.5)
                .font(FONT_MONO)
                .color(if urgent {
                    p.status_warn()
                } else {
                    p.ink_secondary()
                }),
        )
        .width(Length::Fixed(30.0))
        .height(Length::Fixed(30.0))
        .align_x(Alignment::Center)
        .align_y(Alignment::Center);

        stack![ring, secs]
            .width(Length::Fixed(30.0))
            .height(Length::Fixed(30.0))
            .into()
    } else {
        container(
            text(format!("#{}", live.counter))
                .size(10.5)
                .font(FONT_MONO)
                .color(p.ink_muted()),
        )
        .padding([4, 7])
        .style(elevated_card_container(mode))
        .into()
    };

    let top_row = row![
        row![
            otp_entry_badge(app, entry, 32.0),
            column![
                text(heading)
                    .size(13.5)
                    .font(FONT_MEDIUM)
                    .color(p.ink_primary()),
                text(sub).size(11).color(p.ink_secondary()),
            ]
            .spacing(2),
        ]
        .spacing(10)
        .align_y(Alignment::Center)
        .width(Length::Fill),
        right_indicator,
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    let mut bottom_actions = row![].spacing(6).align_y(Alignment::Center);
    if live.otp_type == OtpType::Hotp {
        bottom_actions = bottom_actions.push(
            button(text("Next").size(11).font(FONT_MEDIUM))
                .padding([5, 9])
                .style(secondary_button(mode))
                .on_press(Message::IncrementHotp(entry.item_id.clone())),
        );
    }
    bottom_actions = bottom_actions.push(
        button(text("Copy").size(11.5).font(FONT_MEDIUM))
            .padding([6, 11])
            .style(secondary_button(mode))
            .on_press(Message::CopySecret {
                label: format!("2FA ({heading})"),
                value: live.code.clone(),
            }),
    );

    let bottom_row = row![
        text(format_otp_code(&live.code))
            .size(25)
            .font(FONT_MONO)
            .color(if urgent {
                p.status_warn()
            } else {
                p.ink_primary()
            })
            .width(Length::Fill),
        bottom_actions,
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    container(column![top_row, bottom_row].spacing(13).width(Length::Fill))
        .width(Length::Fill)
        .padding([15, 16])
        .style(card_container(mode))
        .into()
}
