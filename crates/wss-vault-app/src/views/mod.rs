pub mod authenticator;
pub mod cloud_sync;
pub mod command_palette;
pub mod export_backup;
pub mod import_modal;
pub mod item_detail;
pub mod item_editor;
pub mod item_list;
pub mod lock_screen;
pub mod settings;
pub mod sidebar;

use iced::widget::{Space, button, column, container, row, svg, text};
use iced::{Alignment, Element, Length};

use wss_vault_core::vault::models::ItemType;

use crate::app::{Message, ToastState};
use crate::theme::{
    BRAND_M2_SVG_BYTES, FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, ThemeMode, ToastTone,
    badge_container, ghost_button, secondary_button, toast_container, with_alpha,
};

pub fn brand_svg<'a>(size: f32) -> Element<'a, Message> {
    let handle = svg::Handle::from_memory(BRAND_M2_SVG_BYTES);
    svg(handle)
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
        .into()
}

pub fn item_type_label(t: ItemType) -> &'static str {
    match t {
        ItemType::Login => "Login",
        ItemType::Authenticator => "2FA",
        ItemType::BankCard => "Bank & Card",
        ItemType::SecureNote => "Secure Note",
    }
}

pub fn format_otp_code(code: &str) -> String {
    if code.len() == 6 {
        format!("{} {}", &code[0..3], &code[3..6])
    } else if code.len() == 8 {
        format!("{} {}", &code[0..4], &code[4..8])
    } else {
        code.to_string()
    }
}

pub fn format_bytes(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", (bytes as f64) / 1024.0)
    } else {
        format!("{:.2} MB", (bytes as f64) / (1024.0 * 1024.0))
    }
}

pub fn format_relative_sync_time(iso: Option<&str>) -> String {
    let Some(iso_str) = iso else {
        return "Never".to_string();
    };
    let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(iso_str) else {
        return "Recently".to_string();
    };
    let diff = chrono::Utc::now()
        .signed_duration_since(parsed.with_timezone(&chrono::Utc))
        .num_seconds()
        .max(0);
    if diff < 45 {
        "Just now".to_string()
    } else if diff < 3600 {
        format!("{}m ago", diff / 60)
    } else if diff < 86_400 {
        format!("{}h ago", diff / 3600)
    } else {
        format!("{}d ago", diff / 86_400)
    }
}

pub fn field_label<'a>(mode: ThemeMode, label: &'a str) -> Element<'a, Message> {
    let p = mode.palette();
    text(label)
        .size(11)
        .font(FONT_MEDIUM)
        .color(p.ink_muted())
        .into()
}

pub fn section_heading<'a>(mode: ThemeMode, title: &'a str) -> Element<'a, Message> {
    let p = mode.palette();
    text(title)
        .size(12)
        .font(FONT_SEMIBOLD)
        .color(p.ink_secondary())
        .into()
}

pub fn error_banner<'a>(mode: ThemeMode, msg: String) -> Element<'a, Message> {
    let p = mode.palette();
    container(
        text(msg)
            .size(12)
            .font(FONT_MEDIUM)
            .color(p.status_danger()),
    )
    .width(Length::Fill)
    .padding([10, 12])
    .style(badge_container(
        p.status_danger_tint(),
        p.status_danger(),
        with_alpha(p.status_danger(), 0.45),
    ))
    .into()
}

pub fn ok_banner<'a>(mode: ThemeMode, msg: String) -> Element<'a, Message> {
    let p = mode.palette();
    container(text(msg).size(12).font(FONT_MEDIUM).color(p.status_ok()))
        .width(Length::Fill)
        .padding([10, 12])
        .style(badge_container(
            p.status_ok_tint(),
            p.status_ok(),
            with_alpha(p.status_ok(), 0.45),
        ))
        .into()
}

pub fn copyable_field_row<'a>(
    mode: ThemeMode,
    label: &'a str,
    value: &'a str,
    secret_key: Option<&'a str>,
    revealed: bool,
    monospace: bool,
) -> Element<'a, Message> {
    let p = mode.palette();
    let display_val = if secret_key.is_some() && !revealed {
        "••••••••••••".to_string()
    } else {
        value.to_string()
    };

    let val_text = if monospace {
        text(display_val)
            .size(13)
            .font(FONT_MONO)
            .color(p.ink_primary())
    } else {
        text(display_val).size(13).color(p.ink_primary())
    };

    let mut actions = row![].spacing(6).align_y(Alignment::Center);

    if let Some(key) = secret_key {
        actions = actions.push(
            button(text(if revealed { "Hide" } else { "Show" }).size(11))
                .padding([4, 8])
                .style(ghost_button(mode))
                .on_press(Message::ToggleRevealField(key.to_string())),
        );
    }

    actions = actions.push(
        button(text("Copy").size(11).font(FONT_MEDIUM))
            .padding([4, 10])
            .style(secondary_button(mode))
            .on_press(Message::CopySecret {
                label: label.to_string(),
                value: value.to_string(),
            }),
    );

    row![
        column![field_label(mode, label), val_text]
            .spacing(3)
            .width(Length::Fill),
        actions,
    ]
    .spacing(12)
    .align_y(Alignment::Center)
    .width(Length::Fill)
    .into()
}

pub fn toast_overlay<'a>(mode: ThemeMode, toast: &'a ToastState) -> Element<'a, Message> {
    let p = mode.palette();
    let accent_color = match toast.tone {
        ToastTone::Accent => p.accent_highlight(),
        ToastTone::Ok => p.status_ok(),
        ToastTone::Warn => p.status_warn(),
        ToastTone::Danger => p.status_danger(),
    };

    let detail_text = if toast.is_clipboard_countdown {
        Some(format!(
            "Auto-clears clipboard in {}s (smart-check)",
            toast.remaining_seconds
        ))
    } else {
        toast.detail.clone()
    };

    let mut body = column![
        text(&toast.title)
            .size(13)
            .font(FONT_SEMIBOLD)
            .color(p.ink_primary())
    ]
    .spacing(2);

    if let Some(d) = detail_text {
        body = body.push(text(d).size(11).color(p.ink_secondary()));
    }

    let card = container(
        row![
            container(Space::with_width(0))
                .width(Length::Fixed(8.0))
                .height(Length::Fixed(8.0))
                .style(crate::theme::dot_container(accent_color)),
            body,
            button(text("×").size(14))
                .padding([2, 6])
                .style(ghost_button(mode))
                .on_press(Message::DismissToast),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .padding([10, 14])
    .style(toast_container(mode, toast.tone));

    container(card)
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Alignment::End)
        .align_y(Alignment::End)
        .padding(20)
        .into()
}
