mod app;
mod favicons;
mod icons;
mod theme;
mod views;

use iced::{Size, window};

use crate::app::WssVaultApp;
use crate::theme::{
    FONT_SANS, INTER_MEDIUM_BYTES, INTER_REGULAR_BYTES, INTER_SEMIBOLD_BYTES, MONO_REGULAR_BYTES,
    load_window_icon,
};

fn main() -> iced::Result {
    iced::application(WssVaultApp::title, WssVaultApp::update, WssVaultApp::view)
        .theme(WssVaultApp::theme)
        .scale_factor(WssVaultApp::scale_factor)
        .subscription(WssVaultApp::subscription)
        .font(INTER_REGULAR_BYTES)
        .font(INTER_MEDIUM_BYTES)
        .font(INTER_SEMIBOLD_BYTES)
        .font(MONO_REGULAR_BYTES)
        .default_font(FONT_SANS)
        .window(window::Settings {
            size: Size::new(1220.0, 780.0),
            min_size: Some(Size::new(940.0, 620.0)),
            icon: load_window_icon(),
            #[cfg(target_os = "linux")]
            platform_specific: window::settings::PlatformSpecific {
                application_id: "wss-vault".to_string(),
                ..window::settings::PlatformSpecific::default()
            },
            ..window::Settings::default()
        })
        .run_with(WssVaultApp::new)
}
