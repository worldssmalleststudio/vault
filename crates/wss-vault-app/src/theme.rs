use iced::border::Radius;
use iced::widget::{button, checkbox, container, progress_bar, rule, scrollable, text_input};
use iced::{Background, Border, Color, Font, Shadow, Theme};

// ============================================================================
// EMBEDDED ASSETS (Single-File Pendrive-First Binary)
// ============================================================================

pub const INTER_REGULAR_BYTES: &[u8] = include_bytes!("../../../assets/fonts/Inter-Regular.ttf");
pub const INTER_MEDIUM_BYTES: &[u8] = include_bytes!("../../../assets/fonts/Inter-Medium.ttf");
pub const INTER_SEMIBOLD_BYTES: &[u8] = include_bytes!("../../../assets/fonts/Inter-SemiBold.ttf");
pub const MONO_REGULAR_BYTES: &[u8] = include_bytes!("../../../assets/fonts/Mono-Regular.ttf");

pub const BRAND_M2_SVG_BYTES: &[u8] = include_bytes!("../../../assets/icons/wss-m2.svg");
#[cfg(test)]
pub const BRAND_ICON_PNG_32: &[u8] = include_bytes!("../../../assets/icons/wss-m2-32.png");
pub const BRAND_ICON_PNG_128: &[u8] = include_bytes!("../../../assets/icons/wss-m2-128.png");

// ============================================================================
// TYPOGRAPHY (Calm, Airy — Regular 400 / Medium 500 / SemiBold 600 + Mono)
// ============================================================================

pub const FONT_SANS: Font = Font::with_name("Inter");

pub const FONT_MEDIUM: Font = Font {
    family: iced::font::Family::Name("Inter"),
    weight: iced::font::Weight::Medium,
    stretch: iced::font::Stretch::Normal,
    style: iced::font::Style::Normal,
};

pub const FONT_SEMIBOLD: Font = Font {
    family: iced::font::Family::Name("Inter"),
    weight: iced::font::Weight::Semibold,
    stretch: iced::font::Stretch::Normal,
    style: iced::font::Style::Normal,
};

pub const FONT_MONO: Font = Font::with_name("Bitstream Vera Sans Mono");

// ============================================================================
// LOCKED WSS DIRECTION 1 PALETTE (Porcelain Light + Matte Carbon Dark + Signal Yellow)
// Zero #000000 pure black. Zero purple/indigo anywhere.
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeMode {
    Dark,
    Light,
}

impl ThemeMode {
    pub fn from_pref(s: &str) -> Self {
        if s.eq_ignore_ascii_case("light") {
            ThemeMode::Light
        } else {
            ThemeMode::Dark
        }
    }

    pub fn as_pref(self) -> &'static str {
        match self {
            ThemeMode::Dark => "dark",
            ThemeMode::Light => "light",
        }
    }

    pub fn toggled(self) -> Self {
        match self {
            ThemeMode::Dark => ThemeMode::Light,
            ThemeMode::Light => ThemeMode::Dark,
        }
    }

    pub fn palette(self) -> WssPalette {
        match self {
            ThemeMode::Dark => WssPalette::DARK,
            ThemeMode::Light => WssPalette::LIGHT,
        }
    }

    pub fn iced_theme(self) -> Theme {
        let p = self.palette();
        Theme::custom(
            match self {
                ThemeMode::Dark => "WSS Matte Carbon".to_string(),
                ThemeMode::Light => "WSS Porcelain Light".to_string(),
            },
            iced::theme::Palette {
                background: p.canvas(),
                text: p.ink_primary(),
                primary: p.accent_cta(),
                success: p.status_ok(),
                danger: p.status_danger(),
            },
        )
    }
}

/// Exact RGB hex palette tokens for WSS Direction 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WssPalette {
    pub canvas_hex: &'static str,
    pub rail_hex: &'static str,
    pub surface_hex: &'static str,
    pub elevated_hex: &'static str,
    pub hover_hex: &'static str,
    pub border_subtle_hex: &'static str,
    pub border_strong_hex: &'static str,
    pub ink_primary_hex: &'static str,
    pub ink_secondary_hex: &'static str,
    pub ink_muted_hex: &'static str,
    pub accent_cta_hex: &'static str,
    pub accent_cta_hover_hex: &'static str,
    pub accent_cta_ink_hex: &'static str,
    pub accent_highlight_hex: &'static str,
    pub status_ok_hex: &'static str,
    pub status_warn_hex: &'static str,
    pub status_danger_hex: &'static str,
}

impl WssPalette {
    pub const DARK: Self = Self {
        canvas_hex: "#111113",
        rail_hex: "#141417",
        surface_hex: "#18181B",
        elevated_hex: "#202024",
        hover_hex: "#25252A",
        border_subtle_hex: "#27272C",
        border_strong_hex: "#35353C",
        ink_primary_hex: "#F4F4F2",
        ink_secondary_hex: "#A1A1AA",
        ink_muted_hex: "#71717A",
        accent_cta_hex: "#F5E027",
        accent_cta_hover_hex: "#E5CE15",
        accent_cta_ink_hex: "#141416",
        accent_highlight_hex: "#F5E027",
        status_ok_hex: "#34B37A",
        status_warn_hex: "#E6A23C",
        status_danger_hex: "#E05A5A",
    };

    pub const LIGHT: Self = Self {
        canvas_hex: "#F7F7F5",
        rail_hex: "#F2F2EF",
        surface_hex: "#FFFFFF",
        elevated_hex: "#EFEFED",
        hover_hex: "#E8E8E4",
        border_subtle_hex: "#E4E4E0",
        border_strong_hex: "#D1D1CB",
        ink_primary_hex: "#141416",
        ink_secondary_hex: "#5C5C64",
        ink_muted_hex: "#8A8A92",
        accent_cta_hex: "#F5E027",
        accent_cta_hover_hex: "#E5CE15",
        accent_cta_ink_hex: "#141416",
        accent_highlight_hex: "#E8CE00",
        status_ok_hex: "#228A5B",
        status_warn_hex: "#C77D17",
        status_danger_hex: "#C63F3F",
    };

    #[cfg(test)]
    pub fn all_hex_tokens(&self) -> [&'static str; 17] {
        [
            self.canvas_hex,
            self.rail_hex,
            self.surface_hex,
            self.elevated_hex,
            self.hover_hex,
            self.border_subtle_hex,
            self.border_strong_hex,
            self.ink_primary_hex,
            self.ink_secondary_hex,
            self.ink_muted_hex,
            self.accent_cta_hex,
            self.accent_cta_hover_hex,
            self.accent_cta_ink_hex,
            self.accent_highlight_hex,
            self.status_ok_hex,
            self.status_warn_hex,
            self.status_danger_hex,
        ]
    }

    pub fn canvas(&self) -> Color {
        hex_color(self.canvas_hex)
    }
    pub fn rail(&self) -> Color {
        hex_color(self.rail_hex)
    }
    pub fn surface(&self) -> Color {
        hex_color(self.surface_hex)
    }
    pub fn elevated(&self) -> Color {
        hex_color(self.elevated_hex)
    }
    pub fn hover(&self) -> Color {
        hex_color(self.hover_hex)
    }
    pub fn border_subtle(&self) -> Color {
        hex_color(self.border_subtle_hex)
    }
    pub fn border_strong(&self) -> Color {
        hex_color(self.border_strong_hex)
    }
    pub fn ink_primary(&self) -> Color {
        hex_color(self.ink_primary_hex)
    }
    pub fn ink_secondary(&self) -> Color {
        hex_color(self.ink_secondary_hex)
    }
    pub fn ink_muted(&self) -> Color {
        hex_color(self.ink_muted_hex)
    }
    pub fn accent_cta(&self) -> Color {
        hex_color(self.accent_cta_hex)
    }
    pub fn accent_cta_hover(&self) -> Color {
        hex_color(self.accent_cta_hover_hex)
    }
    pub fn accent_cta_ink(&self) -> Color {
        hex_color(self.accent_cta_ink_hex)
    }
    pub fn accent_highlight(&self) -> Color {
        hex_color(self.accent_highlight_hex)
    }
    pub fn status_ok(&self) -> Color {
        hex_color(self.status_ok_hex)
    }
    pub fn status_warn(&self) -> Color {
        hex_color(self.status_warn_hex)
    }
    pub fn status_danger(&self) -> Color {
        hex_color(self.status_danger_hex)
    }

    pub fn accent_tint(&self) -> Color {
        with_alpha(self.accent_highlight(), 0.14)
    }
    pub fn status_ok_tint(&self) -> Color {
        with_alpha(self.status_ok(), 0.14)
    }
    pub fn status_warn_tint(&self) -> Color {
        with_alpha(self.status_warn(), 0.14)
    }
    pub fn status_danger_tint(&self) -> Color {
        with_alpha(self.status_danger(), 0.14)
    }
}

/// Curated vault color tags — zero purple/indigo, zero pure black.
#[cfg(test)]
pub const VAULT_COLOR_PRESETS: &[(&str, &str)] = &[
    ("Signal", "#E8CE00"),
    ("Emerald", "#2E9E6B"),
    ("Steel", "#3B82A6"),
    ("Terracotta", "#D96B43"),
    ("Sand", "#C49A45"),
    ("Slate", "#6E7A85"),
];

pub fn parse_hex_rgb(hex: &str) -> (u8, u8, u8) {
    let cleaned = hex.trim_start_matches('#');
    if cleaned.len() != 6 {
        return (24, 24, 27);
    }
    let r = u8::from_str_radix(&cleaned[0..2], 16).unwrap_or(24);
    let g = u8::from_str_radix(&cleaned[2..4], 16).unwrap_or(24);
    let b = u8::from_str_radix(&cleaned[4..6], 16).unwrap_or(27);
    (r, g, b)
}

pub fn hex_color(hex: &str) -> Color {
    let (r, g, b) = parse_hex_rgb(hex);
    Color::from_rgb8(r, g, b)
}

pub fn with_alpha(c: Color, a: f32) -> Color {
    Color { a, ..c }
}

/// WCAG 2.1 relative luminance for a `#RRGGBB` color.
#[cfg(test)]
pub fn relative_luminance(hex: &str) -> f64 {
    let (r, g, b) = parse_hex_rgb(hex);
    let lin = |ch: u8| {
        let s = (ch as f64) / 255.0;
        if s <= 0.03928 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
}

/// WCAG 2.1 contrast ratio between two `#RRGGBB` colors.
#[cfg(test)]
pub fn contrast_ratio(hex_a: &str, hex_b: &str) -> f64 {
    let l1 = relative_luminance(hex_a);
    let l2 = relative_luminance(hex_b);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    (hi + 0.05) / (lo + 0.05)
}

/// Returns true if a `#RRGGBB` hex color falls in the forbidden purple/indigo/violet zone.
#[cfg(test)]
pub fn is_purple_hex(hex: &str) -> bool {
    let cleaned = hex.trim_start_matches('#');
    if cleaned.len() != 6 {
        return false;
    }
    let (r, g, b) = parse_hex_rgb(hex);
    (b as i32) > (g as i32) + 25 && (r as i32) > (g as i32) + 15
}

// ============================================================================
// CUSTOM WIDGET STYLES (Zero Generic Default Widgets)
// ============================================================================

pub fn canvas_container(mode: ThemeMode) -> impl Fn(&Theme) -> container::Style {
    let p = mode.palette();
    move |_| container::Style {
        text_color: Some(p.ink_primary()),
        background: Some(Background::Color(p.canvas())),
        border: Border::default(),
        shadow: Shadow::default(),
    }
}

pub fn sidebar_container(mode: ThemeMode) -> impl Fn(&Theme) -> container::Style {
    let p = mode.palette();
    move |_| container::Style {
        text_color: Some(p.ink_primary()),
        background: Some(Background::Color(p.rail())),
        border: Border {
            color: p.border_subtle(),
            width: 1.0,
            radius: Radius::from(0.0),
        },
        shadow: Shadow::default(),
    }
}

pub fn list_pane_container(mode: ThemeMode) -> impl Fn(&Theme) -> container::Style {
    let p = mode.palette();
    move |_| container::Style {
        text_color: Some(p.ink_primary()),
        background: Some(Background::Color(p.canvas())),
        border: Border {
            color: p.border_subtle(),
            width: 1.0,
            radius: Radius::from(0.0),
        },
        shadow: Shadow::default(),
    }
}

pub fn card_container(mode: ThemeMode) -> impl Fn(&Theme) -> container::Style {
    let p = mode.palette();
    move |_| container::Style {
        text_color: Some(p.ink_primary()),
        background: Some(Background::Color(p.surface())),
        border: Border {
            color: p.border_subtle(),
            width: 1.0,
            radius: Radius::from(12.0),
        },
        shadow: Shadow::default(),
    }
}

pub fn monogram_container(mode: ThemeMode, radius: f32) -> impl Fn(&Theme) -> container::Style {
    let p = mode.palette();
    move |_| container::Style {
        text_color: Some(p.ink_primary()),
        background: Some(Background::Color(p.elevated())),
        border: Border {
            color: p.border_subtle(),
            width: 1.0,
            radius: Radius::from(radius),
        },
        shadow: Shadow::default(),
    }
}

pub fn mini_chip_container(
    bg: Color,
    fg: Color,
    border_col: Color,
) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        text_color: Some(fg),
        background: Some(Background::Color(bg)),
        border: Border {
            color: border_col,
            width: 1.0,
            radius: Radius::from(6.0),
        },
        shadow: Shadow::default(),
    }
}

pub fn sync_card_button(
    mode: ThemeMode,
    active: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    let p = mode.palette();
    move |_, status| {
        let (bg, border_col) = if active {
            (p.elevated(), p.border_strong())
        } else {
            match status {
                button::Status::Active => (p.surface(), p.border_subtle()),
                button::Status::Hovered | button::Status::Pressed => {
                    (p.surface(), p.border_strong())
                }
                button::Status::Disabled => (p.surface(), p.border_subtle()),
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: p.ink_primary(),
            border: Border {
                color: border_col,
                width: 1.0,
                radius: Radius::from(10.0),
            },
            shadow: Shadow::default(),
        }
    }
}

pub fn source_tile_button(
    mode: ThemeMode,
    selected: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    let p = mode.palette();
    move |_, status| {
        let (bg, border_col) = if selected {
            (p.elevated(), p.accent_highlight())
        } else {
            match status {
                button::Status::Active => (p.surface(), p.border_subtle()),
                button::Status::Hovered | button::Status::Pressed => {
                    (p.surface(), p.border_strong())
                }
                button::Status::Disabled => (p.surface(), p.border_subtle()),
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: p.ink_primary(),
            border: Border {
                color: border_col,
                width: 1.0,
                radius: Radius::from(10.0),
            },
            shadow: Shadow::default(),
        }
    }
}

pub fn code_pill_button(
    mode: ThemeMode,
    used: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    let p = mode.palette();
    move |_, status| {
        let (bg, border_col, text_col) = if used {
            (p.canvas(), p.border_subtle(), p.ink_muted())
        } else {
            match status {
                button::Status::Active => (p.canvas(), p.border_subtle(), p.ink_primary()),
                button::Status::Hovered | button::Status::Pressed => {
                    (p.elevated(), p.border_strong(), p.ink_primary())
                }
                button::Status::Disabled => (p.canvas(), p.border_subtle(), p.ink_muted()),
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: text_col,
            border: Border {
                color: border_col,
                width: 1.0,
                radius: Radius::from(7.0),
            },
            shadow: Shadow::default(),
        }
    }
}

pub fn elevated_card_container(mode: ThemeMode) -> impl Fn(&Theme) -> container::Style {
    let p = mode.palette();
    move |_| container::Style {
        text_color: Some(p.ink_primary()),
        background: Some(Background::Color(p.elevated())),
        border: Border {
            color: p.border_subtle(),
            width: 1.0,
            radius: Radius::from(8.0),
        },
        shadow: Shadow::default(),
    }
}

pub fn modal_card_container(mode: ThemeMode) -> impl Fn(&Theme) -> container::Style {
    let p = mode.palette();
    move |_| container::Style {
        text_color: Some(p.ink_primary()),
        background: Some(Background::Color(p.surface())),
        border: Border {
            color: p.border_strong(),
            width: 1.0,
            radius: Radius::from(14.0),
        },
        // Keep shadow disabled on iced_tiny_skia 0.13: Engine::draw_quad composites
        // drop shadows with clip_mask = None, which double-darkens the modal interior
        // on every partial-damage repaint (cursor blink, typing, Show/Hide toggle).
        shadow: Shadow::default(),
    }
}

/// Centered workflow modal dialog shell (`14px` radius, `1px` border_strong, canvas background
/// so nested hairline `card_container` cards retain crisp Direction 1 surface contrast).
pub fn modal_dialog_container(mode: ThemeMode) -> impl Fn(&Theme) -> container::Style {
    let p = mode.palette();
    move |_| container::Style {
        text_color: Some(p.ink_primary()),
        background: Some(Background::Color(p.canvas())),
        border: Border {
            color: p.border_strong(),
            width: 1.0,
            radius: Radius::from(14.0),
        },
        shadow: Shadow::default(),
    }
}

pub fn modal_backdrop(mode: ThemeMode) -> impl Fn(&Theme) -> container::Style {
    let alpha = match mode {
        ThemeMode::Dark => 0.68,
        ThemeMode::Light => 0.42,
    };
    move |_| container::Style {
        text_color: None,
        background: Some(Background::Color(Color::from_rgba8(10, 10, 12, alpha))),
        border: Border::default(),
        shadow: Shadow::default(),
    }
}

/// Compact 1-line pill chip / status tag / circular icon badge ONLY (`999px` pill radius).
/// NEVER use on full-width or multi-line banners/alerts — use `success_banner_container`,
/// `warning_banner_container`, or `error_banner_container` (`12px` card radius) instead.
pub fn badge_container(
    bg: Color,
    fg: Color,
    border_col: Color,
) -> impl Fn(&Theme) -> container::Style {
    move |_| container::Style {
        text_color: Some(fg),
        background: Some(Background::Color(bg)),
        border: Border {
            color: border_col,
            width: 1.0,
            radius: Radius::from(999.0),
        },
        shadow: Shadow::default(),
    }
}

/// Crisp Direction 1 card radius for full-width and multi-line banners/alerts.
pub const BANNER_CARD_RADIUS: f32 = 12.0;

pub fn success_banner_container(mode: ThemeMode) -> impl Fn(&Theme) -> container::Style {
    let p = mode.palette();
    move |_| container::Style {
        text_color: Some(p.ink_primary()),
        background: Some(Background::Color(p.surface())),
        border: Border {
            color: with_alpha(p.status_ok(), 0.35),
            width: 1.0,
            radius: Radius::from(BANNER_CARD_RADIUS),
        },
        shadow: Shadow::default(),
    }
}

pub fn warning_banner_container(mode: ThemeMode) -> impl Fn(&Theme) -> container::Style {
    let p = mode.palette();
    move |_| container::Style {
        text_color: Some(p.ink_primary()),
        background: Some(Background::Color(p.surface())),
        border: Border {
            color: with_alpha(p.status_warn(), 0.35),
            width: 1.0,
            radius: Radius::from(BANNER_CARD_RADIUS),
        },
        shadow: Shadow::default(),
    }
}

pub fn error_banner_container(mode: ThemeMode) -> impl Fn(&Theme) -> container::Style {
    let p = mode.palette();
    move |_| container::Style {
        text_color: Some(p.ink_primary()),
        background: Some(Background::Color(p.surface())),
        border: Border {
            color: with_alpha(p.status_danger(), 0.40),
            width: 1.0,
            radius: Radius::from(BANNER_CARD_RADIUS),
        },
        shadow: Shadow::default(),
    }
}

pub fn toast_container(
    mode: ThemeMode,
    tone: ToastTone,
) -> impl Fn(&Theme) -> container::Style {
    let p = mode.palette();
    let border_col = match tone {
        ToastTone::Accent => p.accent_highlight(),
        ToastTone::Ok => p.status_ok(),
        ToastTone::Warn => p.status_warn(),
        ToastTone::Danger => p.status_danger(),
    };
    move |_| container::Style {
        text_color: Some(p.ink_primary()),
        background: Some(Background::Color(p.surface())),
        border: Border {
            color: border_col,
            width: 1.0,
            radius: Radius::from(10.0),
        },
        shadow: Shadow::default(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastTone {
    Accent,
    Ok,
    Warn,
    Danger,
}

/// Signal Yellow Primary CTA button (`#F5E027` fill, `#141416` carbon ink, >13:1 AAA).
pub fn primary_button(mode: ThemeMode) -> impl Fn(&Theme, button::Status) -> button::Style {
    let p = mode.palette();
    move |_, status| {
        let (bg, alpha) = match status {
            button::Status::Active => (p.accent_cta(), 1.0),
            button::Status::Hovered => (p.accent_cta_hover(), 1.0),
            button::Status::Pressed => (p.accent_cta_hover(), 0.92),
            button::Status::Disabled => (with_alpha(p.accent_cta(), 0.45), 0.55),
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: with_alpha(p.accent_cta_ink(), alpha),
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: Radius::from(8.0),
            },
            shadow: Shadow::default(),
        }
    }
}

pub fn secondary_button(mode: ThemeMode) -> impl Fn(&Theme, button::Status) -> button::Style {
    let p = mode.palette();
    move |_, status| {
        let (bg, border_col, text_col) = match status {
            button::Status::Active => (p.elevated(), p.border_subtle(), p.ink_primary()),
            button::Status::Hovered => (p.hover(), p.border_strong(), p.ink_primary()),
            button::Status::Pressed => (p.hover(), p.border_strong(), p.ink_primary()),
            button::Status::Disabled => (p.elevated(), p.border_subtle(), p.ink_muted()),
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: text_col,
            border: Border {
                color: border_col,
                width: 1.0,
                radius: Radius::from(8.0),
            },
            shadow: Shadow::default(),
        }
    }
}

pub fn ghost_button(mode: ThemeMode) -> impl Fn(&Theme, button::Status) -> button::Style {
    let p = mode.palette();
    move |_, status| {
        let (bg, text_col) = match status {
            button::Status::Active => (Color::TRANSPARENT, p.ink_secondary()),
            button::Status::Hovered => (p.hover(), p.ink_primary()),
            button::Status::Pressed => (p.elevated(), p.ink_primary()),
            button::Status::Disabled => (Color::TRANSPARENT, p.ink_muted()),
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: text_col,
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: Radius::from(7.0),
            },
            shadow: Shadow::default(),
        }
    }
}

/// Quiet inline text link button (zero box clutter, subtle ink brighten on hover).
pub fn link_button(mode: ThemeMode) -> impl Fn(&Theme, button::Status) -> button::Style {
    let p = mode.palette();
    move |_, status| {
        let text_col = match status {
            button::Status::Active => p.ink_secondary(),
            button::Status::Hovered | button::Status::Pressed => p.ink_primary(),
            button::Status::Disabled => p.ink_muted(),
        };
        button::Style {
            background: None,
            text_color: text_col,
            border: Border::default(),
            shadow: Shadow::default(),
        }
    }
}

pub fn danger_button(mode: ThemeMode) -> impl Fn(&Theme, button::Status) -> button::Style {
    let p = mode.palette();
    move |_, status| {
        let (bg, border_col) = match status {
            button::Status::Active => (p.status_danger_tint(), with_alpha(p.status_danger(), 0.4)),
            button::Status::Hovered | button::Status::Pressed => {
                (with_alpha(p.status_danger(), 0.24), p.status_danger())
            }
            button::Status::Disabled => (p.elevated(), p.border_subtle()),
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: p.status_danger(),
            border: Border {
                color: border_col,
                width: 1.0,
                radius: Radius::from(8.0),
            },
            shadow: Shadow::default(),
        }
    }
}

/// Calm nav/list row button: NO vertical left accent stripes.
/// Uses subtle elevated surface fill + crisp hairline border when active.
pub fn nav_item_button(
    mode: ThemeMode,
    active: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    let p = mode.palette();
    move |_, status| {
        let (bg, border_col, text_col) = if active {
            (p.elevated(), p.border_strong(), p.ink_primary())
        } else {
            match status {
                button::Status::Active => (Color::TRANSPARENT, Color::TRANSPARENT, p.ink_secondary()),
                button::Status::Hovered => (p.hover(), Color::TRANSPARENT, p.ink_primary()),
                button::Status::Pressed => (p.elevated(), p.border_subtle(), p.ink_primary()),
                button::Status::Disabled => (Color::TRANSPARENT, Color::TRANSPARENT, p.ink_muted()),
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: text_col,
            border: Border {
                color: border_col,
                width: 1.0,
                radius: Radius::from(8.0),
            },
            shadow: Shadow::default(),
        }
    }
}

/// Calm item-list row button: surface fill + crisp hairline border when selected (zero left stripes).
pub fn list_row_button(
    mode: ThemeMode,
    selected: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    let p = mode.palette();
    move |_, status| {
        let (bg, border_col) = if selected {
            (p.surface(), p.border_subtle())
        } else {
            match status {
                button::Status::Active => (Color::TRANSPARENT, Color::TRANSPARENT),
                button::Status::Hovered => (p.hover(), Color::TRANSPARENT),
                button::Status::Pressed => (p.elevated(), p.border_subtle()),
                button::Status::Disabled => (Color::TRANSPARENT, Color::TRANSPARENT),
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: p.ink_primary(),
            border: Border {
                color: border_col,
                width: 1.0,
                radius: Radius::from(9.0),
            },
            shadow: Shadow::default(),
        }
    }
}

/// Compact segmented bar shell (used for Editor type bar and Settings Interface Scale).
pub fn segmented_bar_container(mode: ThemeMode) -> impl Fn(&Theme) -> container::Style {
    let p = mode.palette();
    move |_| container::Style {
        text_color: Some(p.ink_primary()),
        background: Some(Background::Color(p.surface())),
        border: Border {
            color: p.border_subtle(),
            width: 1.0,
            radius: Radius::from(9.0),
        },
        shadow: Shadow::default(),
    }
}

/// Individual segment button inside `segmented_bar_container`.
pub fn segmented_item_button(
    mode: ThemeMode,
    active: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    let p = mode.palette();
    move |_, status| {
        let (bg, text_col) = if active {
            (p.elevated(), p.ink_primary())
        } else {
            match status {
                button::Status::Active => (Color::TRANSPARENT, p.ink_secondary()),
                button::Status::Hovered | button::Status::Pressed => (p.hover(), p.ink_primary()),
                button::Status::Disabled => (Color::TRANSPARENT, p.ink_muted()),
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: text_col,
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: Radius::from(6.0),
            },
            shadow: Shadow::default(),
        }
    }
}

/// Clean surface pill button (Vault picker pill, Back button, Editor Cancel).
pub fn surface_button(
    mode: ThemeMode,
    active: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    let p = mode.palette();
    move |_, status| {
        let (bg, border_col, text_col) = if active {
            (p.elevated(), p.border_strong(), p.ink_primary())
        } else {
            match status {
                button::Status::Active => (p.surface(), p.border_subtle(), p.ink_primary()),
                button::Status::Hovered | button::Status::Pressed => {
                    (p.elevated(), p.border_strong(), p.ink_primary())
                }
                button::Status::Disabled => (p.surface(), p.border_subtle(), p.ink_muted()),
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: text_col,
            border: Border {
                color: border_col,
                width: 1.0,
                radius: Radius::from(8.0),
            },
            shadow: Shadow::default(),
        }
    }
}

/// Star favorite toggle button in Editor top bar.
pub fn star_toggle_button(
    mode: ThemeMode,
    starred: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    let p = mode.palette();
    move |_, status| {
        let (bg, border_col) = if starred {
            (p.surface(), with_alpha(p.accent_highlight(), 0.45))
        } else {
            match status {
                button::Status::Active => (p.surface(), p.border_subtle()),
                button::Status::Hovered | button::Status::Pressed => {
                    (p.elevated(), p.border_strong())
                }
                button::Status::Disabled => (p.surface(), p.border_subtle()),
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if starred {
                p.accent_highlight()
            } else {
                p.ink_secondary()
            },
            border: Border {
                color: border_col,
                width: 1.0,
                radius: Radius::from(8.0),
            },
            shadow: Shadow::default(),
        }
    }
}

/// Full-row click-to-copy button inside grouped hairline field cards (Proton Pass style).
/// Uses calm Direction 1 hover tint (`#202024` Dark / `#F2F2EE` Light) with zero border so
/// crisp `1px` dividers between rows stay intact.
pub fn field_row_button(mode: ThemeMode) -> impl Fn(&Theme, button::Status) -> button::Style {
    let p = mode.palette();
    let hover_bg = match mode {
        ThemeMode::Dark => hex_color("#202024"),
        ThemeMode::Light => hex_color("#F2F2EE"),
    };
    move |_, status| {
        let bg = match status {
            button::Status::Active | button::Status::Disabled => Color::TRANSPARENT,
            button::Status::Hovered => hover_bg,
            button::Status::Pressed => p.hover(),
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: p.ink_primary(),
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: Radius::from(0.0),
            },
            shadow: Shadow::default(),
        }
    }
}

/// Click-to-copy One-Time Code card button with Direction 1 hover tint.
pub fn otp_card_button(mode: ThemeMode) -> impl Fn(&Theme, button::Status) -> button::Style {
    let p = mode.palette();
    let hover_bg = match mode {
        ThemeMode::Dark => hex_color("#202024"),
        ThemeMode::Light => hex_color("#F2F2EE"),
    };
    move |_, status| {
        let (bg, border_col) = match status {
            button::Status::Active | button::Status::Disabled => (p.surface(), p.border_subtle()),
            button::Status::Hovered => (hover_bg, p.border_strong()),
            button::Status::Pressed => (p.hover(), p.border_strong()),
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: p.ink_primary(),
            border: Border {
                color: border_col,
                width: 1.0,
                radius: Radius::from(12.0),
            },
            shadow: Shadow::default(),
        }
    }
}

/// Distinct, misclick-safe Lock / Quick Lock button at the very bottom of the Workspace Sidebar.
pub fn lock_footer_button(mode: ThemeMode) -> impl Fn(&Theme, button::Status) -> button::Style {
    let p = mode.palette();
    move |_, status| {
        let (bg, border_col, text_col) = match status {
            button::Status::Active => (p.surface(), p.border_subtle(), p.ink_primary()),
            button::Status::Hovered | button::Status::Pressed => {
                (p.elevated(), p.border_strong(), p.ink_primary())
            }
            button::Status::Disabled => (p.surface(), p.border_subtle(), p.ink_muted()),
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: text_col,
            border: Border {
                color: border_col,
                width: 1.0,
                radius: Radius::from(8.0),
            },
            shadow: Shadow::default(),
        }
    }
}

/// Quiet inline field action button (`Show`, `Hide`, `Generate`, `Copy`, `Scan Screen QR`).
pub fn inline_action_button(mode: ThemeMode) -> impl Fn(&Theme, button::Status) -> button::Style {
    let p = mode.palette();
    move |_, status| {
        let (bg, border_col, text_col) = match status {
            button::Status::Active => (p.canvas(), p.border_subtle(), p.ink_secondary()),
            button::Status::Hovered | button::Status::Pressed => {
                (p.elevated(), p.border_strong(), p.ink_primary())
            }
            button::Status::Disabled => (p.canvas(), p.border_subtle(), p.ink_muted()),
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: text_col,
            border: Border {
                color: border_col,
                width: 1.0,
                radius: Radius::from(6.0),
            },
            shadow: Shadow::default(),
        }
    }
}

/// Quiet progressive-disclosure `+ Add ...` chip button.
pub fn add_chip_button(mode: ThemeMode) -> impl Fn(&Theme, button::Status) -> button::Style {
    let p = mode.palette();
    move |_, status| {
        let (bg, border_col, text_col) = match status {
            button::Status::Active => (Color::TRANSPARENT, p.border_strong(), p.ink_secondary()),
            button::Status::Hovered | button::Status::Pressed => {
                (p.surface(), p.border_strong(), p.ink_primary())
            }
            button::Status::Disabled => (Color::TRANSPARENT, p.border_subtle(), p.ink_muted()),
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: text_col,
            border: Border {
                color: border_col,
                width: 1.0,
                radius: Radius::from(9.0),
            },
            shadow: Shadow::default(),
        }
    }
}

/// Borderless bare input inside grouped hairline cards (matches `.finput-bare` in HTML draft).
pub fn bare_input_style(mode: ThemeMode) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    let p = mode.palette();
    move |_, _status| text_input::Style {
        background: Background::Color(Color::TRANSPARENT),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: Radius::from(0.0),
        },
        icon: p.ink_muted(),
        placeholder: p.ink_muted(),
        value: p.ink_primary(),
        selection: p.accent_tint(),
    }
}

/// Segmented pill / filter chip button.
pub fn chip_button(
    mode: ThemeMode,
    active: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    let p = mode.palette();
    move |_, status| {
        let (bg, border_col, text_col) = if active {
            (p.accent_tint(), p.accent_highlight(), p.ink_primary())
        } else {
            match status {
                button::Status::Active => (p.elevated(), p.border_subtle(), p.ink_secondary()),
                button::Status::Hovered => (p.hover(), p.border_strong(), p.ink_primary()),
                button::Status::Pressed => (p.elevated(), p.border_strong(), p.ink_primary()),
                button::Status::Disabled => (p.elevated(), p.border_subtle(), p.ink_muted()),
            }
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: text_col,
            border: Border {
                color: border_col,
                width: 1.0,
                radius: Radius::from(8.0),
            },
            shadow: Shadow::default(),
        }
    }
}

pub fn text_input_style(mode: ThemeMode) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    let p = mode.palette();
    move |_, status| {
        let (bg, border_col) = match status {
            text_input::Status::Active => (p.canvas(), p.border_subtle()),
            text_input::Status::Hovered => (p.canvas(), p.border_strong()),
            text_input::Status::Focused => (p.canvas(), p.accent_highlight()),
            text_input::Status::Disabled => (p.elevated(), p.border_subtle()),
        };
        text_input::Style {
            background: Background::Color(bg),
            border: Border {
                color: border_col,
                width: 1.0,
                radius: Radius::from(8.0),
            },
            icon: p.ink_muted(),
            placeholder: p.ink_muted(),
            value: p.ink_primary(),
            selection: p.accent_tint(),
        }
    }
}

pub fn scrollable_style(mode: ThemeMode) -> impl Fn(&Theme, scrollable::Status) -> scrollable::Style {
    let p = mode.palette();
    move |_, status| {
        let scroller_color = match status {
            scrollable::Status::Active => with_alpha(p.border_strong(), 0.7),
            scrollable::Status::Hovered { .. } | scrollable::Status::Dragged { .. } => {
                p.ink_muted()
            }
        };
        let rail = scrollable::Rail {
            background: None,
            border: Border::default(),
            scroller: scrollable::Scroller {
                color: scroller_color,
                border: Border {
                    color: Color::TRANSPARENT,
                    width: 0.0,
                    radius: Radius::from(4.0),
                },
            },
        };
        scrollable::Style {
            container: container::Style::default(),
            vertical_rail: rail,
            horizontal_rail: rail,
            gap: None,
        }
    }
}

pub fn hairline_rule(mode: ThemeMode) -> impl Fn(&Theme) -> rule::Style {
    let p = mode.palette();
    move |_| rule::Style {
        color: p.border_subtle(),
        width: 1,
        radius: Radius::from(0.0),
        fill_mode: rule::FillMode::Full,
    }
}

pub fn otp_progress_style(
    mode: ThemeMode,
    urgent: bool,
) -> impl Fn(&Theme) -> progress_bar::Style {
    let p = mode.palette();
    move |_| progress_bar::Style {
        background: Background::Color(p.elevated()),
        bar: Background::Color(if urgent {
            p.status_warn()
        } else {
            p.accent_highlight()
        }),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: Radius::from(999.0),
        },
    }
}

pub fn strength_bar_style(
    mode: ThemeMode,
    score: u8,
) -> impl Fn(&Theme) -> progress_bar::Style {
    let p = mode.palette();
    let bar_col = if score < 40 {
        p.status_danger()
    } else if score < 70 {
        p.status_warn()
    } else {
        p.status_ok()
    };
    move |_| progress_bar::Style {
        background: Background::Color(p.elevated()),
        bar: Background::Color(bar_col),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: Radius::from(999.0),
        },
    }
}

pub fn checkbox_style(mode: ThemeMode) -> impl Fn(&Theme, checkbox::Status) -> checkbox::Style {
    let p = mode.palette();
    move |_, status| {
        let is_checked = matches!(
            status,
            checkbox::Status::Active { is_checked: true }
                | checkbox::Status::Hovered { is_checked: true }
                | checkbox::Status::Disabled { is_checked: true }
        );
        checkbox::Style {
            background: Background::Color(if is_checked {
                p.accent_cta()
            } else {
                p.canvas()
            }),
            icon_color: p.accent_cta_ink(),
            border: Border {
                color: if is_checked {
                    p.accent_cta()
                } else {
                    p.border_strong()
                },
                width: 1.0,
                radius: Radius::from(4.0),
            },
            text_color: Some(p.ink_primary()),
        }
    }
}

pub fn load_window_icon() -> Option<iced::window::Icon> {
    let img = image::load_from_memory(BRAND_ICON_PNG_128).ok()?.to_rgba8();
    let (w, h) = img.dimensions();
    iced::window::icon::from_rgba(img.into_raw(), w, h).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_direction1_palette_locked_tokens_and_zero_black_zero_purple() {
        for palette in [WssPalette::DARK, WssPalette::LIGHT] {
            for hex in palette.all_hex_tokens() {
                let lower = hex.to_ascii_lowercase();
                assert_ne!(lower, "#000000", "Pure #000000 black is forbidden");
                assert_ne!(lower, "#000", "Pure #000 black is forbidden");
                assert!(
                    !is_purple_hex(hex),
                    "Purple/indigo hex {hex} is forbidden in WSS Direction 1"
                );
            }
        }

        // Exact locked hex tokens
        assert_eq!(WssPalette::LIGHT.canvas_hex, "#F7F7F5");
        assert_eq!(WssPalette::LIGHT.surface_hex, "#FFFFFF");
        assert_eq!(WssPalette::LIGHT.elevated_hex, "#EFEFED");
        assert_eq!(WssPalette::LIGHT.border_subtle_hex, "#E4E4E0");
        assert_eq!(WssPalette::LIGHT.ink_primary_hex, "#141416");
        assert_eq!(WssPalette::LIGHT.ink_secondary_hex, "#5C5C64");
        assert_eq!(WssPalette::LIGHT.ink_muted_hex, "#8A8A92");
        assert_eq!(WssPalette::LIGHT.accent_highlight_hex, "#E8CE00");

        assert_eq!(WssPalette::DARK.canvas_hex, "#111113");
        assert_eq!(WssPalette::DARK.surface_hex, "#18181B");
        assert_eq!(WssPalette::DARK.elevated_hex, "#202024");
        assert_eq!(WssPalette::DARK.border_subtle_hex, "#27272C");
        assert_eq!(WssPalette::DARK.ink_primary_hex, "#F4F4F2");
        assert_eq!(WssPalette::DARK.ink_secondary_hex, "#A1A1AA");
        assert_eq!(WssPalette::DARK.ink_muted_hex, "#71717A");
        assert_eq!(WssPalette::DARK.accent_highlight_hex, "#F5E027");

        // Vault color presets also contain zero black and zero purple
        for &(_name, hex) in VAULT_COLOR_PRESETS {
            assert_ne!(hex.to_ascii_lowercase(), "#000000");
            assert!(!is_purple_hex(hex), "Vault preset {hex} must not be purple");
        }
    }

    #[test]
    fn test_signal_yellow_cta_contrast_exceeds_12_to_1_aaa() {
        let ratio = contrast_ratio(
            WssPalette::DARK.accent_cta_hex,
            WssPalette::DARK.accent_cta_ink_hex,
        );
        assert!(
            ratio > 12.0,
            "Signal Yellow CTA contrast must exceed 12:1 AAA (got {ratio:.2}:1)"
        );
        let hover_ratio = contrast_ratio(
            WssPalette::DARK.accent_cta_hover_hex,
            WssPalette::DARK.accent_cta_ink_hex,
        );
        assert!(
            hover_ratio > 11.0,
            "Signal Yellow hover CTA contrast must stay AAA (got {hover_ratio:.2}:1)"
        );
    }

    #[test]
    fn test_embedded_fonts_and_m2_svg_assets_integrity() {
        // Verify TTF magic bytes (\x00\x01\x00\x00) for all 4 embedded fonts
        for (name, bytes) in [
            ("Inter-Regular", INTER_REGULAR_BYTES),
            ("Inter-Medium", INTER_MEDIUM_BYTES),
            ("Inter-SemiBold", INTER_SEMIBOLD_BYTES),
            ("Mono-Regular", MONO_REGULAR_BYTES),
        ] {
            assert!(bytes.len() > 20_000, "{name} font seems truncated");
            assert_eq!(
                &bytes[0..4],
                &[0x00, 0x01, 0x00, 0x00],
                "{name} must be a valid TrueType (.ttf) font"
            );
        }

        // Verify exact M2 SVG mark
        let svg_str = std::str::from_utf8(BRAND_M2_SVG_BYTES).expect("M2 SVG must be valid UTF-8");
        assert!(svg_str.contains("viewBox=\"0 0 128 128\""));
        assert!(svg_str.contains("#F5E027"));
        assert!(svg_str.contains("#18181B"));
        assert!(!svg_str.contains("#000000"));

        // Verify window PNG icons decode cleanly
        let icon = load_window_icon().expect("Window icon PNG must decode into RGBA");
        let _ = icon;
        assert_eq!(&BRAND_ICON_PNG_32[0..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(&BRAND_ICON_PNG_128[0..8], b"\x89PNG\r\n\x1a\n");
    }

    #[test]
    fn test_full_width_banners_and_cards_use_crisp_card_radius_never_pill() {
        let assert_card_radius = |name: &str, r: Radius, min: f32, max: f32| {
            for corner in [r.top_left, r.top_right, r.bottom_right, r.bottom_left] {
                assert!(
                    corner >= min && corner <= max,
                    "{name} must use crisp card radius in [{min}, {max}] (never pill radius), got {corner}"
                );
            }
        };

        for mode in [ThemeMode::Dark, ThemeMode::Light] {
            let theme = mode.iced_theme();
            let p = mode.palette();

            let ok = success_banner_container(mode)(&theme);
            assert_card_radius("success_banner_container", ok.border.radius, 10.0, 12.0);
            assert_eq!(ok.background, Some(Background::Color(p.surface())));
            assert_eq!(ok.border.width, 1.0);

            let warn = warning_banner_container(mode)(&theme);
            assert_card_radius("warning_banner_container", warn.border.radius, 10.0, 12.0);
            assert_eq!(warn.background, Some(Background::Color(p.surface())));
            assert_eq!(warn.border.width, 1.0);

            let err = error_banner_container(mode)(&theme);
            assert_card_radius("error_banner_container", err.border.radius, 10.0, 12.0);
            assert_eq!(err.background, Some(Background::Color(p.surface())));
            assert_eq!(err.border.width, 1.0);

            for tone in [
                ToastTone::Accent,
                ToastTone::Ok,
                ToastTone::Warn,
                ToastTone::Danger,
            ] {
                let toast = toast_container(mode, tone)(&theme);
                assert_card_radius("toast_container", toast.border.radius, 10.0, 14.0);
            }

            let card = card_container(mode)(&theme);
            assert_card_radius("card_container", card.border.radius, 10.0, 14.0);

            let modal = modal_card_container(mode)(&theme);
            assert_card_radius("modal_card_container", modal.border.radius, 10.0, 14.0);

            let elevated = elevated_card_container(mode)(&theme);
            assert_card_radius("elevated_card_container", elevated.border.radius, 8.0, 14.0);
        }
    }
}
