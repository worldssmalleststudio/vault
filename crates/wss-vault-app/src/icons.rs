use iced::border::Radius;
use iced::widget::{container, svg};
use iced::{Alignment, Background, Border, Color, Element, Length, Shadow, Theme};

use wss_vault_core::sync::config::SyncBrand;
use wss_vault_core::vault::models::canonical_vault_icon;

use crate::theme::{ThemeMode, hex_color, with_alpha};

// ============================================================================
// MONOCHROME UI & NAVIGATION LINE ICONS (16x16 viewBox, explicit #FFFFFF stroke)
// Always rendered with `svg::Style { color: Some(tint) }` so `usvg`/`tiny-skia`
// tints them cleanly on both Matte Carbon Dark and Porcelain Light — NEVER
// relying on `currentColor` which can render invisible!
// ============================================================================

const SVG_GRID: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2.2" y="2.2" width="4.6" height="4.6" rx="1.1"/><rect x="9.2" y="2.2" width="4.6" height="4.6" rx="1.1"/><rect x="2.2" y="9.2" width="4.6" height="4.6" rx="1.1"/><rect x="9.2" y="9.2" width="4.6" height="4.6" rx="1.1"/></svg>"##;

const SVG_CLOCK: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="8" r="5.8"/><path d="M8 4.8V8l2.3 1.4"/></svg>"##;

const SVG_KEY: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="5.4" cy="8" r="2.7"/><path d="M8.1 8h5.7M11.6 8v2.2M13.6 8v1.6"/></svg>"##;

const SVG_CARD: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="1.8" y="3.2" width="12.4" height="9.6" rx="1.8"/><path d="M1.8 6.8h12.4M4.4 10h2.6"/></svg>"##;

const SVG_DOC: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M4 2.2h5.2l3.3 3.3v8.3a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V3.2a1 1 0 0 1 1-1z"/><path d="M9 2.2v3.5h3.5M5.4 8.8h5.2M5.4 11.4h3.4"/></svg>"##;

const SVG_STAR: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M8 2.1l1.8 3.6 4 .6-2.9 2.8.7 4L8 11.2 4.4 13.1l.7-4-2.9-2.8 4-.6L8 2.1z"/></svg>"##;

const SVG_STAR_FILLED: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="#FFFFFF" stroke="#FFFFFF" stroke-width="1.1" stroke-linejoin="round"><path d="M8 2.1l1.8 3.6 4 .6-2.9 2.8.7 4L8 11.2 4.4 13.1l.7-4-2.9-2.8 4-.6L8 2.1z"/></svg>"##;

// Vault Icons
const SVG_HOME: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M2.4 7.2L8 2.6l5.6 4.6V13a1 1 0 0 1-1 1H3.4a1 1 0 0 1-1-1V7.2z"/><path d="M6.2 14V9.8h3.6V14"/></svg>"##;

const SVG_BRIEFCASE: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="5" width="12" height="8.6" rx="1.6"/><path d="M5.6 5V3.6a1 1 0 0 1 1-1h2.8a1 1 0 0 1 1 1V5M2 8.4h12"/></svg>"##;

const SVG_BANK: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M2 6h12L8 2.4 2 6zM3.6 6v6.2M6.5 6v6.2M9.5 6v6.2M12.4 6v6.2M2 12.8h12"/></svg>"##;

const SVG_SHIELD: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M8 2.1l5.1 2v3.7c0 3.2-2.1 5.5-5.1 6.4-3-.9-5.1-3.2-5.1-6.4V4.1l5.1-2z"/><path d="M8 5.8v4.2M5.9 7.9h4.2"/></svg>"##;

const SVG_FOLDER: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M2.2 4.2h4.1l1.5 1.5h6a1 1 0 0 1 1 1v5.6a1 1 0 0 1-1 1H2.2a1 1 0 0 1-1-1V5.2a1 1 0 0 1 1-1z"/></svg>"##;

const SVG_GLOBE: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="8" r="5.8"/><path d="M2.2 8h11.6M8 2.2c1.6 1.6 2.4 3.6 2.4 5.8s-.8 4.2-2.4 5.8c-1.6-1.6-2.4-3.6-2.4-5.8S6.4 3.8 8 2.2z"/></svg>"##;

// Action & Utility Icons
const SVG_SYNC: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M13.2 8a5.2 5.2 0 1 1-1.4-3.5M13.2 2.8v2.8h-2.8"/></svg>"##;

const SVG_CLOUD: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M4.4 12.2h7.3a2.6 2.6 0 0 0 .4-5.2A3.9 3.9 0 0 0 4.6 5.6a2.9 2.9 0 0 0-.2 6.6z"/></svg>"##;

const SVG_USB: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="5.2" width="8" height="8.4" rx="1.5"/><path d="M5.6 5.2V2.4h4.8v2.8M7 3.8h.1M9 3.8h.1"/></svg>"##;

const SVG_SERVER: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2.2" y="2.6" width="11.6" height="4.4" rx="1.1"/><rect x="2.2" y="9" width="11.6" height="4.4" rx="1.1"/><path d="M4.6 4.8h.1M4.6 11.2h.1"/></svg>"##;

const SVG_IMPORT: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M8 2.4v7.4M5.2 7.2L8 10l2.8-2.8M2.8 12.6h10.4"/></svg>"##;

const SVG_BACKUP: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M2.4 4.2h11.2v8.8a1 1 0 0 1-1 1H3.4a1 1 0 0 1-1-1V4.2zM1.8 2.4h12.4v2H1.8zM6.2 7.8h3.6"/></svg>"##;

const SVG_SETTINGS: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="8" r="2.2"/><path d="M8 2v1.6M8 12.4V14M2 8h1.6M12.4 8H14M3.8 3.8l1.1 1.1M11.1 11.1l1.1 1.1M12.2 3.8l-1.1 1.1M4.9 11.1l-1.1 1.1"/></svg>"##;

const SVG_LOCK: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3.2" y="7" width="9.6" height="6.6" rx="1.4"/><path d="M5.4 7V5.2a2.6 2.6 0 0 1 5.2 0V7"/></svg>"##;

const SVG_PLUS: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round"><path d="M8 3.2v9.6M3.2 8h9.6"/></svg>"##;

const SVG_EDIT: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M11.4 2.6l2 2-7.6 7.6-2.6.6.6-2.6 7.6-7.6z"/></svg>"##;

const SVG_MOVE: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M2.4 4.2h4l1.4 1.4h5.8a1 1 0 0 1 1 1v5.6a1 1 0 0 1-1 1H2.4a1 1 0 0 1-1-1V5.2a1 1 0 0 1 1-1z"/><path d="M6.4 9.2h3.4M8.4 7.6l1.6 1.6-1.6 1.6"/></svg>"##;

const SVG_COPY: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="5.4" y="5.4" width="8.2" height="8.2" rx="1.4"/><path d="M10.6 5.4V3.6a1.2 1.2 0 0 0-1.2-1.2H3.6a1.2 1.2 0 0 0-1.2 1.2v5.8a1.2 1.2 0 0 0 1.2 1.2h1.8"/></svg>"##;

const SVG_EYE: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M1.8 8s2.4-4 6.2-4 6.2 4 6.2 4-2.4 4-6.2 4-6.2-4-6.2-4z"/><circle cx="8" cy="8" r="1.8"/></svg>"##;

const SVG_EYE_OFF: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M2.2 2.2l11.6 11.6M6.4 4.2A6.5 6.5 0 0 1 8 4c3.8 0 6.2 4 6.2 4a11 11 0 0 1-2.2 2.5M9.6 11.8A6.5 6.5 0 0 1 8 12c-3.8 0-6.2-4-6.2-4a11 11 0 0 1 2.4-2.7"/></svg>"##;

const SVG_TRASH: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M2.6 4.4h10.8M6 4.4V3a.8.8 0 0 1 .8-.8h2.4a.8.8 0 0 1 .8.8v1.4M4 4.4l.7 8.8a1 1 0 0 0 1 .9h4.6a1 1 0 0 0 1-.9l.7-8.8"/></svg>"##;

const SVG_SUN: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round"><circle cx="8" cy="8" r="2.8"/><path d="M8 1.8v1.5M8 12.7v1.5M1.8 8h1.5M12.7 8h1.5M3.6 3.6l1.1 1.1M11.3 11.3l1.1 1.1M12.4 3.6l-1.1 1.1M4.7 11.3l-1.1 1.1"/></svg>"##;

const SVG_MOON: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M12.8 9.8A5.2 5.2 0 1 1 6.2 3.2a4.2 4.2 0 0 0 6.6 6.6z"/></svg>"##;

const SVG_SEARCH: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round"><circle cx="7.2" cy="7.2" r="4.4"/><path d="M10.5 10.5l3.1 3.1"/></svg>"##;

const SVG_CHECK: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 8.4l3.3 3.3 6.7-7"/></svg>"##;

const SVG_BACK: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M10.5 3.4L5.9 8l4.6 4.6"/></svg>"##;

const SVG_CLOSE: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.7" stroke-linecap="round"><path d="M4 4l8 8M12 4l-8 8"/></svg>"##;

const SVG_WARN: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" fill="none" stroke="#FFFFFF" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M8 2.4l5.8 10.4a.8.8 0 0 1-.7 1.2H2.9a.8.8 0 0 1-.7-1.2L8 2.4zM8 6.4v3.2M8 11.6h.01"/></svg>"##;

// ============================================================================
// BRAND MARKS FOR BRAND-COLORED 32x32 ICON TILES (Universal Import + Sync)
// Third-party brand mark vector paths are sourced from Simple Icons (CC0-1.0
// public domain, https://simpleicons.org), each normalized to `viewBox="0 0 24 24"`
// with explicit hex `fill` attributes on `<path>` (never `currentColor`) so
// Iced's `usvg`/`resvg`/`tiny-skia` pipeline renders them crisply and reliably.
// ============================================================================

/// Proton Pass overlapping rounded-diamond mark (Simple Icons `protonpass`, CC0-1.0)
/// rendered in crisp `#FFFFFF` on `#6D4AFF` Proton tile.
const BRAND_PROTON_PASS: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#FFFFFF" d="M6.918 3.33c.837-.837 1.256-1.255 1.738-1.412a2.114 2.114 0 0 1 1.307 0c.482.157.9.575 1.738 1.413l6.278 6.277c.837.837 1.255 1.256 1.412 1.739.138.424.138.881 0 1.306-.157.483-.575.901-1.412 1.738L11.7 20.67c-.837.837-1.256 1.256-1.738 1.412a2.114 2.114 0 0 1-1.307 0c-.482-.156-.9-.575-1.738-1.412l-3.886-3.886C1.358 15.109.52 14.27.207 13.306a4.228 4.228 0 0 1 0-2.613c.314-.965 1.15-1.802 2.825-3.476L6.918 3.33zm16.875 7.364c-.314-.966-1.15-1.803-2.825-3.477l-4.185-4.185C15.109 1.358 14.272.52 13.306.207a4.227 4.227 0 0 0-2.612 0c-.377.122-.735.327-1.13.628.24.02.478.057.708.132.71.231 1.217.737 2.136 1.656l6.278 6.278c.919.92 1.425 1.425 1.656 2.137.205.629.205 1.294 0 1.924-.23.711-.737 1.217-1.656 2.136l-6.278 6.278c-.919.92-1.425 1.425-2.136 1.657-.23.074-.468.112-.709.132.395.3.754.506 1.13.628.85.276 1.764.276 2.613 0 .966-.314 1.803-1.15 3.477-2.825l4.185-4.185c1.674-1.674 2.511-2.511 2.825-3.477a4.227 4.227 0 0 0 0-2.612z"/></svg>"##;

/// Google Chrome official emblem (Simple Icons `googlechrome`, CC0-1.0)
/// rendered in crisp `#FFFFFF` on `#4285F4` Google Blue tile.
const BRAND_GOOGLE_CHROME: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#FFFFFF" d="M12 0C8.21 0 4.831 1.757 2.632 4.501l3.953 6.848A5.454 5.454 0 0 1 12 6.545h10.691A12 12 0 0 0 12 0zM1.931 5.47A11.943 11.943 0 0 0 0 12c0 6.012 4.42 10.991 10.189 11.864l3.953-6.847a5.45 5.45 0 0 1-6.865-2.29zm13.342 2.166a5.446 5.446 0 0 1 1.45 7.09l.002.001h-.002l-5.344 9.257c.206.01.413.016.621.016 6.627 0 12-5.373 12-12 0-1.54-.29-3.011-.818-4.364zM12 16.364a4.364 4.364 0 1 1 0-8.728 4.364 4.364 0 0 1 0 8.728Z"/></svg>"##;

/// Bitwarden official split shield (Simple Icons `bitwarden`, CC0-1.0)
/// rendered in crisp `#FFFFFF` on `#175DDC` tile.
const BRAND_BITWARDEN: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#FFFFFF" d="M21.722.296A.964.964 0 0 0 21.018 0H2.982a.959.959 0 0 0-.703.296.96.96 0 0 0-.297.702v12c0 .895.174 1.783.523 2.665.349.88.783 1.66 1.3 2.345.517.68 1.132 1.346 1.848 1.993a21.807 21.807 0 0 0 1.98 1.609c.605.427 1.235.83 1.893 1.212.657.381 1.125.638 1.4.772.276.134.5.241.664.311a.916.916 0 0 0 .814 0c.168-.073.389-.177.667-.311.275-.134.743-.394 1.401-.772a25.305 25.305 0 0 0 1.894-1.212A21.891 21.891 0 0 0 18.348 20c.716-.647 1.33-1.31 1.847-1.993s.949-1.463 1.3-2.345c.35-.879.524-1.767.524-2.665V1.001a.95.95 0 0 0-.297-.705zm-2.325 12.815c0 4.344-7.397 8.087-7.397 8.087V2.57h7.397v10.54z"/></svg>"##;

/// 1Password official precision keyhole ring (Simple Icons `1password`, CC0-1.0)
/// rendered in crisp `#FFFFFF` on `#0094F5` tile.
const BRAND_ONEPASSWORD: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#FFFFFF" d="M12 0c6.627 0 12 5.373 12 12 0 6.628-5.373 12-12 12S0 18.628 0 12C0 5.373 5.373 0 12 0m-.893 4.86c-.485 0-.727.001-.913.095a.87.87 0 0 0-.378.379c-.094.185-.095.428-.095.912v2.747c0 .12 0 .182.016.238q.02.075.065.138a1 1 0 0 0 .175.162l.695.564c.113.092.17.139.19.194a.22.22 0 0 1 0 .15c-.02.056-.077.102-.19.194l-.695.564a1 1 0 0 0-.175.162.4.4 0 0 0-.065.138 1 1 0 0 0-.016.238v6.019c0 .485 0 .728.095.913a.87.87 0 0 0 .378.378c.186.094.428.094.913.094h1.786c.485 0 .727 0 .913-.094a.87.87 0 0 0 .378-.378c.095-.185.095-.428.095-.913v-2.747c0-.12 0-.182-.016-.238a.4.4 0 0 0-.065-.138 1 1 0 0 0-.175-.162l-.695-.564c-.113-.092-.17-.138-.191-.193a.22.22 0 0 1 0-.152c.02-.055.078-.1.19-.193l.696-.564a1 1 0 0 0 .175-.162.4.4 0 0 0 .065-.138 1 1 0 0 0 .016-.238V6.246c0-.484 0-.727-.095-.912a.87.87 0 0 0-.378-.379c-.186-.094-.428-.094-.913-.094Z"/></svg>"##;

/// KeePassXC official circular key emblem (Simple Icons `keepassxc`, CC0-1.0)
/// rendered in crisp `#FFFFFF` on `#6CAC4D` tile.
const BRAND_KEEPASSXC: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#FFFFFF" d="M12 0C5.378 0 0 5.378 0 12c0 6.623 5.378 12 12 12 6.623 0 12-5.377 12-12 0-6.622-5.377-12-12-12zm0 .791a11.203 11.203 0 0 1 11.209 11.21A11.202 11.202 0 0 1 12 23.208 11.203 11.203 0 0 1 .791 12 11.203 11.203 0 0 1 12.001.791zm0 1.871a9.356 9.356 0 0 0-1.705.162A1.746 1.746 0 0 0 12 4.95a1.746 1.746 0 0 0 1.706-2.126A9.342 9.342 0 0 0 12 2.662zM7.2 4a9.338 9.338 0 0 0-4.54 8 9.338 9.338 0 0 0 18.677 0 9.338 9.338 0 0 0-4.54-7.998 4.888 4.888 0 0 1-2.701 5.365l-.12 2.066 1.482 1.483-1.483 1.482.989.989-.989.988.12 1.857L12 20.328l-2.096-2.096V9.367A4.89 4.89 0 0 1 7.2 4zm3.4 6.543v6.99h.7v-6.99z"/></svg>"##;

/// Apple Passwords official Apple mark (Simple Icons `apple`, CC0-1.0)
/// rendered in crisp `#FFFFFF` on dark carbon tile.
const BRAND_APPLE_PASSWORDS: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#FFFFFF" d="M12.152 6.896c-.948 0-2.415-1.078-3.96-1.04-2.04.027-3.91 1.183-4.961 3.014-2.117 3.675-.546 9.103 1.519 12.09 1.013 1.454 2.208 3.09 3.792 3.039 1.52-.065 2.09-.987 3.935-.987 1.831 0 2.35.987 3.96.948 1.637-.026 2.676-1.48 3.676-2.948 1.156-1.688 1.636-3.325 1.662-3.415-.039-.013-3.182-1.221-3.22-4.857-.026-3.04 2.48-4.494 2.597-4.559-1.429-2.09-3.623-2.324-4.39-2.376-2-.156-3.675 1.09-4.61 1.09zM15.53 3.83c.843-1.012 1.4-2.427 1.245-3.83-1.207.052-2.662.805-3.532 1.818-.78.896-1.454 2.338-1.273 3.714 1.338.104 2.715-.688 3.559-1.701"/></svg>"##;

/// Firefox Browser official emblem (Simple Icons `firefoxbrowser`, CC0-1.0)
/// rendered in crisp `#FFFFFF` on `#FF7139` tile.
const BRAND_FIREFOX: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#FFFFFF" d="M8.824 7.287c.008 0 .004 0 0 0zm-2.8-1.4c.006 0 .003 0 0 0zm16.754 2.161c-.505-1.215-1.53-2.528-2.333-2.943.654 1.283 1.033 2.57 1.177 3.53l.002.02c-1.314-3.278-3.544-4.6-5.366-7.477-.091-.147-.184-.292-.273-.446a3.545 3.545 0 01-.13-.24 2.118 2.118 0 01-.172-.46.03.03 0 00-.027-.03.038.038 0 00-.021 0l-.006.001a.037.037 0 00-.01.005L15.624 0c-2.585 1.515-3.657 4.168-3.932 5.856a6.197 6.197 0 00-2.305.587.297.297 0 00-.147.37c.057.162.24.24.396.17a5.622 5.622 0 012.008-.523l.067-.005a5.847 5.847 0 011.957.222l.095.03a5.816 5.816 0 01.616.228c.08.036.16.073.238.112l.107.055a5.835 5.835 0 01.368.211 5.953 5.953 0 012.034 2.104c-.62-.437-1.733-.868-2.803-.681 4.183 2.09 3.06 9.292-2.737 9.02a5.164 5.164 0 01-1.513-.292 4.42 4.42 0 01-.538-.232c-1.42-.735-2.593-2.121-2.74-3.806 0 0 .537-2 3.845-2 .357 0 1.38-.998 1.398-1.287-.005-.095-2.029-.9-2.817-1.677-.422-.416-.622-.616-.8-.767a3.47 3.47 0 00-.301-.227 5.388 5.388 0 01-.032-2.842c-1.195.544-2.124 1.403-2.8 2.163h-.006c-.46-.584-.428-2.51-.402-2.913-.006-.025-.343.176-.389.206-.406.29-.787.616-1.136.974-.397.403-.76.839-1.085 1.303a9.816 9.816 0 00-1.562 3.52c-.003.013-.11.487-.19 1.073-.013.09-.026.181-.037.272a7.8 7.8 0 00-.069.667l-.002.034-.023.387-.001.06C.386 18.795 5.593 24 12.016 24c5.752 0 10.527-4.176 11.463-9.661.02-.149.035-.298.052-.448.232-1.994-.025-4.09-.753-5.844z"/></svg>"##;

/// 2FA Apps authenticator starburst mark (Simple Icons `googleauthenticator`, CC0-1.0)
/// rendered in carbon ink `#141416` on Signal Yellow `#F5E027` tile.
const BRAND_TWOFA_APPS: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#141416" d="M6.957 1.3379A2.0133 2.0133 0 0 0 6 1.6074c-.967.5583-1.2985 1.7947-.7402 2.7617L8.498 9.9785H2.0215C.9049 9.9785 0 10.8835 0 12c0 1.1166.905 2.0215 2.0215 2.0215H8.498l-3.2382 5.6094c-.5583.967-.2268 2.2034.7402 2.7617.967.5582 2.2034.2267 2.7617-.7403L12 16.045l3.2383 5.6074c.5583.967 1.7947 1.2985 2.7617.7403.967-.5583 1.2985-1.7947.7402-2.7617l-3.2382-5.6094h6.4765C23.0951 14.0215 24 13.1165 24 12c0-1.1166-.905-2.0215-2.0215-2.0215H15.502l3.2382-5.6094c.5583-.967.2268-2.2034-.7402-2.7617-.967-.5582-2.2034-.2267-2.7617.7403L12 7.955 8.7617 2.3477C8.378 1.6829 7.674 1.3193 6.957 1.3379Zm9.959 1.0058c.1932-.0127.3928.0317.5781.1387.4944.2854.6565.8866.3711 1.3809l-4.1132 7.125h8.2265c.5709 0 1.0117.4408 1.0117 1.0117s-.4408 1.0117-1.0117 1.0117H14.92l-1.168-2.0234-1.168-2.0235 3.5294-6.1113c.1783-.3089.4808-.4885.8027-.5098zm-9.9336.004c.3587-.0093.7081.166.9043.5058l3.5293 6.1113-1.168 2.0235-1.168 2.0234H2.0216c-.5709 0-1.0117-.4408-1.0117-1.0117s.4408-1.0117 1.0117-1.0117h8.2265l-4.1132-7.125c-.2854-.4943-.1233-1.0955.371-1.3809a.9891.9891 0 0 1 .4766-.1347ZM9.666 14.0215h4.668l3.5312 6.1152c.2854.4943.1233 1.0955-.371 1.3809-.4942.2852-1.0956.1231-1.381-.3711L12 14.0254l-4.1133 7.121c-.2853.4943-.8867.6564-1.3808.3712-.4944-.2854-.6565-.8866-.3711-1.3809Z"/></svg>"##;

/// LastPass official dots-and-cursor emblem (Simple Icons `lastpass`, CC0-1.0)
/// rendered in crisp `#FFFFFF` on `#D32D27` tile.
const BRAND_LASTPASS_OTHER: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#FFFFFF" d="M22.629,6.857c0-0.379,0.304-0.686,0.686-0.686C23.693,6.171,24,6.483,24,6.857 v10.286c0,0.379-0.304,0.686-0.686,0.686c-0.379,0-0.686-0.312-0.686-0.686V6.857z M2.057,10.286c1.136,0,2.057,0.921,2.057,2.057 S3.193,14.4,2.057,14.4S0,13.479,0,12.343S0.921,10.286,2.057,10.286z M9.6,10.286c1.136,0,2.057,0.921,2.057,2.057 S10.736,14.4,9.6,14.4s-2.057-0.921-2.057-2.057S8.464,10.286,9.6,10.286z M17.143,10.286c1.136,0,2.057,0.921,2.057,2.057 S18.279,14.4,17.143,14.4s-2.057-0.921-2.057-2.057S16.007,10.286,17.143,10.286z"/></svg>"##;

// Sync Provider Brand Marks (all rendered cleanly in crisp #FFFFFF on their brand-colored tiles)

/// Cloudflare official cloud emblem (Simple Icons `cloudflare`, CC0-1.0)
/// rendered on `#F38020` Cloudflare orange tile.
const BRAND_CLOUDFLARE_R2: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#FFFFFF" d="M16.5088 16.8447c.1475-.5068.0908-.9707-.1553-1.3154-.2246-.3164-.6045-.499-1.0615-.5205l-8.6592-.1123a.1559.1559 0 0 1-.1333-.0713c-.0283-.042-.0351-.0986-.021-.1553.0278-.084.1123-.1484.2036-.1562l8.7359-.1123c1.0351-.0489 2.1601-.8868 2.5537-1.9136l.499-1.3013c.0215-.0561.0293-.1128.0147-.168-.5625-2.5463-2.835-4.4453-5.5499-4.4453-2.5039 0-4.6284 1.6177-5.3876 3.8614-.4927-.3658-1.1187-.5625-1.794-.499-1.2026.119-2.1665 1.083-2.2861 2.2856-.0283.31-.0069.6128.0635.894C1.5683 13.171 0 14.7754 0 16.752c0 .1748.0142.3515.0352.5273.0141.083.0844.1475.1689.1475h15.9814c.0909 0 .1758-.0645.2032-.1553l.12-.4268zm2.7568-5.5634c-.0771 0-.1611 0-.2383.0112-.0566 0-.1054.0415-.127.0976l-.3378 1.1744c-.1475.5068-.0918.9707.1543 1.3164.2256.3164.6055.498 1.0625.5195l1.8437.1133c.0557 0 .1055.0263.1329.0703.0283.043.0351.1074.0214.1562-.0283.084-.1132.1485-.204.1553l-1.921.1123c-1.041.0488-2.1582.8867-2.5527 1.914l-.1406.3585c-.0283.0713.0215.1416.0986.1416h6.5977c.0771 0 .1474-.0489.169-.126.1122-.4082.1757-.837.1757-1.2803 0-2.6025-2.125-4.727-4.7344-4.727"/></svg>"##;

/// Amazon S3 official bucket emblem (Simple Icons v13.0.0 `amazons3`, CC0-1.0)
/// rendered on `#FF9900` AWS amber tile.
const BRAND_AWS_S3: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#FFFFFF" d="M20.913 13.147l.12-.895c.947.576 1.258.922 1.354 1.071-.16.031-.562.046-1.474-.176zm-2.174 7.988a.547.547 0 0 0-.005.073c0 .084-.207.405-1.124.768a10.28 10.28 0 0 1-1.438.432c-1.405.325-3.128.504-4.853.504-4.612 0-7.412-1.184-7.412-1.704a.547.547 0 0 0-.005-.073L1.81 5.602c.135.078.28.154.432.227.042.02.086.038.128.057.134.062.272.122.417.18l.179.069c.154.058.314.114.478.168.043.013.084.029.13.043.207.065.423.127.646.187l.176.044c.175.044.353.087.534.127a23.414 23.414 0 0 0 .843.17l.121.023c.252.045.508.085.768.122.071.011.144.02.216.03.2.027.4.053.604.077l.24.027c.245.026.49.05.74.07l.081.009c.275.022.552.04.83.056l.233.012c.21.01.422.018.633.025a33.088 33.088 0 0 0 2.795-.026l.232-.011c.278-.016.555-.034.83-.056l.08-.008c.25-.02.497-.045.742-.072l.238-.026c.205-.024.408-.05.609-.077.07-.01.141-.019.211-.03.261-.037.519-.078.772-.122l.111-.02c.215-.04.427-.082.634-.125l.212-.047c.186-.041.368-.085.546-.13l.166-.042c.225-.06.444-.122.654-.189.04-.012.077-.026.115-.038a10.6 10.6 0 0 0 .493-.173c.058-.021.114-.044.17-.066.15-.06.293-.12.43-.185.038-.017.079-.034.116-.052.153-.073.3-.15.436-.228l-.976 7.245c-2.488-.78-5.805-2.292-7.311-3a1.09 1.09 0 0 0-1.088-1.085c-.6 0-1.088.489-1.088 1.088 0 .6.488 1.089 1.088 1.089.196 0 .378-.056.537-.148 1.72.812 5.144 2.367 7.715 3.15zm-7.42-20.047c5.677 0 9.676 1.759 9.75 2.736l-.014.113c-.01.033-.031.067-.048.101-.015.028-.026.057-.047.087-.024.033-.058.068-.09.102-.028.03-.051.06-.084.09-.038.035-.087.07-.133.105-.04.03-.074.06-.119.091-.053.036-.116.071-.177.107-.05.03-.095.06-.15.09-.068.036-.147.073-.222.11-.059.028-.114.057-.177.085-.084.038-.177.074-.268.111-.068.027-.13.054-.203.082-.097.036-.205.072-.31.107-.075.026-.148.053-.228.079-.111.035-.233.069-.35.103-.085.024-.165.05-.253.073-.124.034-.258.065-.389.098-.093.022-.181.046-.278.068-.139.032-.287.061-.433.091-.098.02-.191.041-.293.06-.155.03-.32.057-.482.084-.1.018-.198.036-.302.052-.166.026-.342.048-.515.072-.11.014-.213.03-.325.044-.181.023-.372.041-.56.06-.11.012-.218.025-.332.036-.188.016-.386.029-.58.043-.122.009-.24.02-.364.028-.207.012-.422.02-.635.028-.12.005-.234.012-.354.016a35.605 35.605 0 0 1-2.069 0c-.12-.004-.234-.011-.352-.016-.214-.008-.43-.016-.637-.028-.122-.008-.238-.02-.36-.027-.195-.015-.394-.028-.584-.044-.11-.01-.215-.024-.324-.035-.19-.02-.384-.038-.568-.06l-.315-.044c-.176-.024-.355-.046-.525-.073-.1-.015-.192-.033-.29-.05-.167-.028-.335-.055-.494-.086-.096-.018-.183-.038-.276-.056-.151-.032-.305-.062-.45-.095-.09-.02-.173-.043-.26-.064-.138-.034-.277-.067-.407-.102-.082-.022-.157-.046-.235-.069a11.75 11.75 0 0 1-.368-.108c-.075-.024-.141-.049-.213-.073-.11-.037-.223-.075-.325-.113-.067-.025-.125-.051-.188-.077-.096-.038-.195-.076-.282-.115-.06-.027-.11-.054-.166-.08-.08-.039-.162-.077-.233-.116-.052-.028-.094-.055-.142-.084-.063-.038-.13-.075-.185-.113-.043-.029-.075-.058-.113-.086-.048-.037-.098-.073-.139-.11-.032-.029-.054-.057-.08-.087-.033-.035-.069-.07-.093-.104-.02-.03-.031-.058-.046-.086-.018-.035-.039-.068-.049-.102l-.015-.113c.076-.977 4.074-2.736 9.748-2.736zm12.182 12.124c-.118-.628-.84-1.291-2.31-2.128l.963-7.16a.531.531 0 0 0 .005-.073C22.16 1.581 16.447 0 11.32 0 6.194 0 .482 1.581.482 3.851a.58.58 0 0 0 .005.072L2.819 21.25c.071 2.002 5.236 2.75 8.5 2.75 1.805 0 3.615-.188 5.098-.531.598-.138 1.133-.3 1.592-.48 1.18-.467 1.789-1.053 1.813-1.739l.945-7.018c.557.131 1.016.197 1.389.197.54 0 .902-.137 1.134-.413a.956.956 0 0 0 .21-.804Z"/></svg>"##;

/// Backblaze official flame emblem (Simple Icons `backblaze`, CC0-1.0)
/// rendered on `#E21E29` Backblaze crimson tile.
const BRAND_BACKBLAZE_B2: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#FFFFFF" d="M9.3108.0003c.6527 1.3502 1.5666 4.0812-1.3887 7.1738-1.8096 1.8796-3.078 3.8487-2.3496 6.0644.3642 1.1037 1.1864 2.5079 2.8867 2.7852.6107.1008 1.3425-.0006 1.7403-.1406 2.4538-.8544 2.098-3.4138 1.5546-5.0469-.07-.2129-.1915-.7333-.2363-.9238-.3726-1.6023.776-2.6562 1.129-3.8047.028-.0925.0534-.1819.0702-.2715.042-.21.067-.423.0781-.6387 0-1.8264-.9882-2.6303-1.7754-3.5996C10.1794.5643 9.3107.0003 9.3107.0003Zm6.2754 6.0175s-.709.3366-1.2188.8829c-.4454.4818-.8635.8789-1.2949 1.8593-.028.14-.0518.2863-.0742.4375-.2325 1.6416 1.1473 3.1446.7187 5.1895-.112.535-.3554.7123-.7812 1.6367-.5098 1.1065-.383 2.588.3594 3.5293.6723.8488 1.879 1.2321 3.0527.9492 2.1065-.5042 3.0646-2.2822 2.8965-4.2851-.1317-1.58-.8154-2.7536-2.754-4.961-.9607-1.0925-1.6072-2.409-1.5624-3.4062.1373-1.2074.6582-1.832.6582-1.832zM4.8928 15.1936c-.0222.0145-.0439.0614-.0586.1602a.0469.0469 0 0 1-.0059.0195v.01c-.1148.5406-.1649 1.823.1153 2.9687.353 1.4427 1.4175 3.902 4.412 5.129 2.5184 1.0336 5.718.5411 7.8497-1.627.5294-.5435.408-.4897-.4883-.2012v-.002c-1.1121.3558-3.5182.5463-4.7676-1-1.5239-1.8852-.4302-3.3633-1.3574-3.1504-3.6164.8348-5.2667-1.4657-5.5469-2.1016-.0023-.002-.0857-.2487-.1523-.205z"/></svg>"##;

/// MinIO official bird emblem (Simple Icons `minio`, CC0-1.0)
/// rendered on `#C72E49` MinIO crimson tile.
const BRAND_MINIO_S3: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#FFFFFF" d="M13.2072.006c-.6216-.0478-1.2.1943-1.6211.582a2.15 2.15 0 0 0-.0938 3.0352l3.4082 3.5507a3.042 3.042 0 0 1-.664 4.6875l-.463.2383V7.2853a15.4198 15.4198 0 0 0-8.0174 10.4862v.0176l6.5487-3.3281v7.621L13.7794 24V13.6817l.8965-.4629a4.4432 4.4432 0 0 0 1.2207-7.0292l-3.371-3.5254a.7489.7489 0 0 1 .037-1.0547.7522.7522 0 0 1 1.0567.0371l.4668.4863-.006.0059 4.0704 4.2441a.0566.0566 0 0 0 .082 0 .06.06 0 0 0 0-.0703l-3.1406-5.1425-.1484.1425.1484-.1445C14.4945.3926 13.8287.0538 13.2072.006Zm-.9024 9.8652v2.9941l-4.1523 2.1484a13.9787 13.9787 0 0 1 2.7676-3.9277 14.1784 14.1784 0 0 1 1.3847-1.2148z"/></svg>"##;

/// Nextcloud official triple-ring emblem (Simple Icons `nextcloud`, CC0-1.0)
/// rendered on `#0082C9` Nextcloud blue tile.
const BRAND_NEXTCLOUD: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#FFFFFF" d="M12.018 6.537c-2.5 0-4.6 1.712-5.241 4.015-.56-1.232-1.793-2.105-3.225-2.105A3.569 3.569 0 0 0 0 12a3.569 3.569 0 0 0 3.552 3.553c1.432 0 2.664-.874 3.224-2.106.641 2.304 2.742 4.016 5.242 4.016 2.487 0 4.576-1.693 5.231-3.977.569 1.21 1.783 2.067 3.198 2.067A3.568 3.568 0 0 0 24 12a3.569 3.569 0 0 0-3.553-3.553c-1.416 0-2.63.858-3.199 2.067-.654-2.284-2.743-3.978-5.23-3.977zm0 2.085c1.878 0 3.378 1.5 3.378 3.378 0 1.878-1.5 3.378-3.378 3.378A3.362 3.362 0 0 1 8.641 12c0-1.878 1.5-3.378 3.377-3.378zm-8.466 1.91c.822 0 1.467.645 1.467 1.468s-.644 1.467-1.467 1.468A1.452 1.452 0 0 1 2.085 12c0-.823.644-1.467 1.467-1.467zm16.895 0c.823 0 1.468.645 1.468 1.468s-.645 1.468-1.468 1.468A1.452 1.452 0 0 1 18.98 12c0-.823.644-1.467 1.467-1.467z"/></svg>"##;

/// Generic WebDAV server/cloud mark on `#3B82A6` steel blue tile.
const BRAND_GENERIC_WEBDAV: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="7.5" stroke="#FFFFFF" stroke-width="1.9"/><path d="M4.5 12h15M12 4.5c2 2 3.1 4.7 3.1 7.5s-1.1 5.5-3.1 7.5c-2-2-3.1-4.7-3.1-7.5S10 6.5 12 4.5z" stroke="#FFFFFF" stroke-width="1.7"/></svg>"##;

/// Google Drive official triangle-ribbon emblem (Simple Icons `googledrive`, CC0-1.0)
/// rendered on `#1FA463` Google Drive green tile.
const BRAND_GOOGLE_DRIVE: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#FFFFFF" d="M12.01 1.485c-2.082 0-3.754.02-3.743.047.01.02 1.708 3.001 3.774 6.62l3.76 6.574h3.76c2.081 0 3.753-.02 3.742-.047-.005-.02-1.708-3.001-3.775-6.62l-3.76-6.574zm-4.76 1.73a789.828 789.861 0 0 0-3.63 6.319L0 15.868l1.89 3.298 1.885 3.297 3.62-6.335 3.618-6.33-1.88-3.287C8.1 4.704 7.255 3.22 7.25 3.214zm2.259 12.653-.203.348c-.114.198-.96 1.672-1.88 3.287a423.93 423.948 0 0 1-1.698 2.97c-.01.026 3.24.042 7.222.042h7.244l1.796-3.157c.992-1.734 1.85-3.23 1.906-3.323l.104-.167h-7.249z"/></svg>"##;

/// Syncthing official connected-nodes ring emblem (Simple Icons `syncthing`, CC0-1.0)
/// rendered on `#0891B2` teal tile.
const BRAND_SYNCTHING: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path fill="#FFFFFF" d="M12 0A12 12 0 0 0 0 12a12 12 0 0 0 12 12 12 12 0 0 0 12-12A12 12 0 0 0 12 0zm0 2.412c3.115 0 5.885 1.5 7.629 3.815a1.834 1.834 0 0 1 1.564 3.162c.23.818.354 1.68.354 2.57a9.504 9.504 0 0 1-2.166 6.05c.128.281.189.595.162.92a1.854 1.854 0 0 1-2.004 1.678 1.86 1.86 0 0 1-.877-.322A9.486 9.486 0 0 1 12 21.505c-3.84 0-7.154-2.277-8.668-5.552-.3-.01-.601-.092-.879-.254-.858-.51-1.144-1.634-.633-2.513.164-.276.39-.493.653-.643a9.62 9.62 0 0 1-.02-.584c0-5.265 4.282-9.547 9.547-9.547zm0 1.227a8.311 8.311 0 0 0-8.31 8.683c.22.036.439.111.644.23.323.2.564.484.713.805l6.984-.644a1.78 1.78 0 0 1 .787-1.08c.288-.19.612-.286.936-.295.34-.01.68.08.978.254l3.51-2.914a1.82 1.82 0 0 1 .317-1.84A8.3 8.3 0 0 0 12 3.638zm7.027 5.98-3.502 2.91a1.829 1.829 0 0 1-.23 1.719l1.904 2.744c.212-.06.436-.085.668-.066.238.024.46.092.66.193a8.285 8.285 0 0 0 1.793-5.16 8.38 8.38 0 0 0-.265-2.092 1.835 1.835 0 0 1-1.028-.248zm-6.886 4.315-6.975.644a1.8 1.8 0 0 1-.66 1.004A8.312 8.312 0 0 0 12 20.279a8.294 8.294 0 0 0 3.938-.986 1.845 1.845 0 0 1-.075-.69c.028-.341.148-.65.332-.908L14.29 14.95a1.839 1.839 0 0 1-2.148-1.015z"/></svg>"##;

/// USB Pendrive Mirror mark on matte carbon `#27272C` tile.
const BRAND_USB_DRIVE: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><rect x="6.5" y="8" width="11" height="11.5" rx="2.2" stroke="#FFFFFF" stroke-width="1.9"/><path d="M8.8 8V4.2h6.4V8M10.6 6h.2M13.4 6h.2" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round"/></svg>"##;

/// Local / External Folder mark on `#4B5563` slate tile.
const BRAND_LOCAL_FOLDER: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><path d="M4.2 6.8h5.2l2 2h8.4a1.4 1.4 0 0 1 1.4 1.4v7.2a1.4 1.4 0 0 1-1.4 1.4H4.2a1.4 1.4 0 0 1-1.4-1.4V8.2a1.4 1.4 0 0 1 1.4-1.4z" stroke="#FFFFFF" stroke-width="1.9" stroke-linejoin="round"/></svg>"##;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiIcon {
    Grid,
    Clock,
    Key,
    Card,
    Doc,
    Star,
    StarFilled,
    Home,
    Briefcase,
    Bank,
    Shield,
    Folder,
    Globe,
    Sync,
    Cloud,
    Usb,
    Server,
    Import,
    Backup,
    Settings,
    Lock,
    Plus,
    Edit,
    Move,
    Copy,
    Eye,
    EyeOff,
    Trash,
    Sun,
    Moon,
    Search,
    Check,
    Back,
    Close,
    Warn,
}

impl UiIcon {
    pub fn bytes(self) -> &'static [u8] {
        match self {
            UiIcon::Grid => SVG_GRID,
            UiIcon::Clock => SVG_CLOCK,
            UiIcon::Key => SVG_KEY,
            UiIcon::Card => SVG_CARD,
            UiIcon::Doc => SVG_DOC,
            UiIcon::Star => SVG_STAR,
            UiIcon::StarFilled => SVG_STAR_FILLED,
            UiIcon::Home => SVG_HOME,
            UiIcon::Briefcase => SVG_BRIEFCASE,
            UiIcon::Bank => SVG_BANK,
            UiIcon::Shield => SVG_SHIELD,
            UiIcon::Folder => SVG_FOLDER,
            UiIcon::Globe => SVG_GLOBE,
            UiIcon::Sync => SVG_SYNC,
            UiIcon::Cloud => SVG_CLOUD,
            UiIcon::Usb => SVG_USB,
            UiIcon::Server => SVG_SERVER,
            UiIcon::Import => SVG_IMPORT,
            UiIcon::Backup => SVG_BACKUP,
            UiIcon::Settings => SVG_SETTINGS,
            UiIcon::Lock => SVG_LOCK,
            UiIcon::Plus => SVG_PLUS,
            UiIcon::Edit => SVG_EDIT,
            UiIcon::Move => SVG_MOVE,
            UiIcon::Copy => SVG_COPY,
            UiIcon::Eye => SVG_EYE,
            UiIcon::EyeOff => SVG_EYE_OFF,
            UiIcon::Trash => SVG_TRASH,
            UiIcon::Sun => SVG_SUN,
            UiIcon::Moon => SVG_MOON,
            UiIcon::Search => SVG_SEARCH,
            UiIcon::Check => SVG_CHECK,
            UiIcon::Back => SVG_BACK,
            UiIcon::Close => SVG_CLOSE,
            UiIcon::Warn => SVG_WARN,
        }
    }

    pub fn from_vault_icon_key(key: &str) -> Self {
        match canonical_vault_icon(key) {
            "home" => UiIcon::Home,
            "briefcase" => UiIcon::Briefcase,
            "bank" => UiIcon::Bank,
            "shield" => UiIcon::Shield,
            "key" => UiIcon::Key,
            "globe" => UiIcon::Globe,
            "star" => UiIcon::Star,
            _ => UiIcon::Folder,
        }
    }
}

pub const VAULT_ICON_CHOICES: &[(&str, UiIcon)] = &[
    ("home", UiIcon::Home),
    ("briefcase", UiIcon::Briefcase),
    ("bank", UiIcon::Bank),
    ("shield", UiIcon::Shield),
    ("folder", UiIcon::Folder),
    ("key", UiIcon::Key),
    ("globe", UiIcon::Globe),
    ("star", UiIcon::Star),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrandMark {
    ProtonPass,
    GoogleChrome,
    Bitwarden,
    OnePassword,
    KeePassXc,
    ApplePasswords,
    Firefox,
    TwoFaApps,
    LastPassOther,
    CloudflareR2,
    AwsS3,
    BackblazeB2,
    MinioS3,
    NextcloudWebDav,
    GenericWebDav,
    GoogleDriveFolder,
    SyncthingFolder,
    UsbDrive,
    LocalFolder,
}

impl BrandMark {
    pub fn from_sync_brand(brand: SyncBrand) -> Self {
        match brand {
            SyncBrand::CloudflareR2 => BrandMark::CloudflareR2,
            SyncBrand::AwsS3 => BrandMark::AwsS3,
            SyncBrand::BackblazeB2 => BrandMark::BackblazeB2,
            SyncBrand::MinioS3 => BrandMark::MinioS3,
            SyncBrand::NextcloudWebDav => BrandMark::NextcloudWebDav,
            SyncBrand::GenericWebDav => BrandMark::GenericWebDav,
            SyncBrand::GoogleDriveFolder => BrandMark::GoogleDriveFolder,
            SyncBrand::SyncthingFolder => BrandMark::SyncthingFolder,
            SyncBrand::UsbDrive => BrandMark::UsbDrive,
            SyncBrand::LocalFolder => BrandMark::LocalFolder,
        }
    }

    pub fn svg_bytes(self) -> &'static [u8] {
        match self {
            BrandMark::ProtonPass => BRAND_PROTON_PASS,
            BrandMark::GoogleChrome => BRAND_GOOGLE_CHROME,
            BrandMark::Bitwarden => BRAND_BITWARDEN,
            BrandMark::OnePassword => BRAND_ONEPASSWORD,
            BrandMark::KeePassXc => BRAND_KEEPASSXC,
            BrandMark::ApplePasswords => BRAND_APPLE_PASSWORDS,
            BrandMark::Firefox => BRAND_FIREFOX,
            BrandMark::TwoFaApps => BRAND_TWOFA_APPS,
            BrandMark::LastPassOther => BRAND_LASTPASS_OTHER,
            BrandMark::CloudflareR2 => BRAND_CLOUDFLARE_R2,
            BrandMark::AwsS3 => BRAND_AWS_S3,
            BrandMark::BackblazeB2 => BRAND_BACKBLAZE_B2,
            BrandMark::MinioS3 => BRAND_MINIO_S3,
            BrandMark::NextcloudWebDav => BRAND_NEXTCLOUD,
            BrandMark::GenericWebDav => BRAND_GENERIC_WEBDAV,
            BrandMark::GoogleDriveFolder => BRAND_GOOGLE_DRIVE,
            BrandMark::SyncthingFolder => BRAND_SYNCTHING,
            BrandMark::UsbDrive => BRAND_USB_DRIVE,
            BrandMark::LocalFolder => BRAND_LOCAL_FOLDER,
        }
    }

    pub fn tile_bg_hex(self, mode: ThemeMode) -> &'static str {
        match self {
            BrandMark::ProtonPass => "#6D4AFF",
            BrandMark::GoogleChrome => "#4285F4",
            BrandMark::Bitwarden => "#175DDC",
            BrandMark::OnePassword => "#0094F5",
            BrandMark::KeePassXc => "#6CAC4D",
            BrandMark::ApplePasswords => match mode {
                ThemeMode::Dark => "#27272C",
                ThemeMode::Light => "#141416",
            },
            BrandMark::Firefox => "#FF7139",
            BrandMark::TwoFaApps => "#F5E027",
            BrandMark::LastPassOther => "#D32D27",
            BrandMark::CloudflareR2 => "#F38020",
            BrandMark::AwsS3 => "#FF9900",
            BrandMark::BackblazeB2 => "#E21E29",
            BrandMark::MinioS3 => "#C72E49",
            BrandMark::NextcloudWebDav => "#0082C9",
            BrandMark::GenericWebDav => "#3B82A6",
            BrandMark::GoogleDriveFolder => "#1FA463",
            BrandMark::SyncthingFolder => "#0891B2",
            BrandMark::UsbDrive => "#27272C",
            BrandMark::LocalFolder => "#4B5563",
        }
    }

    pub fn needs_subtle_border(self) -> bool {
        matches!(self, BrandMark::ApplePasswords | BrandMark::UsbDrive)
    }
}

/// Renders a crisp monochrome UI line icon tinted with `color`.
pub fn ui_icon<'a, M: 'a>(icon: UiIcon, size: f32, color: Color) -> Element<'a, M> {
    let handle = svg::Handle::from_memory(icon.bytes());
    svg(handle)
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
        .style(move |_theme: &Theme, _status| svg::Style { color: Some(color) })
        .into()
}

/// Renders a Vault's canonical vector icon (`home`, `briefcase`, `bank`, `shield`, etc.).
pub fn vault_icon<'a, M: 'a>(icon_key: &str, size: f32, color: Color) -> Element<'a, M> {
    ui_icon(UiIcon::from_vault_icon_key(icon_key), size, color)
}

/// Renders a third-party brand icon inside a rounded brand-colored tile (`tile_size x tile_size`).
pub fn brand_tile<'a, M: 'a>(mark: BrandMark, mode: ThemeMode, tile_size: f32) -> Element<'a, M> {
    let bg = hex_color(mark.tile_bg_hex(mode));
    let border_col = if mark.needs_subtle_border() {
        mode.palette().border_strong()
    } else {
        with_alpha(bg, 0.0)
    };
    // 18x18 centered inside 32x32 tile (~7px breathing room on each edge)
    let icon_size = (tile_size * 0.5625).round().max(14.0);
    let handle = svg::Handle::from_memory(mark.svg_bytes());
    let mark_svg = svg(handle)
        .width(Length::Fixed(icon_size))
        .height(Length::Fixed(icon_size))
        .style(|_theme: &Theme, _status| svg::Style { color: None });

    container(mark_svg)
        .width(Length::Fixed(tile_size))
        .height(Length::Fixed(tile_size))
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .style(move |_| container::Style {
            text_color: None,
            background: Some(Background::Color(bg)),
            border: Border {
                color: border_col,
                width: if mark.needs_subtle_border() { 1.0 } else { 0.0 },
                radius: Radius::from(8.0),
            },
            shadow: Shadow::default(),
        })
        .into()
}

pub fn sync_brand_tile<'a, M: 'a>(
    brand: SyncBrand,
    mode: ThemeMode,
    tile_size: f32,
) -> Element<'a, M> {
    brand_tile(BrandMark::from_sync_brand(brand), mode, tile_size)
}

/// Generates a lightweight 28x28 circular TOTP countdown ring SVG for Authenticator cards.
pub fn totp_countdown_ring_svg<'a, M: 'a>(
    mode: ThemeMode,
    remaining_ratio: f32,
    urgent: bool,
    size: f32,
) -> Element<'a, M> {
    let p = mode.palette();
    let ratio = remaining_ratio.clamp(0.0, 1.0);
    let circumference = 69.115f32; // 2 * pi * 11
    let dash_offset = circumference * (1.0 - ratio);
    let track_hex = p.elevated_hex;
    let arc_hex = if urgent {
        p.status_warn_hex
    } else {
        p.accent_highlight_hex
    };
    let svg_doc = format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 28 28"><circle cx="14" cy="14" r="11" fill="none" stroke="{track_hex}" stroke-width="2.5"/><circle cx="14" cy="14" r="11" fill="none" stroke="{arc_hex}" stroke-width="2.5" stroke-linecap="round" stroke-dasharray="{circumference:.2}" stroke-dashoffset="{dash_offset:.2}" transform="rotate(-90 14 14)"/></svg>"##
    );
    let handle = svg::Handle::from_memory(svg_doc.into_bytes());
    svg(handle)
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
        .style(|_theme: &Theme, _status| svg::Style { color: None })
        .into()
}

#[cfg(test)]
pub fn all_svg_assets() -> Vec<(&'static str, &'static [u8])> {
    vec![
        ("ui:grid", SVG_GRID),
        ("ui:clock", SVG_CLOCK),
        ("ui:key", SVG_KEY),
        ("ui:card", SVG_CARD),
        ("ui:doc", SVG_DOC),
        ("ui:star", SVG_STAR),
        ("ui:star_filled", SVG_STAR_FILLED),
        ("ui:home", SVG_HOME),
        ("ui:briefcase", SVG_BRIEFCASE),
        ("ui:bank", SVG_BANK),
        ("ui:shield", SVG_SHIELD),
        ("ui:folder", SVG_FOLDER),
        ("ui:globe", SVG_GLOBE),
        ("ui:sync", SVG_SYNC),
        ("ui:cloud", SVG_CLOUD),
        ("ui:usb", SVG_USB),
        ("ui:server", SVG_SERVER),
        ("ui:import", SVG_IMPORT),
        ("ui:backup", SVG_BACKUP),
        ("ui:settings", SVG_SETTINGS),
        ("ui:lock", SVG_LOCK),
        ("ui:plus", SVG_PLUS),
        ("ui:edit", SVG_EDIT),
        ("ui:move", SVG_MOVE),
        ("ui:copy", SVG_COPY),
        ("ui:eye", SVG_EYE),
        ("ui:eye_off", SVG_EYE_OFF),
        ("ui:trash", SVG_TRASH),
        ("ui:sun", SVG_SUN),
        ("ui:moon", SVG_MOON),
        ("ui:search", SVG_SEARCH),
        ("ui:check", SVG_CHECK),
        ("ui:back", SVG_BACK),
        ("ui:close", SVG_CLOSE),
        ("ui:warn", SVG_WARN),
        ("brand:proton_pass", BRAND_PROTON_PASS),
        ("brand:google_chrome", BRAND_GOOGLE_CHROME),
        ("brand:bitwarden", BRAND_BITWARDEN),
        ("brand:onepassword", BRAND_ONEPASSWORD),
        ("brand:keepassxc", BRAND_KEEPASSXC),
        ("brand:apple_passwords", BRAND_APPLE_PASSWORDS),
        ("brand:firefox", BRAND_FIREFOX),
        ("brand:twofa_apps", BRAND_TWOFA_APPS),
        ("brand:lastpass_other", BRAND_LASTPASS_OTHER),
        ("brand:cloudflare_r2", BRAND_CLOUDFLARE_R2),
        ("brand:aws_s3", BRAND_AWS_S3),
        ("brand:backblaze_b2", BRAND_BACKBLAZE_B2),
        ("brand:minio_s3", BRAND_MINIO_S3),
        ("brand:nextcloud", BRAND_NEXTCLOUD),
        ("brand:generic_webdav", BRAND_GENERIC_WEBDAV),
        ("brand:google_drive", BRAND_GOOGLE_DRIVE),
        ("brand:syncthing", BRAND_SYNCTHING),
        ("brand:usb_drive", BRAND_USB_DRIVE),
        ("brand:local_folder", BRAND_LOCAL_FOLDER),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_embedded_svg_icon_pack_integrity_and_no_current_color() {
        let assets = all_svg_assets();
        assert!(assets.len() >= 50, "Expected full UI + Brand SVG pack");
        for (name, bytes) in assets {
            let text = std::str::from_utf8(bytes)
                .unwrap_or_else(|e| panic!("SVG {name} is not valid UTF-8: {e}"));
            assert!(
                text.starts_with("<svg ") && text.ends_with("</svg>"),
                "SVG {name} must be a complete <svg>...</svg> document"
            );
            assert!(
                text.contains("viewBox="),
                "SVG {name} must specify viewBox for crisp scaling"
            );
            assert!(
                !text.contains("currentColor"),
                "SVG {name} must not use currentColor (can render invisible in usvg/tiny-skia)"
            );
        }
    }

    /// Real `iced_tiny_skia` (`usvg`/`resvg` + `tiny-skia`) pixel rasterization test proving
    /// every single embedded UI & Brand SVG parses without error and paints visible pixels!
    #[test]
    fn test_all_embedded_svgs_rasterize_cleanly_in_iced_tiny_skia() {
        use iced::advanced::Renderer as _;
        use iced::advanced::layout::Limits;
        use iced::advanced::renderer as adv_renderer;
        use iced::advanced::widget::Tree;
        use iced::{Pixels, Rectangle, Size, mouse};

        let size = 32u32;
        let logical_size = Size::new(size as f32, size as f32);
        let viewport_rect = Rectangle::with_size(logical_size);
        let viewport = iced::advanced::graphics::Viewport::with_physical_size(
            Size::new(size, size),
            1.0,
        );
        let bg = Color::from_rgb8(0x18, 0x18, 0x1B);
        let theme = Theme::Dark;

        // 1. Every raw SVG asset (all 35 UI icons + all 19 brand marks)
        for (name, bytes) in all_svg_assets() {
            let mut renderer = iced::Renderer::new(crate::theme::FONT_SANS, Pixels(16.0));
            let mut pixmap = tiny_skia::Pixmap::new(size, size).expect("pixmap");
            let mut clip_mask = tiny_skia::Mask::new(size, size).expect("mask");

            let elem: Element<'_, ()> = svg(svg::Handle::from_memory(bytes))
                .width(Length::Fixed(24.0))
                .height(Length::Fixed(24.0))
                .style(|_t: &Theme, _s| svg::Style { color: None })
                .into();
            let mut tree = Tree::new(elem.as_widget());
            let node = elem.as_widget().layout(
                &mut tree,
                &renderer,
                &Limits::new(Size::ZERO, logical_size),
            );
            let layout = iced::advanced::Layout::new(&node);
            renderer.clear();
            elem.as_widget().draw(
                &tree,
                &mut renderer,
                &theme,
                &adv_renderer::Style {
                    text_color: Color::WHITE,
                },
                layout,
                mouse::Cursor::Unavailable,
                &viewport_rect,
            );

            let mut pixels = pixmap.as_mut();
            renderer.draw::<&str>(
                &mut pixels,
                &mut clip_mask,
                &viewport,
                &[viewport_rect],
                bg,
                &[],
            );

            let non_bg_pixels = pixmap
                .pixels()
                .iter()
                .filter(|px| px.red() != 0x18 || px.green() != 0x18 || px.blue() != 0x1B)
                .count();
            assert!(
                non_bg_pixels >= 12,
                "SVG '{name}' failed to rasterize visible pixels in usvg/resvg/tiny-skia (only {non_bg_pixels} non-bg pixels)"
            );
        }

        // 2. Every BrandMark rendered inside its 32x32 rounded brand_tile has both tile fill AND distinct foreground glyph pixels
        let all_brands = [
            BrandMark::ProtonPass,
            BrandMark::GoogleChrome,
            BrandMark::Bitwarden,
            BrandMark::OnePassword,
            BrandMark::KeePassXc,
            BrandMark::ApplePasswords,
            BrandMark::Firefox,
            BrandMark::TwoFaApps,
            BrandMark::LastPassOther,
            BrandMark::CloudflareR2,
            BrandMark::AwsS3,
            BrandMark::BackblazeB2,
            BrandMark::MinioS3,
            BrandMark::NextcloudWebDav,
            BrandMark::GenericWebDav,
            BrandMark::GoogleDriveFolder,
            BrandMark::SyncthingFolder,
            BrandMark::UsbDrive,
            BrandMark::LocalFolder,
        ];
        for mark in all_brands {
            let mut renderer = iced::Renderer::new(crate::theme::FONT_SANS, Pixels(16.0));
            let mut pixmap = tiny_skia::Pixmap::new(size, size).expect("pixmap");
            let mut clip_mask = tiny_skia::Mask::new(size, size).expect("mask");

            let elem: Element<'_, ()> = brand_tile(mark, ThemeMode::Dark, 32.0);
            let mut tree = Tree::new(elem.as_widget());
            let node = elem.as_widget().layout(
                &mut tree,
                &renderer,
                &Limits::new(Size::ZERO, logical_size),
            );
            let layout = iced::advanced::Layout::new(&node);
            renderer.clear();
            elem.as_widget().draw(
                &tree,
                &mut renderer,
                &theme,
                &adv_renderer::Style {
                    text_color: Color::WHITE,
                },
                layout,
                mouse::Cursor::Unavailable,
                &viewport_rect,
            );

            let mut pixels = pixmap.as_mut();
            renderer.draw::<&str>(
                &mut pixels,
                &mut clip_mask,
                &viewport,
                &[viewport_rect],
                bg,
                &[],
            );

            let tile_color = hex_color(mark.tile_bg_hex(ThemeMode::Dark));
            let tr = (tile_color.r * 255.0).round() as i16;
            let tg = (tile_color.g * 255.0).round() as i16;
            let tb = (tile_color.b * 255.0).round() as i16;

            // Count center-region pixels that strongly contrast with the tile background (the rendered glyph)
            let mut glyph_pixels = 0usize;
            for y in 6..26 {
                for x in 6..26 {
                    let px = pixmap.pixel(x, y).unwrap();
                    let diff = (px.red() as i16 - tr).abs()
                        + (px.green() as i16 - tg).abs()
                        + (px.blue() as i16 - tb).abs();
                    if diff > 80 {
                        glyph_pixels += 1;
                    }
                }
            }
            assert!(
                glyph_pixels >= 20,
                "BrandMark::{mark:?} tile rendered without visible foreground icon pixels (got {glyph_pixels})"
            );
        }
    }
}
