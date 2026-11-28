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
// ============================================================================

/// Authentic Proton Pass overlapping rounded-diamond mark (two layered angled diamonds,
/// NOT a generic shield) rendered in crisp white line/mark on `#6D4AFF` Proton tile.
const BRAND_PROTON_PASS: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><path d="M5.2 9.4l4.6-4.6a2.3 2.3 0 0 1 3.25 0l5.75 5.75a2.1 2.1 0 0 1 0 2.95l-5.75 5.75a2.3 2.3 0 0 1-3.25 0l-4.6-4.6a2.2 2.2 0 0 1 0-3.1z" stroke="#FFFFFF" stroke-width="2" stroke-linejoin="round"/><path d="M9.6 8.3l3.1-3.1a1.5 1.5 0 0 1 2.1 0l4.3 4.3a1.5 1.5 0 0 1 0 2.1l-4.3 4.3a1.5 1.5 0 0 1-2.1 0l-3.1-3.1a1.5 1.5 0 0 1 0-2.1z" fill="#FFFFFF" fill-opacity="0.28" stroke="#FFFFFF" stroke-width="1.7" stroke-linejoin="round"/></svg>"##;

/// Authentic 4-color Google Chrome ring on crisp white tile.
const BRAND_GOOGLE_CHROME: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="9.2" fill="#EA4335"/><path d="M12 12h9.2A9.2 9.2 0 0 1 7.4 20L12 12z" fill="#FBBC05"/><path d="M12 12L7.4 20A9.2 9.2 0 0 1 4.1 7.3L12 12z" fill="#34A853"/><circle cx="12" cy="12" r="4.5" fill="#FFFFFF"/><circle cx="12" cy="12" r="3.3" fill="#4285F4"/></svg>"##;

/// Bitwarden split shield in crisp white on `#175DDC` tile.
const BRAND_BITWARDEN: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><path d="M12 3.4L5 5.8v5.8c0 4.5 3 7.9 7 9.1 4-1.2 7-4.6 7-9.1V5.8l-7-2.4z" stroke="#FFFFFF" stroke-width="1.9" stroke-linejoin="round"/><path d="M12 4.4v15.4c3.2-1.1 5.8-4 5.8-8.1V6.6L12 4.4z" fill="#FFFFFF"/></svg>"##;

/// 1Password precision ring + keyhole in crisp white on `#0094F5` tile.
const BRAND_ONEPASSWORD: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="8.2" stroke="#FFFFFF" stroke-width="2.1"/><circle cx="12" cy="12" r="4.6" stroke="#FFFFFF" stroke-width="1.5" stroke-opacity="0.75"/><rect x="10.7" y="8" width="2.6" height="8" rx="1.3" fill="#FFFFFF"/></svg>"##;

/// KeePassXC key mark in crisp white on `#6CAC4D` tile.
const BRAND_KEEPASSXC: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="8.4" r="3.4" stroke="#FFFFFF" stroke-width="2"/><path d="M12 11.8v7.6M12 15.2h2.8M12 17.8h2.2" stroke="#FFFFFF" stroke-width="2" stroke-linecap="round"/></svg>"##;

/// Apple Passwords minimalist key mark in crisp white on carbon tile.
const BRAND_APPLE_PASSWORDS: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><circle cx="8.2" cy="12" r="3.6" stroke="#FFFFFF" stroke-width="2"/><path d="M11.8 12h7.6M16.2 12v3M18.6 12v2.1" stroke="#FFFFFF" stroke-width="2" stroke-linecap="round"/></svg>"##;

/// Firefox warm crescent globe in crisp white on `#FF7139` tile.
const BRAND_FIREFOX: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="8" stroke="#FFFFFF" stroke-width="2"/><path d="M14.2 6.8c2.6 1.5 3.6 5.2 2 7.8a5.4 5.4 0 0 1-7.8 1.5c1.6.1 3.1-.7 3.8-2.2.8-1.6.3-3.5-1.1-4.5 1-.7 2-.9 3.1-.6z" fill="#FFFFFF"/></svg>"##;

/// 2FA Apps authenticator clock mark in carbon ink `#141416` on Signal Yellow `#F5E027` tile.
const BRAND_TWOFA_APPS: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="7.8" stroke="#141416" stroke-width="2.1"/><path d="M12 7.6V12l3.1 2" stroke="#141416" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/></svg>"##;

/// LastPass / Other CSV document mark in crisp white on `#D32D27` tile.
const BRAND_LASTPASS_OTHER: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><path d="M6.4 3.8h7.4l4.2 4.2v11.6a1.4 1.4 0 0 1-1.4 1.4H6.4A1.4 1.4 0 0 1 5 19.6V5.2a1.4 1.4 0 0 1 1.4-1.4z" stroke="#FFFFFF" stroke-width="1.9" stroke-linejoin="round"/><path d="M8.5 12.6h7M8.5 16h4.6" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round"/></svg>"##;

// Sync Provider Brand Marks (all rendered cleanly in crisp white on their brand-colored tiles)

/// Cloudflare R2 stylized cloud mark on `#F38020` Cloudflare orange tile.
const BRAND_CLOUDFLARE_R2: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><path d="M6.6 17h10.8a3.4 3.4 0 0 0 .5-6.8A5.2 5.2 0 0 0 7.7 8.4a3.8 3.8 0 0 0-1.1 8.6z" stroke="#FFFFFF" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/><path d="M9.6 13.4h4.8" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round"/></svg>"##;

/// AWS S3 storage bucket / isometric cube mark on `#FF9900` AWS amber tile.
const BRAND_AWS_S3: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><path d="M12 3.8L19 7.8v8.4l-7 4-7-4V7.8l7-4z" stroke="#FFFFFF" stroke-width="1.9" stroke-linejoin="round"/><path d="M12 12l7-4.2M12 12L5 7.8M12 12v8.2" stroke="#FFFFFF" stroke-width="1.7" stroke-linejoin="round"/></svg>"##;

/// Backblaze B2 stylized flame mark on `#E21E29` Backblaze crimson tile.
const BRAND_BACKBLAZE_B2: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><path d="M12.4 3.6c.4 3.1-1.9 4.7-1.9 7.2 0 1.3.9 2.2 2 2.2 1.2 0 2.1-1.1 2.1-2.6 2.2 1.5 3.4 3.6 3.4 5.8a6 6 0 0 1-12 0c0-3.2 2.2-5.7 4-8.4.8-1.2 1.6-2.5 2.4-4.2z" stroke="#FFFFFF" stroke-width="1.9" stroke-linejoin="round"/></svg>"##;

/// MinIO / S3-Compatible server mark on `#C72E49` tile.
const BRAND_MINIO_S3: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><rect x="4" y="4.5" width="16" height="6" rx="1.6" stroke="#FFFFFF" stroke-width="1.9"/><rect x="4" y="13.5" width="16" height="6" rx="1.6" stroke="#FFFFFF" stroke-width="1.9"/><circle cx="7.5" cy="7.5" r="1" fill="#FFFFFF"/><circle cx="7.5" cy="16.5" r="1" fill="#FFFFFF"/></svg>"##;

/// Nextcloud iconic triple-ring mark on `#0082C9` Nextcloud blue tile.
const BRAND_NEXTCLOUD: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="3.4" stroke="#FFFFFF" stroke-width="2"/><circle cx="6.2" cy="12" r="2.2" stroke="#FFFFFF" stroke-width="1.9"/><circle cx="17.8" cy="12" r="2.2" stroke="#FFFFFF" stroke-width="1.9"/></svg>"##;

/// Generic WebDAV server/cloud mark on `#3B82A6` steel blue tile.
const BRAND_GENERIC_WEBDAV: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="7.5" stroke="#FFFFFF" stroke-width="1.9"/><path d="M4.5 12h15M12 4.5c2 2 3.1 4.7 3.1 7.5s-1.1 5.5-3.1 7.5c-2-2-3.1-4.7-3.1-7.5S10 6.5 12 4.5z" stroke="#FFFFFF" stroke-width="1.7"/></svg>"##;

/// Google Drive / Cloud Folder stylized triangle-prism mark on `#1A73E8` blue tile.
const BRAND_GOOGLE_DRIVE: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><path d="M9.4 5h5.2l5 8.6-2.6 4.4H7l-2.6-4.4L9.4 5z" stroke="#FFFFFF" stroke-width="1.9" stroke-linejoin="round"/><path d="M9.4 5l5.2 9M4.4 13.6h15.2M14.6 5L9.4 14" stroke="#FFFFFF" stroke-width="1.6" stroke-linecap="round"/></svg>"##;

/// Syncthing / Synced Folder connected-nodes ring mark on `#0891B2` teal tile.
const BRAND_SYNCTHING: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="7.5" stroke="#FFFFFF" stroke-width="1.9"/><circle cx="12" cy="12" r="1.8" fill="#FFFFFF"/><circle cx="17.2" cy="8.5" r="1.5" fill="#FFFFFF"/><circle cx="7.4" cy="15.2" r="1.5" fill="#FFFFFF"/><path d="M12 12l5.2-3.5M12 12l-4.6 3.2" stroke="#FFFFFF" stroke-width="1.7"/></svg>"##;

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
            BrandMark::GoogleChrome => "#FFFFFF",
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
            BrandMark::GoogleDriveFolder => "#1A73E8",
            BrandMark::SyncthingFolder => "#0891B2",
            BrandMark::UsbDrive => "#27272C",
            BrandMark::LocalFolder => "#4B5563",
        }
    }

    pub fn needs_subtle_border(self) -> bool {
        matches!(
            self,
            BrandMark::GoogleChrome | BrandMark::ApplePasswords | BrandMark::UsbDrive
        )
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
    let icon_size = (tile_size * 0.60).round().max(14.0);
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
}
