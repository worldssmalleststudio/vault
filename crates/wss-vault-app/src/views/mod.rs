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

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer::{self as adv_renderer, Quad};
use iced::advanced::widget::{Operation, Tree, Widget};
use iced::advanced::{Clipboard, Shell, mouse, overlay};
use iced::widget::{
    TextInput, button, column, container, horizontal_rule, image as iced_image, row, scrollable,
    svg, text, text_input,
};
use iced::{
    Alignment, Background, Border, Color, Element, Event, Length, Padding, Rectangle, Shadow, Size,
    Theme, Vector,
};

use wss_vault_core::vault::domain::{extract_registrable_domain, smart_monogram};
use wss_vault_core::vault::models::{ItemData, ItemType, LiveOtpEntry, VaultItemView};

use crate::app::{Message, ToastState, WssVaultApp};
use crate::icons::{UiIcon, brand_tile_for_domain, brand_tile_for_name, ui_icon};
use crate::theme::{
    BRAND_M2_SVG_BYTES, FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, ThemeMode, ToastTone,
    badge_container, danger_button, error_banner_container, field_row_button, ghost_button,
    hairline_rule, modal_card_container, modal_dialog_container, monogram_container,
    scrollable_style, secondary_button, success_banner_container, text_input_style,
    toast_container, with_alpha,
};

/// Generous single-line height for password/secret inputs so descenders (`j`, `g`, `p`, `q`, `y`)
/// stay strictly within `text_bounds` even when text selection clips to a sub-layer.
pub const SECRET_INPUT_LINE_HEIGHT: iced::widget::text::LineHeight =
    iced::widget::text::LineHeight::Relative(1.4);

/// Deterministic 2D sentinel offset derived from `(is_secure, value)`.
/// Bit 0 of `x` is strictly `is_secure`, guaranteeing a non-colliding change on every
/// Show <-> Hide toggle regardless of the secret's content.
fn redraw_fingerprint(is_secure: bool, value: &str) -> (f32, f32) {
    let mut hash: u64 = 0xcbf29ce484222325;
    hash ^= is_secure as u64;
    hash = hash.wrapping_mul(0x100000001b3);
    for &b in value.as_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let tag_x = (((hash & 0x7FFF) << 1) | (is_secure as u64)) as u16;
    let tag_y = ((hash >> 15) & 0xFFFF) as u16;
    (f32::from(tag_x), f32::from(tag_y))
}

/// Zero-visual-impact redraw guard for Iced 0.13 + `iced_tiny_skia`.
///
/// In Iced 0.13 (`iced_graphics::Text::visible_bounds`), vertically centered paragraphs
/// (used by `text_input`) intersect `Rectangle::new(position, min_bounds)` with `clip_bounds`
/// *before* applying the `-height / 2` vertical centering offset. That shrinks the text damage
/// rectangle to only the middle 50% `[Y + H/4, Y + 3H/4]`, leaving the bottom 25% descender
/// band (`j`, `g`, `p`, `q`, `y`) outside both `damage` and `clip_mask` whenever the input's
/// background `Quad` is unchanged (e.g. toggling Show/Hide without hovering).
///
/// Wrapping an input (or secret row) in `RedrawGuarded` delegates layout, state, and events
/// 1:1 while emitting a fully transparent, borderless, shadowless sentinel `Quad` whose inert
/// `shadow.offset` encodes `(is_secure, value)`. When either changes, `iced_tiny_skia::Layer::damage`
/// detects `quad_a != quad_b` and cleanly damages the full `bounds.expand(1.0)` box.
struct RedrawGuarded<'a, M> {
    content: Element<'a, M>,
    fingerprint: (f32, f32),
}

impl<'a, M> Widget<M, Theme, iced::Renderer> for RedrawGuarded<'a, M> {
    fn tag(&self) -> iced::advanced::widget::tree::Tag {
        self.content.as_widget().tag()
    }

    fn state(&self) -> iced::advanced::widget::tree::State {
        self.content.as_widget().state()
    }

    fn children(&self) -> Vec<Tree> {
        self.content.as_widget().children()
    }

    fn diff(&self, tree: &mut Tree) {
        self.content.as_widget().diff(tree);
    }

    fn size(&self) -> Size<Length> {
        self.content.as_widget().size()
    }

    fn size_hint(&self) -> Size<Length> {
        self.content.as_widget().size_hint()
    }

    fn layout(
        &self,
        tree: &mut Tree,
        renderer: &iced::Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.content.as_widget().layout(tree, renderer, limits)
    }

    fn operate(
        &self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &iced::Renderer,
        operation: &mut dyn Operation,
    ) {
        self.content
            .as_widget()
            .operate(tree, layout, renderer, operation);
    }

    fn on_event(
        &mut self,
        tree: &mut Tree,
        event: Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &iced::Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, M>,
        viewport: &Rectangle,
    ) -> iced::event::Status {
        self.content.as_widget_mut().on_event(
            tree, event, layout, cursor, renderer, clipboard, shell, viewport,
        )
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        self.content
            .as_widget()
            .mouse_interaction(tree, layout, cursor, viewport, renderer)
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut iced::Renderer,
        theme: &Theme,
        style: &adv_renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        use iced::advanced::Renderer as _;

        let bounds = layout.bounds();
        if bounds.width.is_normal()
            && bounds.height.is_normal()
            && bounds.width > 0.0
            && bounds.height > 0.0
        {
            renderer.fill_quad(
                Quad {
                    bounds,
                    border: Border::default(),
                    shadow: Shadow {
                        color: Color::TRANSPARENT,
                        offset: Vector::new(self.fingerprint.0, self.fingerprint.1),
                        blur_radius: 0.0,
                    },
                },
                Background::Color(Color::TRANSPARENT),
            );
        }

        self.content
            .as_widget()
            .draw(tree, renderer, theme, style, layout, cursor, viewport);
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'_>,
        renderer: &iced::Renderer,
        translation: Vector,
    ) -> Option<overlay::Element<'b, M, Theme, iced::Renderer>> {
        self.content
            .as_widget_mut()
            .overlay(tree, layout, renderer, translation)
    }
}

pub fn redraw_guarded<'a, M: 'a>(
    content: impl Into<Element<'a, M>>,
    is_secure: bool,
    value: &str,
) -> Element<'a, M> {
    Element::new(RedrawGuarded {
        content: content.into(),
        fingerprint: redraw_fingerprint(is_secure, value),
    })
}

/// Horizontal-clip wrapper for Iced 0.13 `TextInput` on `iced_tiny_skia`.
///
/// In Iced 0.13, `TextInput::draw` passes `text_bounds` as `clip_bounds` to
/// `renderer.fill_paragraph` without creating a renderer layer (unless actively selecting).
/// `iced_tiny_skia` 0.13 ignores `Text::Paragraph.clip_bounds` (`clip_bounds: _, // TODO`),
/// allowing long single-line text to paint past the input's right padding/border and directly
/// over adjacent buttons (e.g. `Browse`, `Show`/`Hide`, `Generate`).
///
/// `ClippedTextInput` draws the input's outer rounded background + border in the parent layer,
/// then renders the `TextInput` inside a sub-layer clipped strictly horizontally to the inner
/// padded `text_bounds` (preserving full vertical clearance inside the borders for descenders).
struct ClippedTextInput<'a, M> {
    inner: TextInput<'a, M, Theme, iced::Renderer>,
    mode: ThemeMode,
    bare: bool,
}

impl<'a, M: Clone + 'a> Widget<M, Theme, iced::Renderer> for ClippedTextInput<'a, M> {
    fn tag(&self) -> iced::advanced::widget::tree::Tag {
        Widget::tag(&self.inner)
    }

    fn state(&self) -> iced::advanced::widget::tree::State {
        Widget::state(&self.inner)
    }

    fn children(&self) -> Vec<Tree> {
        Widget::children(&self.inner)
    }

    fn diff(&self, tree: &mut Tree) {
        Widget::diff(&self.inner, tree);
    }

    fn size(&self) -> Size<Length> {
        Widget::size(&self.inner)
    }

    fn size_hint(&self) -> Size<Length> {
        Widget::size_hint(&self.inner)
    }

    fn layout(
        &self,
        tree: &mut Tree,
        renderer: &iced::Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        Widget::layout(&self.inner, tree, renderer, limits)
    }

    fn operate(
        &self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &iced::Renderer,
        operation: &mut dyn Operation,
    ) {
        Widget::operate(&self.inner, tree, layout, renderer, operation);
    }

    fn on_event(
        &mut self,
        tree: &mut Tree,
        event: Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &iced::Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, M>,
        viewport: &Rectangle,
    ) -> iced::event::Status {
        Widget::on_event(
            &mut self.inner,
            tree,
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            shell,
            viewport,
        )
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        Widget::mouse_interaction(&self.inner, tree, layout, cursor, viewport, renderer)
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut iced::Renderer,
        theme: &Theme,
        style: &adv_renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        use iced::advanced::Renderer as _;

        let bounds = layout.bounds();
        let text_bounds = layout
            .children()
            .next()
            .map(|c| c.bounds())
            .unwrap_or(bounds);

        let is_focused = tree
            .state
            .downcast_ref::<text_input::State<<iced::Renderer as iced::advanced::text::Renderer>::Paragraph>>()
            .is_focused();

        let status = if is_focused {
            text_input::Status::Focused
        } else if cursor.is_over(bounds) {
            text_input::Status::Hovered
        } else {
            text_input::Status::Active
        };
        let (border_w, inset_y) = if self.bare {
            (0.0f32, 0.0f32)
        } else {
            let ti_style = text_input_style(self.mode)(theme, status);
            if bounds.width.is_normal()
                && bounds.height.is_normal()
                && bounds.width > 0.0
                && bounds.height > 0.0
            {
                renderer.fill_quad(
                    Quad {
                        bounds,
                        border: ti_style.border,
                        shadow: Shadow::default(),
                    },
                    ti_style.background,
                );
            }
            (
                ti_style.border.width,
                (ti_style.border.width + 1.0).min(bounds.height / 2.0),
            )
        };

        let pad_x = if self.bare { 0.0 } else { border_w + 1.0 };
        let min_x = bounds.x + pad_x;
        let max_x = (bounds.x + bounds.width - pad_x).max(min_x);
        let clip_left = text_bounds.x.floor().clamp(min_x, max_x);
        let clip_right = (text_bounds.x + text_bounds.width)
            .ceil()
            .clamp(clip_left, max_x);

        let inner_clip = Rectangle {
            x: clip_left,
            y: bounds.y + inset_y,
            width: (clip_right - clip_left).max(0.0),
            height: (bounds.height - inset_y * 2.0).max(0.0),
        };

        if inner_clip.width > 0.0 && inner_clip.height > 0.0 {
            renderer.with_layer(inner_clip, |renderer| {
                Widget::draw(
                    &self.inner,
                    tree,
                    renderer,
                    theme,
                    style,
                    layout,
                    cursor,
                    viewport,
                );
            });
        }
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'_>,
        renderer: &iced::Renderer,
        translation: Vector,
    ) -> Option<overlay::Element<'b, M, Theme, iced::Renderer>> {
        Widget::overlay(&mut self.inner, tree, layout, renderer, translation)
    }
}

/// Wraps an Iced `text_input` so long horizontal text clips cleanly within its inner padded
/// bounds and never paints over its border or adjacent buttons under `iced_tiny_skia`.
pub fn clipped_input<'a, M: Clone + 'a>(
    mode: ThemeMode,
    input: TextInput<'a, M, Theme, iced::Renderer>,
) -> Element<'a, M> {
    Element::new(ClippedTextInput {
        inner: input,
        mode,
        bare: false,
    })
}

/// Wraps a borderless bare `text_input` inside a grouped hairline card so long horizontal
/// text still clips cleanly within its bounds under `iced_tiny_skia`.
pub fn clipped_bare_input<'a, M: Clone + 'a>(
    mode: ThemeMode,
    input: TextInput<'a, M, Theme, iced::Renderer>,
) -> Element<'a, M> {
    Element::new(ClippedTextInput {
        inner: input,
        mode,
        bare: true,
    })
}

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

/// Clean English singular/plural formatter (e.g. `1 item`, `261 items`, `1 vault`, `2 vaults`).
pub fn pluralize(count: usize, singular: &str, plural: &str) -> String {
    if count == 1 {
        format!("{count} {singular}")
    } else {
        format!("{count} {plural}")
    }
}

/// Compact circular semantic icon badge used inside full-width banner cards.
pub fn banner_icon_badge<'a>(
    icon: UiIcon,
    icon_size: f32,
    badge_size: f32,
    bg: Color,
    fg: Color,
    border_col: Color,
) -> Element<'a, Message> {
    container(ui_icon(icon, icon_size, fg))
        .width(Length::Fixed(badge_size))
        .height(Length::Fixed(badge_size))
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .style(badge_container(bg, fg, border_col))
        .into()
}

pub fn error_banner<'a>(mode: ThemeMode, msg: String) -> Element<'a, Message> {
    let p = mode.palette();
    container(
        row![
            banner_icon_badge(
                UiIcon::Warn,
                12.0,
                24.0,
                p.status_danger_tint(),
                p.status_danger(),
                with_alpha(p.status_danger(), 0.35),
            ),
            text(msg)
                .size(12)
                .font(FONT_MEDIUM)
                .color(p.ink_primary())
                .width(Length::Fill),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([11, 14])
    .style(error_banner_container(mode))
    .into()
}

pub fn ok_banner<'a>(mode: ThemeMode, msg: String) -> Element<'a, Message> {
    let p = mode.palette();
    container(
        row![
            banner_icon_badge(
                UiIcon::Check,
                12.0,
                24.0,
                p.status_ok_tint(),
                p.status_ok(),
                with_alpha(p.status_ok(), 0.35),
            ),
            text(msg)
                .size(12)
                .font(FONT_MEDIUM)
                .color(p.ink_primary())
                .width(Length::Fill),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([11, 14])
    .style(success_banner_container(mode))
    .into()
}

/// Proton Pass–style full-row click-to-copy field row inside a grouped hairline card.
/// - Zero bulky `Copy` text buttons: clicking anywhere on the row copies immediately.
/// - Quiet `13px` muted `Copy` SVG icon on the right serves purely as a visual affordance.
/// - On masked rows (`secret_key.is_some()`), a compact `Eye` / `EyeOff` icon button sits
///   separately on the right so toggling visibility never accidentally copies.
pub fn copyable_field_row<'a>(
    mode: ThemeMode,
    label: impl Into<String>,
    value: &'a str,
    secret_key: Option<&'a str>,
    revealed: bool,
    monospace: bool,
) -> Element<'a, Message> {
    let p = mode.palette();
    let label_str: String = label.into();
    let display_val = if secret_key.is_some() && !revealed {
        "••••••••••••".to_string()
    } else {
        value.to_string()
    };

    let val_text = if monospace {
        text(display_val)
            .size(13.5)
            .font(FONT_MONO)
            .color(p.ink_primary())
    } else {
        text(display_val).size(13.5).color(p.ink_primary())
    };

    let label_elem = text(label_str.clone())
        .size(11)
        .font(FONT_MEDIUM)
        .color(p.ink_muted());

    let copy_msg = Message::CopySecret {
        label: label_str,
        value: value.to_string(),
    };

    if let Some(key) = secret_key {
        let main_copy_btn = button(
            row![
                column![label_elem, val_text]
                    .spacing(3)
                    .width(Length::Fill),
                ui_icon(UiIcon::Copy, 13.0, p.ink_muted()),
            ]
            .spacing(12)
            .align_y(Alignment::Center)
            .width(Length::Fill),
        )
        .width(Length::Fill)
        .padding(Padding {
            top: 12.0,
            right: 10.0,
            bottom: 12.0,
            left: 16.0,
        })
        .style(field_row_button(mode))
        .on_press(copy_msg);

        let eye_ico = if revealed { UiIcon::EyeOff } else { UiIcon::Eye };
        let eye_btn = container(
            button(ui_icon(eye_ico, 14.0, p.ink_secondary()))
                .padding([8, 9])
                .style(ghost_button(mode))
                .on_press(Message::ToggleRevealField(key.to_string())),
        )
        .padding(Padding {
            top: 0.0,
            right: 8.0,
            bottom: 0.0,
            left: 2.0,
        });

        let secret_row = row![main_copy_btn, eye_btn]
            .spacing(0)
            .align_y(Alignment::Center)
            .width(Length::Fill);

        redraw_guarded(secret_row, !revealed, value)
    } else {
        button(
            row![
                column![label_elem, val_text]
                    .spacing(3)
                    .width(Length::Fill),
                ui_icon(UiIcon::Copy, 13.0, p.ink_muted()),
            ]
            .spacing(12)
            .align_y(Alignment::Center)
            .width(Length::Fill),
        )
        .width(Length::Fill)
        .padding([12, 16])
        .style(field_row_button(mode))
        .on_press(copy_msg)
        .into()
    }
}

/// Shared centered modal shell for workflow overlays (Sync, Universal Import, Export & Backup,
/// Settings, Item Editor). Keeps a fixed header with crisp `×` close button and generous
/// `padding([20, 28, 24, 24])` inside the scrollable body so the vertical scrollbar NEVER
/// overlaps any button or input!
pub fn centered_modal_shell<'a>(
    mode: ThemeMode,
    header_content: Element<'a, Message>,
    body_content: Element<'a, Message>,
    max_width: f32,
    max_height: f32,
) -> Element<'a, Message> {
    let p = mode.palette();

    let header_bar = container(
        row![
            container(header_content).width(Length::Fill),
            button(ui_icon(UiIcon::Close, 14.0, p.ink_secondary()))
                .padding([6, 8])
                .style(ghost_button(mode))
                .on_press(Message::CloseModal),
        ]
        .spacing(12)
        .align_y(Alignment::Center)
        .width(Length::Fill),
    )
    .width(Length::Fill)
    .padding(Padding {
        top: 16.0,
        right: 20.0,
        bottom: 14.0,
        left: 24.0,
    });

    let scroll_body = scrollable(
        container(body_content)
            .width(Length::Fill)
            .padding(Padding {
                top: 20.0,
                right: 28.0,
                bottom: 24.0,
                left: 24.0,
            }),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .style(scrollable_style(mode));

    container(
        column![
            header_bar,
            horizontal_rule(1).style(hairline_rule(mode)),
            scroll_body,
        ]
        .width(Length::Fill)
        .height(Length::Fill),
    )
    .max_width(max_width)
    .max_height(max_height)
    .width(Length::Fill)
    .height(Length::Fill)
    .style(modal_dialog_container(mode))
    .into()
}

/// Clean centered confirmation dialog for destructive actions (3-click safe delete for Items & Vaults).
pub fn confirm_delete_modal<'a>(
    mode: ThemeMode,
    title: String,
    description: String,
    cancel_msg: Message,
    confirm_msg: Message,
) -> Element<'a, Message> {
    let p = mode.palette();

    let header = row![
        banner_icon_badge(
            UiIcon::Trash,
            14.0,
            32.0,
            p.status_danger_tint(),
            p.status_danger(),
            with_alpha(p.status_danger(), 0.35),
        ),
        text(title)
            .size(15.5)
            .font(FONT_SEMIBOLD)
            .color(p.ink_primary())
            .width(Length::Fill),
        button(ui_icon(UiIcon::Close, 13.0, p.ink_secondary()))
            .padding([5, 7])
            .style(ghost_button(mode))
            .on_press(cancel_msg.clone()),
    ]
    .spacing(10)
    .align_y(Alignment::Center)
    .width(Length::Fill);

    let actions = row![
        button(text("Cancel").size(12).font(FONT_MEDIUM))
            .padding([8, 14])
            .style(secondary_button(mode))
            .on_press(cancel_msg),
        button(text("Delete Permanently").size(12).font(FONT_SEMIBOLD))
            .padding([8, 16])
            .style(danger_button(mode))
            .on_press(confirm_msg),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    container(
        column![
            header,
            text(description).size(12.5).color(p.ink_secondary()),
            horizontal_rule(1).style(hairline_rule(mode)),
            row![iced::widget::Space::with_width(Length::Fill), actions]
                .align_y(Alignment::Center)
                .width(Length::Fill),
        ]
        .spacing(16)
        .width(Length::Fill),
    )
    .max_width(440)
    .width(Length::Fill)
    .padding(22)
    .style(modal_card_container(mode))
    .into()
}

pub fn monogram_badge_for<'a>(
    mode: ThemeMode,
    title: &str,
    primary_url: Option<&str>,
    size: f32,
) -> Element<'a, Message> {
    let p = mode.palette();
    let font_size = if size >= 40.0 { 15.0 } else { 12.0 };
    let radius = if size >= 40.0 { 10.0 } else { 8.0 };
    container(
        text(smart_monogram(title, primary_url))
            .size(font_size)
            .font(FONT_SEMIBOLD)
            .color(p.ink_primary()),
    )
    .width(Length::Fixed(size))
    .height(Length::Fixed(size))
    .align_x(Alignment::Center)
    .align_y(Alignment::Center)
    .style(monogram_container(mode, radius))
    .into()
}

/// Renders a cached website PNG favicon cleanly inside a rounded badge container matching
/// `monogram_badge` dimensions (`32x32` or `42x42`).
pub fn favicon_tile<'a>(
    mode: ThemeMode,
    handle: iced_image::Handle,
    size: f32,
) -> Element<'a, Message> {
    let radius = if size >= 40.0 { 10.0 } else { 8.0 };
    let inner = (size * 0.625).round().max(18.0);
    container(
        iced_image(handle)
            .width(Length::Fixed(inner))
            .height(Length::Fixed(inner)),
    )
    .width(Length::Fixed(size))
    .height(Length::Fixed(size))
    .align_x(Alignment::Center)
    .align_y(Alignment::Center)
    .style(monogram_container(mode, radius))
    .into()
}

/// Extracts the first non-empty URL associated with a vault item (if any).
pub fn item_primary_url(item: &VaultItemView) -> Option<&str> {
    match &item.data {
        ItemData::Login(l) => l.urls.iter().map(|s| s.trim()).find(|s| !s.is_empty()),
        _ => None,
    }
}

/// Extracts the registrable root domain for a vault item from its URLs, issuer, institution, or title.
pub fn item_registrable_domain(item: &VaultItemView) -> Option<String> {
    match &item.data {
        ItemData::Login(l) => {
            for u in &l.urls {
                if let Some(d) = extract_registrable_domain(u) {
                    return Some(d);
                }
            }
            extract_registrable_domain(&item.title)
        }
        ItemData::Authenticator(a) => extract_registrable_domain(&a.otp.issuer)
            .or_else(|| extract_registrable_domain(&item.title)),
        ItemData::BankCard(b) => extract_registrable_domain(&b.institution_name)
            .or_else(|| extract_registrable_domain(&item.title)),
        ItemData::SecureNote(_) => extract_registrable_domain(&item.title),
    }
}

/// Renders the best available badge for a vault item (`32x32` list row or `42x42` detail header):
/// 1. Layer 1: 100% offline embedded Simple Icons brand tile (zero network)
/// 2. Layer 2: Opt-in locally cached PNG favicon (when enabled & not in Portable Mode)
/// 3. Layer 3: Smart root-domain monogram fallback
pub fn item_badge<'a>(
    app: &'a WssVaultApp,
    item: &VaultItemView,
    size: f32,
) -> Element<'a, Message> {
    let mode = app.theme_mode;
    let domain = item_registrable_domain(item);

    // Layer 1: 100% offline embedded brand icon pack
    if let Some(ref d) = domain {
        if let Some(tile) = brand_tile_for_domain(d) {
            return tile.render(mode, size);
        }
    }
    if let ItemData::BankCard(ref b) = item.data {
        if !b.institution_name.trim().is_empty() {
            if let Some(tile) = brand_tile_for_name(&b.institution_name, item.item_type) {
                return tile.render(mode, size);
            }
        }
    }
    if let ItemData::Authenticator(ref a) = item.data {
        if !a.otp.issuer.trim().is_empty() {
            if let Some(tile) = brand_tile_for_name(&a.otp.issuer, item.item_type) {
                return tile.render(mode, size);
            }
        }
    }
    if let Some(tile) = brand_tile_for_name(&item.title, item.item_type) {
        return tile.render(mode, size);
    }

    // Layer 2: Opt-in locally cached PNG favicon
    if app.effective_fetch_favicons() {
        if let Some(ref d) = domain {
            if let Some(handle) = app.favicons.get_handle(d) {
                return favicon_tile(mode, handle, size);
            }
        }
    }

    // Layer 3: Smart root-domain monogram
    monogram_badge_for(mode, &item.title, item_primary_url(item), size)
}

/// Renders the badge for a live Authenticator card (`32x32`), resolving via the backing vault item
/// when available (so Login items with TOTP reuse their URL domain logo/favicon seamlessly).
pub fn otp_entry_badge<'a>(
    app: &'a WssVaultApp,
    entry: &LiveOtpEntry,
    size: f32,
) -> Element<'a, Message> {
    if let Some(item) = app.snapshot.items.iter().find(|i| i.id == entry.item_id) {
        return item_badge(app, item, size);
    }
    let mode = app.theme_mode;
    let heading = if !entry.issuer.trim().is_empty() {
        entry.issuer.as_str()
    } else {
        entry.title.as_str()
    };
    let domain = extract_registrable_domain(&entry.issuer)
        .or_else(|| extract_registrable_domain(&entry.title));

    if let Some(ref d) = domain {
        if let Some(tile) = brand_tile_for_domain(d) {
            return tile.render(mode, size);
        }
    }
    if let Some(tile) = brand_tile_for_name(heading, entry.item_type) {
        return tile.render(mode, size);
    }
    if app.effective_fetch_favicons() {
        if let Some(ref d) = domain {
            if let Some(handle) = app.favicons.get_handle(d) {
                return favicon_tile(mode, handle, size);
            }
        }
    }
    monogram_badge_for(mode, heading, None, size)
}

pub fn toast_overlay<'a>(mode: ThemeMode, toast: &'a ToastState) -> Element<'a, Message> {
    let p = mode.palette();
    let (accent_color, icon) = match toast.tone {
        ToastTone::Accent => (p.accent_highlight(), UiIcon::Key),
        ToastTone::Ok => (p.status_ok(), UiIcon::Check),
        ToastTone::Warn => (p.status_warn(), UiIcon::Warn),
        ToastTone::Danger => (p.status_danger(), UiIcon::Warn),
    };

    let (headline_text, detail_text) = if toast.is_clipboard_countdown {
        (
            format!("{} · clears in {}s", toast.title, toast.remaining_seconds),
            None,
        )
    } else {
        (toast.title.clone(), toast.detail.clone())
    };

    let mut body = column![
        text(headline_text)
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
            ui_icon(icon, 15.0, accent_color),
            body,
            button(ui_icon(UiIcon::Close, 13.0, p.ink_secondary()))
                .padding([4, 6])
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pluralize_singular_and_plural_forms() {
        assert_eq!(pluralize(0, "item", "items"), "0 items");
        assert_eq!(pluralize(1, "item", "items"), "1 item");
        assert_eq!(pluralize(261, "item", "items"), "261 items");
        assert_eq!(pluralize(1, "vault", "vaults"), "1 vault");
        assert_eq!(pluralize(2, "vault", "vaults"), "2 vaults");
        assert_eq!(pluralize(1, "duplicate", "duplicates"), "1 duplicate");
        assert_eq!(pluralize(76, "duplicate", "duplicates"), "76 duplicates");
        assert_eq!(
            pluralize(1, "conflict copy", "conflict copies"),
            "1 conflict copy"
        );
        assert_eq!(
            pluralize(3, "conflict copy", "conflict copies"),
            "3 conflict copies"
        );
    }
}
