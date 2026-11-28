use iced::widget::{
    Space, button, checkbox, column, container, horizontal_rule, progress_bar, row, scrollable,
    text, text_input, vertical_rule,
};
use iced::{Alignment, Element, Length, Padding};

use wss_vault_core::crypto::password_gen::evaluate_password_strength;
use wss_vault_core::otp::rfc::{OtpAlgorithm, OtpType};
use wss_vault_core::vault::models::ItemType;

use crate::app::{ItemEditorForm, Message, WssVaultApp};
use crate::icons::{UiIcon, ui_icon, vault_icon};
use crate::theme::{
    FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, ThemeMode, add_chip_button, bare_input_style,
    canvas_container, card_container, checkbox_style, chip_button, danger_button,
    elevated_card_container, hairline_rule, inline_action_button, link_button, primary_button,
    scrollable_style, secondary_button, segmented_bar_container, segmented_item_button,
    star_toggle_button, strength_bar_style, surface_button, text_input_style,
};
use crate::views::{
    SECRET_INPUT_LINE_HEIGHT, clipped_bare_input, clipped_input, error_banner, field_label,
    redraw_guarded,
};

pub fn view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let Some(ref f) = app.editor_form else {
        return Space::with_width(0).into();
    };

    let heading = editor_heading(f.item_type, f.editing_item_id.is_some());

    // Fixed top bar (padding [14, 26], 1px bottom hairline rule)
    let top_bar = container(
        row![
            row![
                button(
                    container(ui_icon(UiIcon::Back, 13.0, p.ink_secondary()))
                        .width(Length::Fixed(28.0))
                        .height(Length::Fixed(28.0))
                        .align_x(Alignment::Center)
                        .align_y(Alignment::Center),
                )
                .padding(0)
                .style(surface_button(mode, false))
                .on_press(Message::CloseModal),
                text(heading)
                    .size(15)
                    .font(FONT_SEMIBOLD)
                    .color(p.ink_primary()),
            ]
            .spacing(10)
            .align_y(Alignment::Center)
            .width(Length::Fill),
            row![
                button(
                    container(ui_icon(
                        if f.favorite {
                            UiIcon::StarFilled
                        } else {
                            UiIcon::Star
                        },
                        14.0,
                        if f.favorite {
                            p.accent_highlight()
                        } else {
                            p.ink_secondary()
                        },
                    ))
                    .width(Length::Fixed(30.0))
                    .height(Length::Fixed(30.0))
                    .align_x(Alignment::Center)
                    .align_y(Alignment::Center),
                )
                .padding(0)
                .style(star_toggle_button(mode, f.favorite))
                .on_press(Message::EditorFavoriteToggled(!f.favorite)),
                button(text("Cancel").size(12).font(FONT_MEDIUM))
                    .padding([7, 12])
                    .style(surface_button(mode, false))
                    .on_press(Message::CloseModal),
                button(text("Save").size(12).font(FONT_SEMIBOLD))
                    .padding([7, 15])
                    .style(primary_button(mode))
                    .on_press(Message::EditorSave),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ]
        .spacing(12)
        .align_y(Alignment::Center)
        .width(Length::Fill),
    )
    .width(Length::Fill)
    .padding([14, 26]);

    // Centered max_width(600) form column inside generous scrollable canvas
    let mut inner = column![].spacing(16).max_width(600).width(Length::Fill);

    // Clean Type & Vault strip
    inner = inner.push(meta_strip(app, mode, f));

    // Inline Vault picker popover strip when toggled
    if f.show_vault_picker {
        let mut vault_choices = row![].spacing(6).align_y(Alignment::Center);
        for v in &app.snapshot.vaults {
            let active = f.vault_id == v.id;
            let tint = if active {
                p.ink_primary()
            } else {
                p.ink_secondary()
            };
            vault_choices = vault_choices.push(
                button(
                    row![
                        vault_icon(&v.icon, 12.0, tint),
                        text(&v.name).size(12).font(FONT_MEDIUM),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                )
                .padding([6, 10])
                .style(chip_button(mode, active))
                .on_press(Message::EditorVaultChanged(v.id.clone())),
            );
        }
        inner = inner.push(
            container(
                scrollable(vault_choices)
                    .direction(scrollable::Direction::Horizontal(
                        scrollable::Scrollbar::new().width(4).scroller_width(4),
                    ))
                    .width(Length::Fill)
                    .style(scrollable_style(mode)),
            )
            .width(Length::Fill)
            .padding([10, 12])
            .style(card_container(mode)),
        );
    }

    // Type-specific clean grouped hairline form + progressive disclosure
    match f.item_type {
        ItemType::Login => {
            inner = inner.push(login_form(mode, f));
        }
        ItemType::Authenticator => {
            inner = inner.push(authenticator_form(mode, f));
        }
        ItemType::BankCard => {
            inner = inner.push(bank_card_form(mode, f));
        }
        ItemType::SecureNote => {
            inner = inner.push(secure_note_form(app, mode, f));
        }
    }

    if let Some(ref err) = f.error {
        inner = inner.push(error_banner(mode, err.clone()));
    }

    let centered_canvas = container(inner)
        .width(Length::Fill)
        .align_x(Alignment::Center)
        .padding(Padding {
            top: 22.0,
            right: 32.0,
            bottom: 28.0,
            left: 28.0,
        });

    container(
        column![
            top_bar,
            horizontal_rule(1).style(hairline_rule(mode)),
            scrollable(centered_canvas)
                .height(Length::Fill)
                .width(Length::Fill)
                .style(scrollable_style(mode)),
        ]
        .width(Length::Fill)
        .height(Length::Fill),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .style(canvas_container(mode))
    .into()
}

fn editor_heading(item_type: ItemType, editing: bool) -> &'static str {
    match (editing, item_type) {
        (false, ItemType::Login) => "New Login",
        (true, ItemType::Login) => "Edit Login",
        (false, ItemType::Authenticator) => "New 2FA Code",
        (true, ItemType::Authenticator) => "Edit 2FA Code",
        (false, ItemType::BankCard) => "New Bank & Card",
        (true, ItemType::BankCard) => "Edit Bank & Card",
        (false, ItemType::SecureNote) => "New Note / ID",
        (true, ItemType::SecureNote) => "Edit Note / ID",
    }
}

fn meta_strip<'a>(
    app: &'a WssVaultApp,
    mode: ThemeMode,
    f: &'a ItemEditorForm,
) -> Element<'a, Message> {
    let p = mode.palette();

    let left_control: Element<'a, Message> = if f.editing_item_id.is_none() {
        container(
            row![
                seg_type_btn(mode, "Login", ItemType::Login, f.item_type),
                seg_type_btn(mode, "2FA", ItemType::Authenticator, f.item_type),
                seg_type_btn(mode, "Bank & Card", ItemType::BankCard, f.item_type),
                seg_type_btn(mode, "Note", ItemType::SecureNote, f.item_type),
            ]
            .spacing(2)
            .align_y(Alignment::Center),
        )
        .padding(3)
        .style(segmented_bar_container(mode))
        .into()
    } else {
        let type_name = match f.item_type {
            ItemType::Login => "Login",
            ItemType::Authenticator => "2FA Code",
            ItemType::BankCard => "Bank & Card",
            ItemType::SecureNote => "Note / ID",
        };
        container(
            text(type_name)
                .size(12)
                .font(FONT_MEDIUM)
                .color(p.ink_secondary()),
        )
        .padding([6, 11])
        .style(segmented_bar_container(mode))
        .into()
    };

    let current_vault = app.snapshot.vaults.iter().find(|v| v.id == f.vault_id);
    let vault_name = current_vault.map(|v| v.name.as_str()).unwrap_or("Personal");
    let vault_ico_key = current_vault.map(|v| v.icon.as_str()).unwrap_or("home");

    let vault_picker_pill = button(
        row![
            vault_icon(vault_ico_key, 13.0, p.ink_secondary()),
            text(vault_name)
                .size(12)
                .font(FONT_MEDIUM)
                .color(p.ink_primary()),
            text("▾").size(11).color(p.ink_muted()),
        ]
        .spacing(7)
        .align_y(Alignment::Center),
    )
    .padding([6, 11])
    .style(surface_button(mode, f.show_vault_picker))
    .on_press(Message::EditorToggleVaultPicker);

    row![
        left_control,
        Space::with_width(Length::Fill),
        vault_picker_pill,
    ]
    .spacing(12)
    .align_y(Alignment::Center)
    .width(Length::Fill)
    .into()
}

fn seg_type_btn<'a>(
    mode: ThemeMode,
    label: &'a str,
    item_type: ItemType,
    current: ItemType,
) -> Element<'a, Message> {
    button(text(label).size(12).font(FONT_MEDIUM))
        .padding([6, 11])
        .style(segmented_item_button(mode, item_type == current))
        .on_press(Message::EditorTypeChanged(item_type))
        .into()
}

fn hairline_row<'a>(content: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    container(content)
        .width(Length::Fill)
        .padding([12, 16])
        .into()
}

fn hairline_card<'a>(
    mode: ThemeMode,
    rows: Vec<Element<'a, Message>>,
) -> Element<'a, Message> {
    let mut col = column![].width(Length::Fill);
    let total = rows.len();
    for (idx, r) in rows.into_iter().enumerate() {
        col = col.push(r);
        if idx + 1 < total {
            col = col.push(horizontal_rule(1).style(hairline_rule(mode)));
        }
    }
    container(col)
        .width(Length::Fill)
        .style(card_container(mode))
        .into()
}

fn split_row<'a>(
    mode: ThemeMode,
    left: Element<'a, Message>,
    right: Element<'a, Message>,
) -> Element<'a, Message> {
    row![
        container(left).width(Length::Fill).padding([12, 16]),
        vertical_rule(1).style(hairline_rule(mode)),
        container(right).width(Length::Fill).padding([12, 16]),
    ]
    .height(Length::Shrink)
    .width(Length::Fill)
    .into()
}

// ============================================================================
// VIEW 1: NEW / EDIT LOGIN (4-field grouped card + progressive disclosure)
// ============================================================================

fn login_form<'a>(mode: ThemeMode, f: &'a ItemEditorForm) -> Element<'a, Message> {
    let p = mode.palette();
    let strength = evaluate_password_strength(&f.password);

    let title_row = hairline_row(
        column![
            field_label(mode, "Title"),
            clipped_bare_input(
                mode,
                text_input("GitHub, Proton Mail, Amazon…", &f.title)
                    .size(16)
                    .font(FONT_MEDIUM)
                    .padding([3, 0])
                    .style(bare_input_style(mode))
                    .on_input(Message::EditorTitleChanged)
                    .width(Length::Fill),
            ),
        ]
        .spacing(4)
        .width(Length::Fill),
    );

    let ident_row: Element<'a, Message> = if f.has_separate_email {
        split_row(
            mode,
            column![
                field_label(mode, "Username"),
                clipped_bare_input(
                    mode,
                    text_input("username", &f.username)
                        .size(13.5)
                        .padding([3, 0])
                        .style(bare_input_style(mode))
                        .on_input(Message::EditorUsernameChanged)
                        .width(Length::Fill),
                ),
            ]
            .spacing(4)
            .width(Length::Fill)
            .into(),
            column![
                field_label(mode, "Email"),
                clipped_bare_input(
                    mode,
                    text_input("you@example.com", &f.email)
                        .size(13.5)
                        .padding([3, 0])
                        .style(bare_input_style(mode))
                        .on_input(Message::EditorEmailChanged)
                        .width(Length::Fill),
                ),
            ]
            .spacing(4)
            .width(Length::Fill)
            .into(),
        )
    } else {
        hairline_row(
            column![
                field_label(mode, "Username or email"),
                clipped_bare_input(
                    mode,
                    text_input("you@example.com", &f.username)
                        .size(13.5)
                        .padding([3, 0])
                        .style(bare_input_style(mode))
                        .on_input(Message::EditorUsernameChanged)
                        .width(Length::Fill),
                ),
            ]
            .spacing(4)
            .width(Length::Fill),
        )
    };

    let mut pw_col = column![
        field_label(mode, "Password"),
        redraw_guarded(
            row![
                clipped_bare_input(
                    mode,
                    text_input("Enter or generate password", &f.password)
                        .secure(!f.show_password)
                        .font(FONT_MONO)
                        .size(13.5)
                        .line_height(SECRET_INPUT_LINE_HEIGHT)
                        .padding([3, 0])
                        .style(bare_input_style(mode))
                        .on_input(Message::EditorPasswordChanged)
                        .width(Length::Fill),
                ),
                button(
                    text(if f.show_password { "Hide" } else { "Show" })
                        .size(11)
                        .font(FONT_MEDIUM),
                )
                .padding([5, 9])
                .style(inline_action_button(mode))
                .on_press(Message::EditorToggleShowPassword),
                button(text("Generate").size(11).font(FONT_MEDIUM))
                    .padding([5, 9])
                    .style(inline_action_button(mode))
                    .on_press(Message::EditorToggleGenerator),
            ]
            .spacing(8)
            .align_y(Alignment::Center)
            .width(Length::Fill),
            !f.show_password,
            &f.password,
        ),
    ]
    .spacing(4)
    .width(Length::Fill);

    if !f.password.is_empty() {
        pw_col = pw_col.push(
            progress_bar(0.0..=100.0, strength.score as f32)
                .height(Length::Fixed(3.0))
                .style(strength_bar_style(mode, strength.score)),
        );
    }

    let password_row = hairline_row(pw_col);

    let website_row = hairline_row(
        column![
            field_label(mode, "Website"),
            clipped_bare_input(
                mode,
                text_input("https://github.com", &f.urls_csv)
                    .size(13.5)
                    .padding([3, 0])
                    .style(bare_input_style(mode))
                    .on_input(Message::EditorUrlsChanged)
                    .width(Length::Fill),
            ),
        ]
        .spacing(4)
        .width(Length::Fill),
    );

    let mut col = column![hairline_card(
        mode,
        vec![title_row, ident_row, password_row, website_row],
    )]
    .spacing(14)
    .width(Length::Fill);

    if f.show_generator {
        col = col.push(inline_generator_panel(mode, f));
    }

    // Quiet progressive-disclosure "+ Add" chips (only unexpanded chips shown)
    let mut add_chips = row![].spacing(8).align_y(Alignment::Center);
    let mut any_chip = false;

    if !f.show_totp_section {
        any_chip = true;
        add_chips = add_chips.push(
            button(text("+ Add 2FA code").size(12).font(FONT_MEDIUM))
                .padding([7, 12])
                .style(add_chip_button(mode))
                .on_press(Message::EditorToggleTotpSection(true)),
        );
    }
    if !f.show_recovery_section {
        any_chip = true;
        add_chips = add_chips.push(
            button(text("+ Recovery codes").size(12).font(FONT_MEDIUM))
                .padding([7, 12])
                .style(add_chip_button(mode))
                .on_press(Message::EditorToggleRecoverySection(true)),
        );
    }
    if !f.show_notes_section {
        any_chip = true;
        add_chips = add_chips.push(
            button(text("+ Notes & tags").size(12).font(FONT_MEDIUM))
                .padding([7, 12])
                .style(add_chip_button(mode))
                .on_press(Message::EditorToggleNotesSection(true)),
        );
    }

    if any_chip {
        col = col.push(add_chips);
    }

    // Expanded Section 1: 2FA Authenticator
    if f.show_totp_section {
        let head = container(
            row![
                text("2FA Authenticator")
                    .size(12)
                    .font(FONT_MEDIUM)
                    .color(p.ink_primary())
                    .width(Length::Fill),
                button(text("Scan Screen QR").size(11).font(FONT_MEDIUM))
                    .padding([5, 9])
                    .style(inline_action_button(mode))
                    .on_press(Message::CaptureScreenQr),
                button(text("Remove").size(11).font(FONT_MEDIUM))
                    .padding([3, 6])
                    .style(link_button(mode))
                    .on_press(Message::EditorToggleTotpSection(false)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding([10, 16])
        .into();

        let body_row = hairline_row(
            column![
                field_label(mode, "Setup key or otpauth link"),
                redraw_guarded(
                    clipped_bare_input(
                        mode,
                        text_input("Paste key or scan QR…", &f.login_totp_secret)
                            .font(FONT_MONO)
                            .size(13)
                            .line_height(SECRET_INPUT_LINE_HEIGHT)
                            .padding([3, 0])
                            .style(bare_input_style(mode))
                            .on_input(Message::EditorLoginTotpChanged)
                            .width(Length::Fill),
                    ),
                    false,
                    &f.login_totp_secret,
                ),
            ]
            .spacing(4)
            .width(Length::Fill),
        );

        col = col.push(hairline_card(mode, vec![head, body_row]));
    }

    // Expanded Section 2: Recovery Codes
    if f.show_recovery_section {
        col = col.push(recovery_codes_card(mode, f));
    }

    // Expanded Section 3: Notes & Tags
    if f.show_notes_section {
        col = col.push(notes_and_tags_card(mode, f));
    }

    col.into()
}

// ============================================================================
// VIEW 2: NEW / EDIT 2FA CODE
// ============================================================================

fn authenticator_form<'a>(mode: ThemeMode, f: &'a ItemEditorForm) -> Element<'a, Message> {
    let p = mode.palette();

    let quick_setup_row = hairline_row(
        column![
            field_label(mode, "Quick setup"),
            row![
                button(text("Scan Screen QR").size(12).font(FONT_SEMIBOLD))
                    .padding([7, 14])
                    .style(primary_button(mode))
                    .on_press(Message::CaptureScreenQr),
                button(text("Import QR Image").size(12).font(FONT_MEDIUM))
                    .padding([7, 12])
                    .style(surface_button(mode, false))
                    .on_press(Message::PickQrImageFile),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ]
        .spacing(8)
        .width(Length::Fill),
    );

    let issuer_account_row = split_row(
        mode,
        column![
            field_label(mode, "Service / Issuer"),
            clipped_bare_input(
                mode,
                text_input("GitHub", &f.otp_issuer)
                    .size(13.5)
                    .padding([3, 0])
                    .style(bare_input_style(mode))
                    .on_input(Message::EditorOtpIssuerChanged)
                    .width(Length::Fill),
            ),
        ]
        .spacing(4)
        .width(Length::Fill)
        .into(),
        column![
            field_label(mode, "Account"),
            clipped_bare_input(
                mode,
                text_input("you@example.com", &f.otp_account)
                    .size(13.5)
                    .padding([3, 0])
                    .style(bare_input_style(mode))
                    .on_input(Message::EditorOtpAccountChanged)
                    .width(Length::Fill),
            ),
        ]
        .spacing(4)
        .width(Length::Fill)
        .into(),
    );

    let secret_row = hairline_row(
        column![
            field_label(mode, "Secret key or otpauth:// link"),
            redraw_guarded(
                clipped_bare_input(
                    mode,
                    text_input("Paste Base32 key or otpauth:// URI", &f.otp_secret)
                        .font(FONT_MONO)
                        .size(13)
                        .line_height(SECRET_INPUT_LINE_HEIGHT)
                        .padding([3, 0])
                        .style(bare_input_style(mode))
                        .on_input(Message::EditorOtpSecretChanged)
                        .width(Length::Fill),
                ),
                false,
                &f.otp_secret,
            ),
        ]
        .spacing(4)
        .width(Length::Fill),
    );

    let mut col = column![hairline_card(
        mode,
        vec![quick_setup_row, issuer_account_row, secret_row],
    )]
    .spacing(14)
    .width(Length::Fill);

    // Quiet progressive chips for advanced OTP parameters, recovery codes, notes
    let mut chips = row![].spacing(8).align_y(Alignment::Center);
    let mut any_chip = false;
    if !f.show_otp_advanced {
        any_chip = true;
        chips = chips.push(
            button(text("+ Advanced OTP options").size(12).font(FONT_MEDIUM))
                .padding([7, 12])
                .style(add_chip_button(mode))
                .on_press(Message::EditorToggleOtpAdvancedSection(true)),
        );
    }
    if !f.show_recovery_section {
        any_chip = true;
        chips = chips.push(
            button(text("+ Recovery codes").size(12).font(FONT_MEDIUM))
                .padding([7, 12])
                .style(add_chip_button(mode))
                .on_press(Message::EditorToggleRecoverySection(true)),
        );
    }
    if !f.show_notes_section {
        any_chip = true;
        chips = chips.push(
            button(text("+ Notes & tags").size(12).font(FONT_MEDIUM))
                .padding([7, 12])
                .style(add_chip_button(mode))
                .on_press(Message::EditorToggleNotesSection(true)),
        );
    }
    if any_chip {
        col = col.push(chips);
    }

    if f.show_otp_advanced {
        let head = container(
            row![
                text("Advanced OTP Settings")
                    .size(12)
                    .font(FONT_MEDIUM)
                    .color(p.ink_primary())
                    .width(Length::Fill),
                button(text("Hide").size(11).font(FONT_MEDIUM))
                    .padding([3, 6])
                    .style(link_button(mode))
                    .on_press(Message::EditorToggleOtpAdvancedSection(false)),
            ]
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding([10, 16])
        .into();

        let chips_row = hairline_row(
            column![
                row![
                    button(text("TOTP (Time)").size(11).font(FONT_MEDIUM))
                        .padding([5, 10])
                        .style(chip_button(mode, f.otp_type == OtpType::Totp))
                        .on_press(Message::EditorOtpTypeChanged(OtpType::Totp)),
                    button(text("HOTP (Counter)").size(11).font(FONT_MEDIUM))
                        .padding([5, 10])
                        .style(chip_button(mode, f.otp_type == OtpType::Hotp))
                        .on_press(Message::EditorOtpTypeChanged(OtpType::Hotp)),
                    Space::with_width(Length::Fixed(8.0)),
                    button(text("6 digits").size(11).font(FONT_MEDIUM))
                        .padding([5, 9])
                        .style(chip_button(mode, f.otp_digits == 6))
                        .on_press(Message::EditorOtpDigitsChanged(6)),
                    button(text("8 digits").size(11).font(FONT_MEDIUM))
                        .padding([5, 9])
                        .style(chip_button(mode, f.otp_digits == 8))
                        .on_press(Message::EditorOtpDigitsChanged(8)),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
                row![
                    button(text("SHA1").size(11).font(FONT_MEDIUM))
                        .padding([5, 9])
                        .style(chip_button(mode, f.otp_algorithm == OtpAlgorithm::Sha1))
                        .on_press(Message::EditorOtpAlgorithmChanged(OtpAlgorithm::Sha1)),
                    button(text("SHA256").size(11).font(FONT_MEDIUM))
                        .padding([5, 9])
                        .style(chip_button(mode, f.otp_algorithm == OtpAlgorithm::Sha256))
                        .on_press(Message::EditorOtpAlgorithmChanged(OtpAlgorithm::Sha256)),
                    button(text("SHA512").size(11).font(FONT_MEDIUM))
                        .padding([5, 9])
                        .style(chip_button(mode, f.otp_algorithm == OtpAlgorithm::Sha512))
                        .on_press(Message::EditorOtpAlgorithmChanged(OtpAlgorithm::Sha512)),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            ]
            .spacing(8),
        );

        let timing_row = split_row(
            mode,
            column![
                field_label(mode, "Period (seconds)"),
                clipped_bare_input(
                    mode,
                    text_input("30", &f.otp_period)
                        .font(FONT_MONO)
                        .size(13)
                        .padding([3, 0])
                        .style(bare_input_style(mode))
                        .on_input(Message::EditorOtpPeriodChanged)
                        .width(Length::Fill),
                ),
            ]
            .spacing(4)
            .width(Length::Fill)
            .into(),
            column![
                field_label(mode, "Counter (HOTP)"),
                clipped_bare_input(
                    mode,
                    text_input("0", &f.otp_counter)
                        .font(FONT_MONO)
                        .size(13)
                        .padding([3, 0])
                        .style(bare_input_style(mode))
                        .on_input(Message::EditorOtpCounterChanged)
                        .width(Length::Fill),
                ),
            ]
            .spacing(4)
            .width(Length::Fill)
            .into(),
        );

        col = col.push(hairline_card(mode, vec![head, chips_row, timing_row]));
    }

    if f.show_recovery_section {
        col = col.push(recovery_codes_card(mode, f));
    }

    if f.show_notes_section {
        col = col.push(notes_and_tags_card(mode, f));
    }

    col.into()
}

// ============================================================================
// VIEW 3: NEW / EDIT BANK & CARD
// ============================================================================

fn bank_card_form<'a>(mode: ThemeMode, f: &'a ItemEditorForm) -> Element<'a, Message> {
    let p = mode.palette();

    let name_row = hairline_row(
        column![
            field_label(mode, "Bank or card name"),
            clipped_bare_input(
                mode,
                text_input("HDFC Savings, ICICI Debit…", &f.title)
                    .size(16)
                    .font(FONT_MEDIUM)
                    .padding([3, 0])
                    .style(bare_input_style(mode))
                    .on_input(Message::EditorTitleChanged)
                    .width(Length::Fill),
            ),
        ]
        .spacing(4)
        .width(Length::Fill),
    );

    let card_no_row = hairline_row(
        column![
            field_label(mode, "Card number"),
            redraw_guarded(
                clipped_bare_input(
                    mode,
                    text_input("4532 •••• •••• 4821", &f.card_number)
                        .font(FONT_MONO)
                        .size(13.5)
                        .line_height(SECRET_INPUT_LINE_HEIGHT)
                        .padding([3, 0])
                        .style(bare_input_style(mode))
                        .on_input(Message::EditorBankCardNoChanged)
                        .width(Length::Fill),
                ),
                false,
                &f.card_number,
            ),
        ]
        .spacing(4)
        .width(Length::Fill),
    );

    let expiry_cvv_row = split_row(
        mode,
        column![
            field_label(mode, "Expiry"),
            clipped_bare_input(
                mode,
                text_input("09 / 29", &f.expiry)
                    .font(FONT_MONO)
                    .size(13.5)
                    .padding([3, 0])
                    .style(bare_input_style(mode))
                    .on_input(Message::EditorBankExpiryChanged)
                    .width(Length::Fill),
            ),
        ]
        .spacing(4)
        .width(Length::Fill)
        .into(),
        column![
            field_label(mode, "CVV / PIN"),
            redraw_guarded(
                row![
                    clipped_bare_input(
                        mode,
                        text_input("•••", &f.cvv)
                            .secure(!f.show_password)
                            .font(FONT_MONO)
                            .size(13.5)
                            .line_height(SECRET_INPUT_LINE_HEIGHT)
                            .padding([3, 0])
                            .style(bare_input_style(mode))
                            .on_input(Message::EditorBankCvvChanged)
                            .width(Length::Fill),
                    ),
                    button(
                        text(if f.show_password { "Hide" } else { "Show" })
                            .size(11)
                            .font(FONT_MEDIUM),
                    )
                    .padding([4, 8])
                    .style(inline_action_button(mode))
                    .on_press(Message::EditorToggleShowPassword),
                ]
                .spacing(6)
                .align_y(Alignment::Center)
                .width(Length::Fill),
                !f.show_password,
                &f.cvv,
            ),
        ]
        .spacing(4)
        .width(Length::Fill)
        .into(),
    );

    let account_ifsc_row = split_row(
        mode,
        column![
            field_label(mode, "Account number"),
            redraw_guarded(
                clipped_bare_input(
                    mode,
                    text_input("Optional", &f.account_number)
                        .font(FONT_MONO)
                        .size(13.5)
                        .line_height(SECRET_INPUT_LINE_HEIGHT)
                        .padding([3, 0])
                        .style(bare_input_style(mode))
                        .on_input(Message::EditorBankAccountNoChanged)
                        .width(Length::Fill),
                ),
                false,
                &f.account_number,
            ),
        ]
        .spacing(4)
        .width(Length::Fill)
        .into(),
        column![
            field_label(mode, "IFSC / Customer ID"),
            clipped_bare_input(
                mode,
                text_input("Optional", &f.routing_code)
                    .font(FONT_MONO)
                    .size(13.5)
                    .padding([3, 0])
                    .style(bare_input_style(mode))
                    .on_input(Message::EditorBankRoutingChanged)
                    .width(Length::Fill),
            ),
        ]
        .spacing(4)
        .width(Length::Fill)
        .into(),
    );

    let mut col = column![hairline_card(
        mode,
        vec![name_row, card_no_row, expiry_cvv_row, account_ifsc_row],
    )]
    .spacing(14)
    .width(Length::Fill);

    if !f.show_bank_extra_section {
        col = col.push(
            row![
                button(
                    text("+ Add helpline / NetBanking IPIN / Notes")
                        .size(12)
                        .font(FONT_MEDIUM),
                )
                .padding([7, 12])
                .style(add_chip_button(mode))
                .on_press(Message::EditorToggleBankExtraSection(true)),
            ]
            .spacing(8),
        );
    } else {
        let head = container(
            row![
                text("Banking Details, NetBanking & Notes")
                    .size(12)
                    .font(FONT_MEDIUM)
                    .color(p.ink_primary())
                    .width(Length::Fill),
                button(text("Remove").size(11).font(FONT_MEDIUM))
                    .padding([3, 6])
                    .style(link_button(mode))
                    .on_press(Message::EditorToggleBankExtraSection(false)),
            ]
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding([10, 16])
        .into();

        let inst_holder = split_row(
            mode,
            column![
                field_label(mode, "Institution"),
                clipped_bare_input(
                    mode,
                    text_input("HDFC, Chase…", &f.institution_name)
                        .size(13)
                        .padding([3, 0])
                        .style(bare_input_style(mode))
                        .on_input(Message::EditorBankInstitutionChanged)
                        .width(Length::Fill),
                ),
            ]
            .spacing(4)
            .width(Length::Fill)
            .into(),
            column![
                field_label(mode, "Account holder"),
                clipped_bare_input(
                    mode,
                    text_input("Full name", &f.account_holder)
                        .size(13)
                        .padding([3, 0])
                        .style(bare_input_style(mode))
                        .on_input(Message::EditorBankHolderChanged)
                        .width(Length::Fill),
                ),
            ]
            .spacing(4)
            .width(Length::Fill)
            .into(),
        );

        let cust_pin = split_row(
            mode,
            column![
                field_label(mode, "Customer ID"),
                clipped_bare_input(
                    mode,
                    text_input("Customer ID / Login", &f.customer_id)
                        .font(FONT_MONO)
                        .size(13)
                        .padding([3, 0])
                        .style(bare_input_style(mode))
                        .on_input(Message::EditorBankCustomerIdChanged)
                        .width(Length::Fill),
                ),
            ]
            .spacing(4)
            .width(Length::Fill)
            .into(),
            column![
                field_label(mode, "ATM PIN"),
                redraw_guarded(
                    clipped_bare_input(
                        mode,
                        text_input("••••", &f.atm_pin)
                            .secure(!f.show_password)
                            .font(FONT_MONO)
                            .size(13)
                            .line_height(SECRET_INPUT_LINE_HEIGHT)
                            .padding([3, 0])
                            .style(bare_input_style(mode))
                            .on_input(Message::EditorBankAtmPinChanged)
                            .width(Length::Fill),
                    ),
                    !f.show_password,
                    &f.atm_pin,
                ),
            ]
            .spacing(4)
            .width(Length::Fill)
            .into(),
        );

        let netbank_row = hairline_row(
            column![
                field_label(mode, "NetBanking IPIN / Password"),
                redraw_guarded(
                    row![
                        clipped_bare_input(
                            mode,
                            text_input("Optional password", &f.netbanking_password)
                                .secure(!f.show_password)
                                .font(FONT_MONO)
                                .size(13)
                                .line_height(SECRET_INPUT_LINE_HEIGHT)
                                .padding([3, 0])
                                .style(bare_input_style(mode))
                                .on_input(Message::EditorBankNetbankingPassChanged)
                                .width(Length::Fill),
                        ),
                        button(text("Generate").size(11).font(FONT_MEDIUM))
                            .padding([5, 9])
                            .style(inline_action_button(mode))
                            .on_press(Message::EditorToggleGenerator),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .width(Length::Fill),
                    !f.show_password,
                    &f.netbanking_password,
                ),
            ]
            .spacing(4)
            .width(Length::Fill),
        );

        let helpline_row = hairline_row(
            column![
                field_label(mode, "Helpline phone"),
                clipped_bare_input(
                    mode,
                    text_input("+1-800-…", &f.helpline_phone)
                        .font(FONT_MONO)
                        .size(13)
                        .padding([3, 0])
                        .style(bare_input_style(mode))
                        .on_input(Message::EditorBankHelplineChanged)
                        .width(Length::Fill),
                ),
            ]
            .spacing(4)
            .width(Length::Fill),
        );

        let notes_row = hairline_row(
            column![
                field_label(mode, "Notes"),
                clipped_bare_input(
                    mode,
                    text_input("Optional notes…", &f.notes)
                        .size(13)
                        .padding([3, 0])
                        .style(bare_input_style(mode))
                        .on_input(Message::EditorNotesChanged)
                        .width(Length::Fill),
                ),
            ]
            .spacing(4)
            .width(Length::Fill),
        );

        let tags_row = hairline_row(
            column![
                field_label(mode, "Tags"),
                clipped_bare_input(
                    mode,
                    text_input("banking, cards", &f.tags_csv)
                        .size(13)
                        .padding([3, 0])
                        .style(bare_input_style(mode))
                        .on_input(Message::EditorTagsChanged)
                        .width(Length::Fill),
                ),
            ]
            .spacing(4)
            .width(Length::Fill),
        );

        col = col.push(hairline_card(
            mode,
            vec![
                head,
                inst_holder,
                cust_pin,
                netbank_row,
                helpline_row,
                notes_row,
                tags_row,
            ],
        ));
    }

    if f.show_generator {
        col = col.push(inline_generator_panel(mode, f));
    }

    col.into()
}

// ============================================================================
// VIEW 4: NEW / EDIT NOTE / ID
// ============================================================================

fn secure_note_form<'a>(
    _app: &'a WssVaultApp,
    mode: ThemeMode,
    f: &'a ItemEditorForm,
) -> Element<'a, Message> {
    let p = mode.palette();

    let title_row = hairline_row(
        column![
            field_label(mode, "Title"),
            clipped_bare_input(
                mode,
                text_input("Passport, Aadhaar, Recovery Plan…", &f.title)
                    .size(16)
                    .font(FONT_MEDIUM)
                    .padding([3, 0])
                    .style(bare_input_style(mode))
                    .on_input(Message::EditorTitleChanged)
                    .width(Length::Fill),
            ),
        ]
        .spacing(4)
        .width(Length::Fill),
    );

    let notes_row = container(
        column![
            field_label(mode, "Notes"),
            clipped_bare_input(
                mode,
                text_input(
                    "Write private notes, break-glass numbers, or details…",
                    &f.notes,
                )
                .size(13.5)
                .padding([6, 0])
                .style(bare_input_style(mode))
                .on_input(Message::EditorNotesChanged)
                .width(Length::Fill),
            ),
            Space::with_height(Length::Fixed(48.0)),
        ]
        .spacing(4)
        .width(Length::Fill),
    )
    .width(Length::Fill)
    .padding([12, 16])
    .into();

    let mut col = column![hairline_card(mode, vec![title_row, notes_row])]
        .spacing(14)
        .width(Length::Fill);

    // Chips row: + Attach encrypted file & + Custom fields & + Tags
    let attach_msg = if f.editing_item_id.is_some() {
        Message::PickAndAddAttachment
    } else {
        Message::EditorPickPendingAttachment
    };
    let mut chips = row![
        button(
            text("+ Attach encrypted file (PDF / ID scan)")
                .size(12)
                .font(FONT_MEDIUM),
        )
        .padding([7, 12])
        .style(add_chip_button(mode))
        .on_press(attach_msg),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    if !f.show_custom_fields_section {
        chips = chips.push(
            button(text("+ Custom fields").size(12).font(FONT_MEDIUM))
                .padding([7, 12])
                .style(add_chip_button(mode))
                .on_press(Message::EditorToggleCustomFieldsSection(true)),
        );
    }
    if !f.show_notes_section {
        chips = chips.push(
            button(text("+ Tags").size(12).font(FONT_MEDIUM))
                .padding([7, 12])
                .style(add_chip_button(mode))
                .on_press(Message::EditorToggleNotesSection(true)),
        );
    }
    col = col.push(chips);

    // Show queued pending attachments for new item
    if !f.pending_attachments.is_empty() {
        let mut att_rows: Vec<Element<'a, Message>> = Vec::new();
        for (idx, path) in f.pending_attachments.iter().enumerate() {
            let fname = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("attachment");
            att_rows.push(hairline_row(
                row![
                    ui_icon(UiIcon::Doc, 14.0, p.ink_secondary()),
                    text(fname)
                        .size(12.5)
                        .font(FONT_MEDIUM)
                        .color(p.ink_primary())
                        .width(Length::Fill),
                    text("Will encrypt on Save")
                        .size(11)
                        .color(p.ink_muted()),
                    button(text("Remove").size(11).font(FONT_MEDIUM))
                        .padding([3, 6])
                        .style(link_button(mode))
                        .on_press(Message::EditorRemovePendingAttachment(idx)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ));
        }
        col = col.push(hairline_card(mode, att_rows));
    }

    if f.show_custom_fields_section {
        let head = container(
            row![
                text("Custom Fields & Document Type")
                    .size(12)
                    .font(FONT_MEDIUM)
                    .color(p.ink_primary())
                    .width(Length::Fill),
                button(text("+ Add Field").size(11).font(FONT_MEDIUM))
                    .padding([5, 9])
                    .style(inline_action_button(mode))
                    .on_press(Message::EditorAddCustomField),
                button(text("Remove").size(11).font(FONT_MEDIUM))
                    .padding([3, 6])
                    .style(link_button(mode))
                    .on_press(Message::EditorToggleCustomFieldsSection(false)),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding([10, 16])
        .into();

        let mut rows_vec = vec![
            head,
            hairline_row(
                column![
                    field_label(mode, "Document type"),
                    clipped_bare_input(
                        mode,
                        text_input("Passport, API Key, Recovery Kit…", &f.document_type)
                            .size(13)
                            .padding([3, 0])
                            .style(bare_input_style(mode))
                            .on_input(Message::EditorNoteDocTypeChanged)
                            .width(Length::Fill),
                    ),
                ]
                .spacing(4)
                .width(Length::Fill),
            ),
        ];

        for (idx, cf) in f.custom_fields.iter().enumerate() {
            rows_vec.push(hairline_row(
                row![
                    clipped_input(
                        mode,
                        text_input("Label", &cf.label)
                            .size(12)
                            .padding([7, 9])
                            .style(text_input_style(mode))
                            .on_input(move |v| Message::EditorCustomFieldLabelChanged(idx, v))
                            .width(Length::FillPortion(2)),
                    ),
                    redraw_guarded(
                        clipped_input(
                            mode,
                            text_input("Value", &cf.value)
                                .secure(cf.sensitive && !f.show_password)
                                .size(12)
                                .line_height(SECRET_INPUT_LINE_HEIGHT)
                                .padding([7, 9])
                                .style(text_input_style(mode))
                                .on_input(move |v| Message::EditorCustomFieldValueChanged(idx, v))
                                .width(Length::FillPortion(3)),
                        ),
                        cf.sensitive && !f.show_password,
                        &cf.value,
                    ),
                    checkbox("Secret", cf.sensitive)
                        .size(14)
                        .text_size(11)
                        .style(checkbox_style(mode))
                        .on_toggle(move |v| Message::EditorCustomFieldSensitiveToggled(idx, v)),
                    button(ui_icon(UiIcon::Close, 11.0, p.status_danger()))
                        .padding([6, 7])
                        .style(danger_button(mode))
                        .on_press(Message::EditorRemoveCustomField(idx)),
                ]
                .spacing(8)
                .align_y(Alignment::Center)
                .width(Length::Fill),
            ));
        }

        col = col.push(hairline_card(mode, rows_vec));
    }

    if f.show_notes_section {
        let head = container(
            row![
                text("Tags")
                    .size(12)
                    .font(FONT_MEDIUM)
                    .color(p.ink_primary())
                    .width(Length::Fill),
                button(text("Remove").size(11).font(FONT_MEDIUM))
                    .padding([3, 6])
                    .style(link_button(mode))
                    .on_press(Message::EditorToggleNotesSection(false)),
            ]
            .align_y(Alignment::Center),
        )
        .width(Length::Fill)
        .padding([10, 16])
        .into();

        let tags_row = hairline_row(
            column![
                field_label(mode, "Tags"),
                clipped_bare_input(
                    mode,
                    text_input("emergency, id, docs", &f.tags_csv)
                        .size(13)
                        .padding([3, 0])
                        .style(bare_input_style(mode))
                        .on_input(Message::EditorTagsChanged)
                        .width(Length::Fill),
                ),
            ]
            .spacing(4)
            .width(Length::Fill),
        );

        col = col.push(hairline_card(mode, vec![head, tags_row]));
    }

    col.into()
}

// ============================================================================
// SHARED PROGRESSIVE-DISCLOSURE CARDS & INLINE GENERATOR
// ============================================================================

fn recovery_codes_card<'a>(mode: ThemeMode, f: &'a ItemEditorForm) -> Element<'a, Message> {
    let p = mode.palette();
    let head = container(
        row![
            text("Recovery Codes")
                .size(12)
                .font(FONT_MEDIUM)
                .color(p.ink_primary())
                .width(Length::Fill),
            button(text("Remove").size(11).font(FONT_MEDIUM))
                .padding([3, 6])
                .style(link_button(mode))
                .on_press(Message::EditorToggleRecoverySection(false)),
        ]
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([10, 16])
    .into();

    let body_row = hairline_row(
        column![
            field_label(mode, "One code per line (or separated by spaces/commas)"),
            redraw_guarded(
                clipped_bare_input(
                    mode,
                    text_input("9f4a-22c1  7b1e-88d4  c3d0-55a2", &f.recovery_codes_text)
                        .font(FONT_MONO)
                        .size(13)
                        .line_height(SECRET_INPUT_LINE_HEIGHT)
                        .padding([3, 0])
                        .style(bare_input_style(mode))
                        .on_input(Message::EditorRecoveryCodesChanged)
                        .width(Length::Fill),
                ),
                false,
                &f.recovery_codes_text,
            ),
        ]
        .spacing(4)
        .width(Length::Fill),
    );

    hairline_card(mode, vec![head, body_row])
}

fn notes_and_tags_card<'a>(mode: ThemeMode, f: &'a ItemEditorForm) -> Element<'a, Message> {
    let p = mode.palette();
    let head = container(
        row![
            text("Notes & Tags")
                .size(12)
                .font(FONT_MEDIUM)
                .color(p.ink_primary())
                .width(Length::Fill),
            button(text("Remove").size(11).font(FONT_MEDIUM))
                .padding([3, 6])
                .style(link_button(mode))
                .on_press(Message::EditorToggleNotesSection(false)),
        ]
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([10, 16])
    .into();

    let notes_row = hairline_row(
        column![
            field_label(mode, "Notes"),
            clipped_bare_input(
                mode,
                text_input("Optional notes…", &f.notes)
                    .size(13)
                    .padding([3, 0])
                    .style(bare_input_style(mode))
                    .on_input(Message::EditorNotesChanged)
                    .width(Length::Fill),
            ),
        ]
        .spacing(4)
        .width(Length::Fill),
    );

    let tags_row = hairline_row(
        column![
            field_label(mode, "Tags"),
            clipped_bare_input(
                mode,
                text_input("work, cloud", &f.tags_csv)
                    .size(13)
                    .padding([3, 0])
                    .style(bare_input_style(mode))
                    .on_input(Message::EditorTagsChanged)
                    .width(Length::Fill),
            ),
        ]
        .spacing(4)
        .width(Length::Fill),
    );

    hairline_card(mode, vec![head, notes_row, tags_row])
}

fn inline_generator_panel<'a>(mode: ThemeMode, f: &'a ItemEditorForm) -> Element<'a, Message> {
    let p = mode.palette();
    let preview_strength = evaluate_password_strength(&f.gen_preview);

    let mode_row = row![
        button(text("Random Password").size(11).font(FONT_MEDIUM))
            .padding([5, 10])
            .style(chip_button(mode, !f.gen_passphrase_mode))
            .on_press(Message::EditorGenModeToggled(false)),
        button(text("Diceware Passphrase").size(11).font(FONT_MEDIUM))
            .padding([5, 10])
            .style(chip_button(mode, f.gen_passphrase_mode))
            .on_press(Message::EditorGenModeToggled(true)),
        Space::with_width(Length::Fill),
        text(format!(
            "{} ({:.0}b)",
            preview_strength.label.to_uppercase(),
            preview_strength.entropy_bits
        ))
        .size(11)
        .font(FONT_MONO)
        .color(p.ink_secondary()),
    ]
    .spacing(6)
    .align_y(Alignment::Center);

    let controls: Element<'a, Message> = if f.gen_passphrase_mode {
        row![
            text(format!("Words: {}", f.gen_words))
                .size(11)
                .font(FONT_MONO),
            button(text("4").size(11))
                .padding([4, 8])
                .style(chip_button(mode, f.gen_words == 4))
                .on_press(Message::EditorGenWordsChanged(4)),
            button(text("5").size(11))
                .padding([4, 8])
                .style(chip_button(mode, f.gen_words == 5))
                .on_press(Message::EditorGenWordsChanged(5)),
            button(text("6").size(11))
                .padding([4, 8])
                .style(chip_button(mode, f.gen_words == 6))
                .on_press(Message::EditorGenWordsChanged(6)),
            button(text("7").size(11))
                .padding([4, 8])
                .style(chip_button(mode, f.gen_words == 7))
                .on_press(Message::EditorGenWordsChanged(7)),
        ]
        .spacing(6)
        .align_y(Alignment::Center)
        .into()
    } else {
        column![
            row![
                text(format!("Length: {}", f.gen_length))
                    .size(11)
                    .font(FONT_MONO),
                button(text("16").size(11))
                    .padding([4, 8])
                    .style(chip_button(mode, f.gen_length == 16))
                    .on_press(Message::EditorGenLengthChanged(16)),
                button(text("20").size(11))
                    .padding([4, 8])
                    .style(chip_button(mode, f.gen_length == 20))
                    .on_press(Message::EditorGenLengthChanged(20)),
                button(text("28").size(11))
                    .padding([4, 8])
                    .style(chip_button(mode, f.gen_length == 28))
                    .on_press(Message::EditorGenLengthChanged(28)),
                button(text("36").size(11))
                    .padding([4, 8])
                    .style(chip_button(mode, f.gen_length == 36))
                    .on_press(Message::EditorGenLengthChanged(36)),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
            row![
                checkbox("A-Z", f.gen_uppercase)
                    .size(14)
                    .text_size(11)
                    .style(checkbox_style(mode))
                    .on_toggle(Message::EditorGenUpperToggled),
                checkbox("0-9", f.gen_digits)
                    .size(14)
                    .text_size(11)
                    .style(checkbox_style(mode))
                    .on_toggle(Message::EditorGenDigitsToggled),
                checkbox("!@#", f.gen_symbols)
                    .size(14)
                    .text_size(11)
                    .style(checkbox_style(mode))
                    .on_toggle(Message::EditorGenSymbolsToggled),
                checkbox("No Ambiguous", f.gen_avoid_ambiguous)
                    .size(14)
                    .text_size(11)
                    .style(checkbox_style(mode))
                    .on_toggle(Message::EditorGenAmbiguousToggled),
            ]
            .spacing(12),
        ]
        .spacing(6)
        .into()
    };

    container(
        column![
            mode_row,
            container(
                text(&f.gen_preview)
                    .size(13)
                    .font(FONT_MONO)
                    .color(p.ink_primary()),
            )
            .width(Length::Fill)
            .padding([8, 12])
            .style(card_container(mode)),
            controls,
            row![
                button(text("Regenerate").size(11.5).font(FONT_MEDIUM))
                    .padding([6, 12])
                    .style(secondary_button(mode))
                    .on_press(Message::EditorRegenerateSecret),
                button(text("Use Password").size(11.5).font(FONT_SEMIBOLD))
                    .padding([6, 12])
                    .style(primary_button(mode))
                    .on_press(Message::EditorApplyGeneratedSecret),
            ]
            .spacing(8),
        ]
        .spacing(10),
    )
    .width(Length::Fill)
    .padding([12, 16])
    .style(elevated_card_container(mode))
    .into()
}
