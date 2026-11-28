use iced::widget::{
    Space, button, checkbox, column, container, horizontal_rule, progress_bar, row, scrollable,
    text, text_input,
};
use iced::{Alignment, Element, Length};

use wss_vault_core::crypto::password_gen::evaluate_password_strength;
use wss_vault_core::otp::rfc::{OtpAlgorithm, OtpType};
use wss_vault_core::vault::models::ItemType;

use crate::app::{ItemEditorForm, Message, WssVaultApp};
use crate::theme::{
    FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, ThemeMode, checkbox_style, chip_button, danger_button,
    elevated_card_container, ghost_button, hairline_rule, modal_card_container, primary_button,
    scrollable_style, secondary_button, strength_bar_style, text_input_style,
};
use crate::views::{
    SECRET_INPUT_LINE_HEIGHT, clipped_input, error_banner, field_label, item_type_label,
    redraw_guarded,
};

pub fn view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let Some(ref f) = app.editor_form else {
        return Space::with_width(0).into();
    };

    let heading = if f.editing_item_id.is_some() {
        format!("Edit {}", item_type_label(f.item_type))
    } else {
        format!("New {}", item_type_label(f.item_type))
    };

    let header = row![
        text(heading)
            .size(17)
            .font(FONT_SEMIBOLD)
            .color(p.ink_primary())
            .width(Length::Fill),
        button(text("×").size(16))
            .padding([4, 10])
            .style(ghost_button(mode))
            .on_press(Message::CloseModal),
    ]
    .align_y(Alignment::Center);

    let mut body = column![].spacing(12).width(Length::Fill);

    // Item Type selector (only when creating new)
    if f.editing_item_id.is_none() {
        let type_row = row![
            type_chip(mode, ItemType::Login, f.item_type),
            type_chip(mode, ItemType::Authenticator, f.item_type),
            type_chip(mode, ItemType::BankCard, f.item_type),
            type_chip(mode, ItemType::SecureNote, f.item_type),
        ]
        .spacing(6);
        body = body.push(column![field_label(mode, "Item Type"), type_row].spacing(5));
    }

    // Sub-vault selector chips
    let mut vault_row = row![].spacing(6).align_y(Alignment::Center);
    for v in &app.snapshot.vaults {
        let active = f.vault_id == v.id;
        vault_row = vault_row.push(
            button(text(&v.name).size(11).font(FONT_MEDIUM))
                .padding([5, 10])
                .style(chip_button(mode, active))
                .on_press(Message::EditorVaultChanged(v.id.clone())),
        );
    }
    body = body.push(column![field_label(mode, "Sub-Vault"), vault_row].spacing(5));

    // Title + Favorite
    body = body.push(
        row![
            column![
                field_label(mode, "Title *"),
                clipped_input(
                    mode,
                    text_input("e.g. GitHub, HDFC Bank, Passport", &f.title)
                        .size(13)
                        .padding([9, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::EditorTitleChanged)
                        .width(Length::Fill),
                ),
            ]
            .spacing(5)
            .width(Length::Fill),
            container(
                checkbox("Favorite", f.favorite)
                    .size(15)
                    .text_size(12)
                    .style(checkbox_style(mode))
                    .on_toggle(Message::EditorFavoriteToggled),
            )
            .padding(iced::Padding {
                top: 20.0,
                right: 0.0,
                bottom: 0.0,
                left: 8.0,
            }),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    );

    // Type-specific fields
    match f.item_type {
        ItemType::Login => {
            body = body.push(login_fields(mode, f));
        }
        ItemType::Authenticator => {
            body = body.push(authenticator_fields(mode, f));
        }
        ItemType::BankCard => {
            body = body.push(bank_card_fields(mode, f));
        }
        ItemType::SecureNote => {
            body = body.push(secure_note_fields(mode, f));
        }
    }

    // Tags & Notes
    body = body.push(
        column![
            field_label(mode, "Tags (comma-separated)"),
            clipped_input(
                mode,
                text_input("work, cloud, critical", &f.tags_csv)
                    .size(12)
                    .padding([8, 10])
                    .style(text_input_style(mode))
                    .on_input(Message::EditorTagsChanged),
            ),
            field_label(mode, "Notes"),
            clipped_input(
                mode,
                text_input("Optional notes…", &f.notes)
                    .size(12)
                    .padding([8, 10])
                    .style(text_input_style(mode))
                    .on_input(Message::EditorNotesChanged),
            ),
        ]
        .spacing(6),
    );

    if let Some(ref err) = f.error {
        body = body.push(error_banner(mode, err.clone()));
    }

    let footer = row![
        Space::with_width(Length::Fill),
        button(text("Cancel").size(12).font(FONT_MEDIUM))
            .padding([9, 14])
            .style(secondary_button(mode))
            .on_press(Message::CloseModal),
        button(text("Save Item").size(12).font(FONT_SEMIBOLD))
            .padding([9, 18])
            .style(primary_button(mode))
            .on_press(Message::EditorSave),
    ]
    .spacing(8);

    container(
        column![
            header,
            horizontal_rule(1).style(hairline_rule(mode)),
            scrollable(body.padding([0, 6]))
                .height(Length::Fill)
                .style(scrollable_style(mode)),
            horizontal_rule(1).style(hairline_rule(mode)),
            footer,
        ]
        .spacing(12)
        .width(Length::Fill)
        .height(Length::Fill),
    )
    .max_width(640)
    .max_height(680)
    .width(Length::Fill)
    .height(Length::Fill)
    .padding(20)
    .style(modal_card_container(mode))
    .into()
}

fn type_chip<'a>(mode: ThemeMode, t: ItemType, current: ItemType) -> Element<'a, Message> {
    button(text(item_type_label(t)).size(11).font(FONT_MEDIUM))
        .padding([6, 10])
        .style(chip_button(mode, t == current))
        .on_press(Message::EditorTypeChanged(t))
        .into()
}

fn login_fields<'a>(mode: ThemeMode, f: &'a ItemEditorForm) -> Element<'a, Message> {
    let strength = evaluate_password_strength(&f.password);

    let mut col = column![
        row![
            column![
                field_label(mode, "Username"),
                clipped_input(
                    mode,
                    text_input("username", &f.username)
                        .size(12)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::EditorUsernameChanged),
                ),
            ]
            .spacing(4)
            .width(Length::Fill),
            column![
                field_label(mode, "Email"),
                clipped_input(
                    mode,
                    text_input("you@example.com", &f.email)
                        .size(12)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::EditorEmailChanged),
                ),
            ]
            .spacing(4)
            .width(Length::Fill),
        ]
        .spacing(8),
        column![
            field_label(mode, "Password"),
            redraw_guarded(
                row![
                    clipped_input(
                        mode,
                        text_input("Enter or generate a strong password…", &f.password)
                            .secure(!f.show_password)
                            .font(FONT_MONO)
                            .size(12)
                            .line_height(SECRET_INPUT_LINE_HEIGHT)
                            .padding([8, 10])
                            .style(text_input_style(mode))
                            .on_input(Message::EditorPasswordChanged)
                            .width(Length::Fill),
                    ),
                    button(text(if f.show_password { "Hide" } else { "Show" }).size(11))
                        .padding([8, 10])
                        .style(ghost_button(mode))
                        .on_press(Message::EditorToggleShowPassword),
                    button(text("Generate").size(11).font(FONT_MEDIUM))
                        .padding([8, 10])
                        .style(secondary_button(mode))
                        .on_press(Message::EditorToggleGenerator),
                ]
                .spacing(6),
                !f.show_password,
                &f.password,
            ),
            progress_bar(0.0..=100.0, strength.score as f32)
                .height(Length::Fixed(4.0))
                .style(strength_bar_style(mode, strength.score)),
        ]
        .spacing(5),
    ]
    .spacing(10);

    if f.show_generator {
        col = col.push(inline_generator_panel(mode, f));
    }

    col = col.push(
        column![
            field_label(mode, "Website URLs (comma-separated)"),
            clipped_input(
                mode,
                text_input("https://github.com", &f.urls_csv)
                    .size(12)
                    .padding([8, 10])
                    .style(text_input_style(mode))
                    .on_input(Message::EditorUrlsChanged),
            ),
            field_label(mode, "Inline TOTP Secret or otpauth:// URI (optional)"),
            redraw_guarded(
                clipped_input(
                    mode,
                    text_input("JBSWY3DPEHPK3PXP or otpauth://totp/…", &f.login_totp_secret)
                        .font(FONT_MONO)
                        .size(12)
                        .line_height(SECRET_INPUT_LINE_HEIGHT)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::EditorLoginTotpChanged),
                ),
                false,
                &f.login_totp_secret,
            ),
        ]
        .spacing(5),
    );

    col.into()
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
            .spacing(10),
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
                    .color(p.ink_primary())
            )
            .width(Length::Fill)
            .padding([8, 10])
            .style(crate::theme::card_container(mode)),
            controls,
            row![
                button(text("Regenerate").size(11).font(FONT_MEDIUM))
                    .padding([6, 12])
                    .style(secondary_button(mode))
                    .on_press(Message::EditorRegenerateSecret),
                button(text("Use Password").size(11).font(FONT_SEMIBOLD))
                    .padding([6, 12])
                    .style(primary_button(mode))
                    .on_press(Message::EditorApplyGeneratedSecret),
            ]
            .spacing(8),
        ]
        .spacing(8),
    )
    .width(Length::Fill)
    .padding(12)
    .style(elevated_card_container(mode))
    .into()
}

fn authenticator_fields<'a>(mode: ThemeMode, f: &'a ItemEditorForm) -> Element<'a, Message> {
    column![
        row![
            column![
                field_label(mode, "Issuer"),
                clipped_input(
                    mode,
                    text_input("GitHub, AWS, Google", &f.otp_issuer)
                        .size(12)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::EditorOtpIssuerChanged),
                ),
            ]
            .spacing(4)
            .width(Length::Fill),
            column![
                field_label(mode, "Account Name"),
                clipped_input(
                    mode,
                    text_input("you@example.com", &f.otp_account)
                        .size(12)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::EditorOtpAccountChanged),
                ),
            ]
            .spacing(4)
            .width(Length::Fill),
        ]
        .spacing(8),
        field_label(mode, "Base32 Secret or otpauth:// URI *"),
        redraw_guarded(
            clipped_input(
                mode,
                text_input("JBSWY3DPEHPK3PXP or otpauth://totp/…", &f.otp_secret)
                    .font(FONT_MONO)
                    .size(12)
                    .line_height(SECRET_INPUT_LINE_HEIGHT)
                    .padding([8, 10])
                    .style(text_input_style(mode))
                    .on_input(Message::EditorOtpSecretChanged),
            ),
            false,
            &f.otp_secret,
        ),
        row![
            button(text("TOTP (Time)").size(11))
                .padding([5, 10])
                .style(chip_button(mode, f.otp_type == OtpType::Totp))
                .on_press(Message::EditorOtpTypeChanged(OtpType::Totp)),
            button(text("HOTP (Counter)").size(11))
                .padding([5, 10])
                .style(chip_button(mode, f.otp_type == OtpType::Hotp))
                .on_press(Message::EditorOtpTypeChanged(OtpType::Hotp)),
            Space::with_width(Length::Fixed(10.0)),
            button(text("SHA1").size(11))
                .padding([5, 8])
                .style(chip_button(mode, f.otp_algorithm == OtpAlgorithm::Sha1))
                .on_press(Message::EditorOtpAlgorithmChanged(OtpAlgorithm::Sha1)),
            button(text("SHA256").size(11))
                .padding([5, 8])
                .style(chip_button(mode, f.otp_algorithm == OtpAlgorithm::Sha256))
                .on_press(Message::EditorOtpAlgorithmChanged(OtpAlgorithm::Sha256)),
            button(text("SHA512").size(11))
                .padding([5, 8])
                .style(chip_button(mode, f.otp_algorithm == OtpAlgorithm::Sha512))
                .on_press(Message::EditorOtpAlgorithmChanged(OtpAlgorithm::Sha512)),
            Space::with_width(Length::Fixed(10.0)),
            button(text("6 digits").size(11))
                .padding([5, 8])
                .style(chip_button(mode, f.otp_digits == 6))
                .on_press(Message::EditorOtpDigitsChanged(6)),
            button(text("8 digits").size(11))
                .padding([5, 8])
                .style(chip_button(mode, f.otp_digits == 8))
                .on_press(Message::EditorOtpDigitsChanged(8)),
        ]
        .spacing(5)
        .align_y(Alignment::Center),
        row![
            column![
                field_label(mode, "Period (sec)"),
                clipped_input(
                    mode,
                    text_input("30", &f.otp_period)
                        .font(FONT_MONO)
                        .size(12)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::EditorOtpPeriodChanged),
                ),
            ]
            .spacing(4)
            .width(Length::Fill),
            column![
                field_label(mode, "Counter (HOTP)"),
                clipped_input(
                    mode,
                    text_input("0", &f.otp_counter)
                        .font(FONT_MONO)
                        .size(12)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::EditorOtpCounterChanged),
                ),
            ]
            .spacing(4)
            .width(Length::Fill),
        ]
        .spacing(8),
    ]
    .spacing(8)
    .into()
}

fn bank_card_fields<'a>(mode: ThemeMode, f: &'a ItemEditorForm) -> Element<'a, Message> {
    let mut col = column![
        row![
            labeled_input(mode, "Bank / Institution", "HDFC, Chase…", &f.institution_name, false, Message::EditorBankInstitutionChanged),
            labeled_input(mode, "Account Holder", "Full Name", &f.account_holder, false, Message::EditorBankHolderChanged),
        ]
        .spacing(8),
        row![
            labeled_input(mode, "Customer ID", "ID / Login", &f.customer_id, true, Message::EditorBankCustomerIdChanged),
            labeled_input(mode, "Netbanking Password", "Password", &f.netbanking_password, true, Message::EditorBankNetbankingPassChanged),
        ]
        .spacing(8),
        row![
            labeled_input(mode, "Account Number", "Account #", &f.account_number, true, Message::EditorBankAccountNoChanged),
            labeled_input(mode, "IFSC / Routing", "Routing code", &f.routing_code, true, Message::EditorBankRoutingChanged),
        ]
        .spacing(8),
        row![
            labeled_input(mode, "Card Number", "4532 •••• •••• ••••", &f.card_number, true, Message::EditorBankCardNoChanged),
            labeled_input(mode, "Expiry (MM/YY)", "08/29", &f.expiry, true, Message::EditorBankExpiryChanged),
        ]
        .spacing(8),
        row![
            labeled_input(mode, "CVV", "123", &f.cvv, true, Message::EditorBankCvvChanged),
            labeled_input(mode, "ATM PIN", "1234", &f.atm_pin, true, Message::EditorBankAtmPinChanged),
            labeled_input(mode, "Helpline Phone", "+1-800-…", &f.helpline_phone, true, Message::EditorBankHelplineChanged),
        ]
        .spacing(8),
    ]
    .spacing(8);

    if f.show_generator {
        col = col.push(inline_generator_panel(mode, f));
    }
    col.into()
}

fn secure_note_fields<'a>(mode: ThemeMode, f: &'a ItemEditorForm) -> Element<'a, Message> {
    let mut col = column![
        labeled_input(
            mode,
            "Document Type",
            "Passport, API Key, Recovery Kit…",
            &f.document_type,
            false,
            Message::EditorNoteDocTypeChanged,
        ),
        row![
            field_label(mode, "Custom Fields"),
            Space::with_width(Length::Fill),
            button(text("+ Add Field").size(11).font(FONT_MEDIUM))
                .padding([4, 9])
                .style(secondary_button(mode))
                .on_press(Message::EditorAddCustomField),
        ]
        .align_y(Alignment::Center),
    ]
    .spacing(8);

    for (idx, cf) in f.custom_fields.iter().enumerate() {
        col = col.push(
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
                            .size(12)
                            .line_height(SECRET_INPUT_LINE_HEIGHT)
                            .padding([7, 9])
                            .style(text_input_style(mode))
                            .on_input(move |v| Message::EditorCustomFieldValueChanged(idx, v))
                            .width(Length::FillPortion(3)),
                    ),
                    cf.sensitive,
                    &cf.value,
                ),
                checkbox("Secret", cf.sensitive)
                    .size(14)
                    .text_size(11)
                    .style(checkbox_style(mode))
                    .on_toggle(move |v| Message::EditorCustomFieldSensitiveToggled(idx, v)),
                button(text("×").size(12))
                    .padding([5, 8])
                    .style(danger_button(mode))
                    .on_press(Message::EditorRemoveCustomField(idx)),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        );
    }

    col.into()
}

fn labeled_input<'a>(
    mode: ThemeMode,
    label: &'a str,
    placeholder: &'a str,
    val: &'a str,
    mono: bool,
    on_input: impl Fn(String) -> Message + 'a,
) -> Element<'a, Message> {
    let mut ti = text_input(placeholder, val)
        .size(12)
        .line_height(SECRET_INPUT_LINE_HEIGHT)
        .padding([8, 10])
        .style(text_input_style(mode))
        .on_input(on_input);
    if mono {
        ti = ti.font(FONT_MONO);
    }
    column![
        field_label(mode, label),
        redraw_guarded(clipped_input(mode, ti), false, val)
    ]
    .spacing(4)
    .width(Length::Fill)
    .into()
}
