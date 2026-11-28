use iced::widget::{
    Space, button, checkbox, column, container, horizontal_rule, progress_bar, row, scrollable,
    text, text_input,
};
use iced::{Alignment, Element, Length};

use wss_vault_core::otp::rfc::OtpType;
use wss_vault_core::vault::models::{ItemData, ItemType, VaultItemView};

use crate::app::{Message, WssVaultApp};
use crate::theme::{
    FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, badge_container, canvas_container, card_container,
    checkbox_style, danger_button, elevated_card_container, ghost_button, hairline_rule,
    otp_progress_style, primary_button, scrollable_style, secondary_button, text_input_style,
};
use crate::views::{
    brand_svg, clipped_input, copyable_field_row, field_label, format_bytes, format_otp_code,
    item_type_label, section_heading,
};

pub fn view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();

    if app.is_empty_vault_welcome() {
        return quick_start_view(app);
    }

    let Some(item) = app.selected_item() else {
        return container(
            column![
                text("Select an item to inspect")
                    .size(16)
                    .font(FONT_SEMIBOLD)
                    .color(p.ink_primary()),
                text("Or create a new Login, Authenticator 2FA, Bank/Card, or Secure Note.")
                    .size(13)
                    .color(p.ink_secondary()),
                row![
                    button(text("+ Login").size(12).font(FONT_SEMIBOLD))
                        .padding([9, 14])
                        .style(primary_button(mode))
                        .on_press(Message::OpenNewItem(ItemType::Login)),
                    button(text("+ 2FA").size(12).font(FONT_MEDIUM))
                        .padding([9, 14])
                        .style(secondary_button(mode))
                        .on_press(Message::OpenNewItem(ItemType::Authenticator)),
                    button(text("+ Bank / Card").size(12).font(FONT_MEDIUM))
                        .padding([9, 14])
                        .style(secondary_button(mode))
                        .on_press(Message::OpenNewItem(ItemType::BankCard)),
                    button(text("+ Note").size(12).font(FONT_MEDIUM))
                        .padding([9, 14])
                        .style(secondary_button(mode))
                        .on_press(Message::OpenNewItem(ItemType::SecureNote)),
                ]
                .spacing(8),
            ]
            .spacing(12)
            .align_x(Alignment::Center),
        )
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Alignment::Center)
        .align_y(Alignment::Center)
        .padding(32)
        .style(canvas_container(mode))
        .into();
    };

    let vault_name = app
        .snapshot
        .vaults
        .iter()
        .find(|v| v.id == item.vault_id)
        .map(|v| v.name.as_str())
        .unwrap_or("Vault");

    // Header Row
    let delete_controls: Element<'_, Message> = if app.confirm_delete_item {
        row![
            button(text("Confirm Delete").size(12).font(FONT_SEMIBOLD))
                .padding([7, 12])
                .style(danger_button(mode))
                .on_press(Message::ConfirmDeleteSelectedItem),
            button(text("Cancel").size(12))
                .padding([7, 10])
                .style(ghost_button(mode))
                .on_press(Message::CancelDeleteSelectedItem),
        ]
        .spacing(6)
        .into()
    } else {
        button(text("Delete").size(12).font(FONT_MEDIUM))
            .padding([7, 12])
            .style(danger_button(mode))
            .on_press(Message::RequestDeleteSelectedItem)
            .into()
    };

    let header = row![
        column![
            row![
                text(&item.title)
                    .size(20)
                    .font(FONT_SEMIBOLD)
                    .color(p.ink_primary()),
                container(
                    text(item_type_label(item.item_type))
                        .size(11)
                        .font(FONT_MEDIUM)
                        .color(p.ink_secondary()),
                )
                .padding([3, 8])
                .style(badge_container(
                    p.elevated(),
                    p.ink_secondary(),
                    p.border_subtle(),
                )),
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            text(format!("Vault: {vault_name}"))
                .size(12)
                .color(p.ink_muted()),
        ]
        .spacing(3)
        .width(Length::Fill),
        button(
            text(if item.favorite { "★ Starred" } else { "☆ Star" })
                .size(12)
                .font(FONT_MEDIUM),
        )
        .padding([7, 12])
        .style(secondary_button(mode))
        .on_press(Message::ToggleFavorite(item.id.clone())),
        button(text("Edit").size(12).font(FONT_MEDIUM))
            .padding([7, 12])
            .style(secondary_button(mode))
            .on_press(Message::OpenEditSelectedItem),
        delete_controls,
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let mut content = column![header, horizontal_rule(1).style(hairline_rule(mode))]
        .spacing(16)
        .width(Length::Fill);

    // Live OTP card if item has TOTP/HOTP
    if let Some(live_entry) = app.live_otp_for_item(&item.id) {
        let live = &live_entry.live;
        let urgent = live.otp_type == OtpType::Totp && live.remaining_seconds <= 5;
        let ratio = if live.period > 0 {
            (live.remaining_seconds as f32) / (live.period as f32)
        } else {
            1.0
        };

        let mut otp_top = row![
            column![
                field_label(
                    mode,
                    if live.otp_type == OtpType::Totp {
                        "LIVE 2FA CODE (TOTP)"
                    } else {
                        "COUNTER 2FA CODE (HOTP)"
                    }
                ),
                text(format_otp_code(&live.code))
                    .size(28)
                    .font(FONT_MONO)
                    .color(if urgent {
                        p.status_warn()
                    } else {
                        p.ink_primary()
                    }),
            ]
            .spacing(4)
            .width(Length::Fill),
            button(text("Copy Code").size(12).font(FONT_SEMIBOLD))
                .padding([8, 14])
                .style(primary_button(mode))
                .on_press(Message::CopySecret {
                    label: "2FA Code".to_string(),
                    value: live.code.clone(),
                }),
        ]
        .spacing(10)
        .align_y(Alignment::Center);

        if live.otp_type == OtpType::Hotp {
            otp_top = otp_top.push(
                button(text("Next Counter").size(12).font(FONT_MEDIUM))
                    .padding([8, 12])
                    .style(secondary_button(mode))
                    .on_press(Message::IncrementHotp(item.id.clone())),
            );
        }

        let mut otp_card_col = column![otp_top].spacing(10);
        if live.otp_type == OtpType::Totp {
            otp_card_col = otp_card_col.push(
                progress_bar(0.0..=1.0, ratio)
                    .height(Length::Fixed(5.0))
                    .style(otp_progress_style(mode, urgent)),
            );
            otp_card_col = otp_card_col.push(
                row![
                    text(format!("Refreshes in {}s", live.remaining_seconds))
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
        }

        content = content.push(
            container(otp_card_col)
                .width(Length::Fill)
                .padding(16)
                .style(card_container(mode)),
        );
    }

    // Main Item Data Card
    content = content.push(item_fields_card(app, item));

    // Notes Card
    if !item.notes.trim().is_empty() {
        content = content.push(
            container(
                column![
                    section_heading(mode, "NOTES"),
                    text(&item.notes).size(13).color(p.ink_primary()),
                ]
                .spacing(8),
            )
            .width(Length::Fill)
            .padding(16)
            .style(card_container(mode)),
        );
    }

    // Tags
    if !item.tags.is_empty() {
        let mut tag_row = row![section_heading(mode, "TAGS")].spacing(8).align_y(Alignment::Center);
        for t in &item.tags {
            tag_row = tag_row.push(
                container(text(t).size(11).font(FONT_MEDIUM).color(p.ink_secondary()))
                    .padding([3, 9])
                    .style(badge_container(
                        p.elevated(),
                        p.ink_secondary(),
                        p.border_subtle(),
                    )),
            );
        }
        content = content.push(tag_row);
    }

    // Backup / Recovery Codes Checklist Card
    content = content.push(backup_codes_card(app, item));

    // Encrypted Attachments Card
    content = content.push(attachments_card(app, item));

    container(
        scrollable(content.padding([0, 6]))
            .height(Length::Fill)
            .style(scrollable_style(mode)),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .padding(24)
    .style(canvas_container(mode))
    .into()
}

fn item_fields_card<'a>(app: &'a WssVaultApp, item: &'a VaultItemView) -> Element<'a, Message> {
    let mode = app.theme_mode;
    let mut rows = column![section_heading(mode, "CREDENTIALS & DETAILS")]
        .spacing(12)
        .width(Length::Fill);

    let mut has_any = false;

    match &item.data {
        ItemData::Login(l) => {
            if !l.username.is_empty() {
                has_any = true;
                rows = rows.push(copyable_field_row(
                    mode,
                    "Username",
                    &l.username,
                    None,
                    true,
                    false,
                ));
            }
            if !l.email.is_empty() {
                has_any = true;
                rows = rows.push(copyable_field_row(
                    mode,
                    "Email",
                    &l.email,
                    None,
                    true,
                    false,
                ));
            }
            if !l.password.is_empty() {
                has_any = true;
                rows = rows.push(copyable_field_row(
                    mode,
                    "Password",
                    &l.password,
                    Some("password"),
                    app.revealed_fields.contains("password"),
                    true,
                ));
            }
            for (idx, u) in l.urls.iter().enumerate() {
                if !u.is_empty() {
                    has_any = true;
                    let label = if idx == 0 { "Website" } else { "URL" };
                    rows = rows.push(copyable_field_row(mode, label, u, None, true, false));
                }
            }
        }
        ItemData::Authenticator(a) => {
            has_any = true;
            if !a.otp.issuer.is_empty() {
                rows = rows.push(copyable_field_row(
                    mode,
                    "Issuer",
                    &a.otp.issuer,
                    None,
                    true,
                    false,
                ));
            }
            if !a.otp.account_name.is_empty() {
                rows = rows.push(copyable_field_row(
                    mode,
                    "Account",
                    &a.otp.account_name,
                    None,
                    true,
                    false,
                ));
            }
            rows = rows.push(copyable_field_row(
                mode,
                "Base32 Secret",
                &a.otp.secret,
                Some("otp_secret"),
                app.revealed_fields.contains("otp_secret"),
                true,
            ));
        }
        ItemData::BankCard(b) => {
            let fields: &[(&str, &str, Option<&str>, bool)] = &[
                ("Institution", &b.institution_name, None, false),
                ("Account Holder", &b.account_holder, None, false),
                ("Customer ID", &b.customer_id, None, true),
                ("Netbanking Password", &b.netbanking_password, Some("netbank_pass"), true),
                ("Account Number", &b.account_number, Some("acct_no"), true),
                ("Routing / IFSC", &b.routing_code, None, true),
                ("Card Number", &b.card_number, Some("card_no"), true),
                ("Expiry", &b.expiry, None, true),
                ("CVV", &b.cvv, Some("cvv"), true),
                ("ATM PIN", &b.atm_pin, Some("atm_pin"), true),
                ("Helpline", &b.helpline_phone, None, true),
            ];
            for &(label, val, key, mono) in fields {
                if !val.is_empty() {
                    has_any = true;
                    let rev = key.map(|k| app.revealed_fields.contains(k)).unwrap_or(true);
                    rows = rows.push(copyable_field_row(mode, label, val, key, rev, mono));
                }
            }
        }
        ItemData::SecureNote(s) => {
            if !s.document_type.is_empty() {
                has_any = true;
                rows = rows.push(copyable_field_row(
                    mode,
                    "Document Type",
                    &s.document_type,
                    None,
                    true,
                    false,
                ));
            }
            for cf in &s.fields {
                if !cf.value.is_empty() {
                    has_any = true;
                    let key = if cf.sensitive {
                        Some(cf.id.as_str())
                    } else {
                        None
                    };
                    let rev = key.map(|k| app.revealed_fields.contains(k)).unwrap_or(true);
                    rows = rows.push(copyable_field_row(
                        mode,
                        &cf.label,
                        &cf.value,
                        key,
                        rev,
                        cf.sensitive,
                    ));
                }
            }
        }
    }

    if !has_any {
        rows = rows.push(
            text("No credential fields saved yet. Click Edit to add fields.")
                .size(12)
                .color(mode.palette().ink_muted()),
        );
    }

    container(rows)
        .width(Length::Fill)
        .padding(16)
        .style(card_container(mode))
        .into()
}

fn backup_codes_card<'a>(app: &'a WssVaultApp, item: &'a VaultItemView) -> Element<'a, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let unused_count = item.backup_codes.iter().filter(|c| !c.used).count();
    let total = item.backup_codes.len();

    let mut col = column![
        row![
            section_heading(mode, "RECOVERY / BACKUP CODES"),
            Space::with_width(Length::Fill),
            text(format!("{unused_count}/{total} remaining"))
                .size(11)
                .font(FONT_MONO)
                .color(p.ink_muted()),
            button(
                text(if app.show_backup_import {
                    "Cancel"
                } else {
                    "+ Import Codes"
                })
                .size(11)
                .font(FONT_MEDIUM),
            )
            .padding([4, 9])
            .style(secondary_button(mode))
            .on_press(Message::ToggleBackupImport),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    ]
    .spacing(10)
    .width(Length::Fill);

    if app.show_backup_import {
        col = col.push(
            container(
                column![
                    text("Paste recovery codes separated by spaces, commas, or newlines:")
                        .size(11)
                        .color(p.ink_secondary()),
                    clipped_input(
                        mode,
                        text_input("ABCD-1234 EFGH-5678 IJKL-9012", &app.backup_import_text)
                            .font(FONT_MONO)
                            .size(12)
                            .padding([8, 10])
                            .style(text_input_style(mode))
                            .on_input(Message::BackupImportTextChanged)
                            .on_submit(Message::SubmitBackupImport),
                    ),
                    button(text("Import Codes").size(12).font(FONT_SEMIBOLD))
                        .padding([7, 12])
                        .style(primary_button(mode))
                        .on_press(Message::SubmitBackupImport),
                ]
                .spacing(8),
            )
            .padding(10)
            .style(elevated_card_container(mode)),
        );
    }

    if item.backup_codes.is_empty() {
        col = col.push(
            text("No recovery codes stored. Import them so you never lose 2FA access.")
                .size(12)
                .color(p.ink_muted()),
        );
    } else {
        for bc in &item.backup_codes {
            let item_id = item.id.clone();
            let code_id = bc.id.clone();
            let code_val = bc.code.clone();
            col = col.push(
                row![
                    checkbox("", bc.used)
                        .size(15)
                        .style(checkbox_style(mode))
                        .on_toggle(move |_| {
                            Message::ToggleBackupCodeUsed(item_id.clone(), code_id.clone())
                        }),
                    text(&bc.code)
                        .size(13)
                        .font(FONT_MONO)
                        .color(if bc.used { p.ink_muted() } else { p.ink_primary() })
                        .width(Length::Fill),
                    text(if bc.used { "Used" } else { "Available" })
                        .size(11)
                        .color(if bc.used { p.ink_muted() } else { p.status_ok() }),
                    button(text("Copy").size(11))
                        .padding([3, 8])
                        .style(secondary_button(mode))
                        .on_press(Message::CopySecret {
                            label: "Backup Code".to_string(),
                            value: code_val,
                        }),
                    button(text("×").size(12))
                        .padding([3, 6])
                        .style(ghost_button(mode))
                        .on_press(Message::DeleteBackupCode(item.id.clone(), bc.id.clone())),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            );
        }
    }

    container(col)
        .width(Length::Fill)
        .padding(16)
        .style(card_container(mode))
        .into()
}

fn attachments_card<'a>(app: &'a WssVaultApp, item: &'a VaultItemView) -> Element<'a, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();

    let mut col = column![
        row![
            section_heading(mode, "ENCRYPTED ATTACHMENTS"),
            Space::with_width(Length::Fill),
            button(text("+ Attach File").size(11).font(FONT_MEDIUM))
                .padding([4, 9])
                .style(secondary_button(mode))
                .on_press(Message::PickAndAddAttachment),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    ]
    .spacing(10)
    .width(Length::Fill);

    if item.attachments.is_empty() {
        col = col.push(
            text("Attach recovery PDFs, SSH keys, or ID scans (up to 10 MiB, encrypted inside the vault).")
                .size(12)
                .color(p.ink_muted()),
        );
    } else {
        for att in &item.attachments {
            col = col.push(
                row![
                    column![
                        text(&att.filename)
                            .size(13)
                            .font(FONT_MEDIUM)
                            .color(p.ink_primary()),
                        text(format!("{} · {}", format_bytes(att.size_bytes), att.mime_type))
                            .size(11)
                            .color(p.ink_muted()),
                    ]
                    .spacing(2)
                    .width(Length::Fill),
                    button(text("Export").size(11).font(FONT_MEDIUM))
                        .padding([4, 9])
                        .style(secondary_button(mode))
                        .on_press(Message::ExportAttachment(att.id.clone(), att.filename.clone())),
                    button(text("Remove").size(11))
                        .padding([4, 8])
                        .style(danger_button(mode))
                        .on_press(Message::DeleteAttachment(item.id.clone(), att.id.clone())),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            );
        }
    }

    container(col)
        .width(Length::Fill)
        .padding(16)
        .style(card_container(mode))
        .into()
}

fn quick_start_view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();

    let header = column![
        brand_svg(38.0),
        text("Your vault is ready")
            .size(22)
            .font(FONT_SEMIBOLD)
            .color(p.ink_primary()),
        text("Everything stays encrypted locally on this device. Start wherever is easiest.")
            .size(13)
            .color(p.ink_secondary())
            .align_x(Alignment::Center),
    ]
    .spacing(8)
    .align_x(Alignment::Center)
    .width(Length::Fill);

    let card_import = quick_start_card(
        mode,
        "Import existing passwords",
        "Bring in logins & 2FA from Google, Proton Pass, Bitwarden, 1Password, or KeePass.",
        button(text("Import").size(12).font(FONT_SEMIBOLD))
            .padding([9, 16])
            .style(primary_button(mode))
            .on_press(Message::OpenUniversalImportModal)
            .into(),
    );

    let card_add = quick_start_card(
        mode,
        "Add your first item",
        "Save a login, bank card, or scan a 2FA QR code.",
        row![
            button(text("Scan 2FA QR").size(12).font(FONT_MEDIUM))
                .padding([8, 10])
                .style(ghost_button(mode))
                .on_press(Message::CaptureScreenQr),
            button(text("+ New Item").size(12).font(FONT_MEDIUM))
                .padding([9, 14])
                .style(secondary_button(mode))
                .on_press(Message::OpenNewItem(ItemType::Login)),
        ]
        .spacing(6)
        .align_y(Alignment::Center)
        .into(),
    );

    let card_sync = quick_start_card(
        mode,
        "Set up 3-2-1 backup",
        "Sync encrypted copies to your own cloud and USB pendrive.",
        button(text("Set Up Sync").size(12).font(FONT_MEDIUM))
            .padding([9, 14])
            .style(secondary_button(mode))
            .on_press(Message::OpenCloudSyncModal)
            .into(),
    );

    let cards = column![card_import, card_add, card_sync]
        .spacing(12)
        .width(Length::Fill);

    let tip = text("Tip: Press Ctrl+N anytime to add an item, or Ctrl+K for quick actions.")
        .size(11)
        .color(p.ink_muted())
        .align_x(Alignment::Center)
        .width(Length::Fill);

    let content = column![header, cards, tip]
        .spacing(24)
        .align_x(Alignment::Center)
        .max_width(600)
        .width(Length::Fill);

    container(
        scrollable(
            container(content)
                .width(Length::Fill)
                .align_x(Alignment::Center)
                .padding(32),
        )
        .style(scrollable_style(mode)),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .align_x(Alignment::Center)
    .align_y(Alignment::Center)
    .style(canvas_container(mode))
    .into()
}

fn quick_start_card<'a>(
    mode: crate::theme::ThemeMode,
    title: &'a str,
    description: &'a str,
    action: Element<'a, Message>,
) -> Element<'a, Message> {
    let p = mode.palette();
    container(
        row![
            column![
                text(title)
                    .size(14)
                    .font(FONT_SEMIBOLD)
                    .color(p.ink_primary()),
                text(description).size(12).color(p.ink_secondary()),
            ]
            .spacing(4)
            .width(Length::Fill),
            action,
        ]
        .spacing(16)
        .align_y(Alignment::Center)
        .width(Length::Fill),
    )
    .width(Length::Fill)
    .padding([16, 18])
    .style(card_container(mode))
    .into()
}
