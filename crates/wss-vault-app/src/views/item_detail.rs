use iced::widget::{
    Space, button, column, container, horizontal_rule, progress_bar, row, scrollable, text,
    text_input,
};
use iced::{Alignment, Element, Length, Padding};

use wss_vault_core::otp::rfc::OtpType;
use wss_vault_core::vault::models::{ItemData, ItemType, VaultItemView};

use crate::app::{Message, WssVaultApp};
use crate::icons::{UiIcon, ui_icon, vault_icon};
use crate::theme::{
    FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, ThemeMode, badge_container, canvas_container,
    card_container, chip_button, code_pill_button, danger_button, elevated_card_container,
    field_row_button, ghost_button, hairline_rule, otp_card_button, otp_progress_style,
    primary_button, scrollable_style, secondary_button, text_input_style,
};
use crate::views::{
    brand_svg, clipped_input, copyable_field_row, field_label, format_bytes, format_otp_code,
    format_relative_sync_time, item_badge, section_heading,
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
                    .size(12.5)
                    .color(p.ink_secondary()),
                row![
                    button(text("+ Login").size(12).font(FONT_SEMIBOLD))
                        .padding([7, 13])
                        .style(primary_button(mode))
                        .on_press(Message::OpenNewItem(ItemType::Login)),
                    button(text("+ 2FA").size(12).font(FONT_MEDIUM))
                        .padding([7, 12])
                        .style(secondary_button(mode))
                        .on_press(Message::OpenNewItem(ItemType::Authenticator)),
                    button(text("+ Bank / Card").size(12).font(FONT_MEDIUM))
                        .padding([7, 12])
                        .style(secondary_button(mode))
                        .on_press(Message::OpenNewItem(ItemType::BankCard)),
                    button(text("+ Note").size(12).font(FONT_MEDIUM))
                        .padding([7, 12])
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

    let item_vault = app.snapshot.vaults.iter().find(|v| v.id == item.vault_id);
    let vault_name = item_vault.map(|v| v.name.as_str()).unwrap_or("Vault");
    let vault_icon_key = item_vault.map(|v| v.icon.as_str()).unwrap_or("folder");
    let updated_rel = format_relative_sync_time(Some(item.updated_at.as_str()));

    // Header Actions: Star, Move, Edit, quiet `⋯` More menu (strict 3-click safe delete!)
    let more_button = button(ui_icon(
        UiIcon::More,
        14.0,
        if app.show_item_more_menu {
            p.ink_primary()
        } else {
            p.ink_secondary()
        },
    ))
    .padding([7, 9])
    .style(chip_button(mode, app.show_item_more_menu))
    .on_press(Message::ToggleItemMoreMenu);

    let vault_pill = container(
        row![
            vault_icon(vault_icon_key, 11.0, p.ink_secondary()),
            text(vault_name)
                .size(11)
                .font(FONT_MEDIUM)
                .color(p.ink_secondary()),
        ]
        .spacing(5)
        .align_y(Alignment::Center),
    )
    .padding([3, 9])
    .style(badge_container(
        p.surface(),
        p.ink_secondary(),
        p.border_subtle(),
    ));

    let header = row![
        row![
            item_badge(app, item, 42.0),
            column![
                text(&item.title)
                    .size(17)
                    .font(FONT_SEMIBOLD)
                    .color(p.ink_primary()),
                row![
                    vault_pill,
                    text(format!("Updated {updated_rel}"))
                        .size(11.5)
                        .color(p.ink_muted()),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(4),
        ]
        .spacing(13)
        .align_y(Alignment::Center)
        .width(Length::Fill),
        button(ui_icon(
            if item.favorite {
                UiIcon::StarFilled
            } else {
                UiIcon::Star
            },
            14.0,
            if item.favorite {
                p.accent_highlight()
            } else {
                p.ink_secondary()
            },
        ))
        .padding([7, 9])
        .style(secondary_button(mode))
        .on_press(Message::ToggleFavorite(item.id.clone())),
        button(
            row![
                ui_icon(UiIcon::Move, 13.0, p.ink_secondary()),
                text("Move").size(12).font(FONT_MEDIUM),
            ]
            .spacing(5)
            .align_y(Alignment::Center),
        )
        .padding([7, 11])
        .style(chip_button(mode, app.show_move_vault_picker))
        .on_press(Message::ToggleMoveVaultPicker),
        button(
            row![
                ui_icon(UiIcon::Edit, 13.0, p.ink_secondary()),
                text("Edit").size(12).font(FONT_MEDIUM),
            ]
            .spacing(5)
            .align_y(Alignment::Center),
        )
        .padding([7, 11])
        .style(secondary_button(mode))
        .on_press(Message::OpenEditSelectedItem),
        more_button,
    ]
    .spacing(6)
    .align_y(Alignment::Center);

    let mut content = column![header].spacing(18).width(Length::Fill);

    // Click 1 -> compact `⋯` More action bar (Click 2: "Delete item…" -> Confirmation modal -> Click 3: Delete)
    if app.show_item_more_menu {
        content = content.push(
            container(
                row![
                    text("More actions")
                        .size(12)
                        .font(FONT_MEDIUM)
                        .color(p.ink_secondary())
                        .width(Length::Fill),
                    button(
                        row![
                            ui_icon(UiIcon::Trash, 12.5, p.status_danger()),
                            text("Delete item…").size(12).font(FONT_MEDIUM),
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                    )
                    .padding([6, 11])
                    .style(danger_button(mode))
                    .on_press(Message::RequestDeleteSelectedItem),
                    button(ui_icon(UiIcon::Close, 12.0, p.ink_secondary()))
                        .padding([4, 6])
                        .style(ghost_button(mode))
                        .on_press(Message::ToggleItemMoreMenu),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([9, 14])
            .style(elevated_card_container(mode)),
        );
    }

    // Inline 1-Click Move-to-Vault Picker Bar
    if app.show_move_vault_picker {
        let mut vault_btns = row![
            text("Move to vault:")
                .size(12)
                .font(FONT_MEDIUM)
                .color(p.ink_secondary()),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        for v in &app.snapshot.vaults {
            let is_current = v.id == item.vault_id;
            let tint = if is_current {
                p.ink_primary()
            } else {
                p.ink_secondary()
            };
            vault_btns = vault_btns.push(
                button(
                    row![
                        vault_icon(&v.icon, 12.0, tint),
                        text(&v.name).size(11.5).font(FONT_MEDIUM),
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center),
                )
                .padding([5, 10])
                .style(chip_button(mode, is_current))
                .on_press(Message::MoveSelectedItemToVault(v.id.clone())),
            );
        }

        content = content.push(
            container(
                row![
                    scrollable(vault_btns)
                        .direction(scrollable::Direction::Horizontal(
                            scrollable::Scrollbar::new().width(4).scroller_width(4),
                        ))
                        .width(Length::Fill)
                        .style(scrollable_style(mode)),
                    button(ui_icon(UiIcon::Close, 12.0, p.ink_secondary()))
                        .padding([4, 6])
                        .style(ghost_button(mode))
                        .on_press(Message::ToggleMoveVaultPicker),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .padding([10, 14])
            .style(elevated_card_container(mode)),
        );
    }

    // Grouped Hairline Field Card (ONE cohesive rounded card separated by crisp 1px dividers)
    content = content.push(grouped_item_fields_card(app, item));

    // Inline Live One-Time Code Card (Full-card click-to-copy, zero bulky "Copy Code" button!)
    if let Some(live_entry) = app.live_otp_for_item(&item.id) {
        let live = &live_entry.live;
        let urgent = live.otp_type == OtpType::Totp && live.remaining_seconds <= 5;
        let ratio = if live.period > 0 {
            (live.remaining_seconds as f32) / (live.period as f32)
        } else {
            1.0
        };

        let copy_otp_msg = Message::CopySecret {
            label: "2FA Code".to_string(),
            value: live.code.clone(),
        };

        if live.otp_type == OtpType::Totp {
            let otp_top = row![
                column![
                    field_label(mode, "One-Time Code"),
                    text(format_otp_code(&live.code))
                        .size(26)
                        .font(FONT_MONO)
                        .color(if urgent {
                            p.status_warn()
                        } else {
                            p.ink_primary()
                        }),
                ]
                .spacing(3)
                .width(Length::Fill),
                row![
                    text(format!("{}s", live.remaining_seconds))
                        .size(12)
                        .font(FONT_MONO)
                        .color(if urgent {
                            p.status_warn()
                        } else {
                            p.ink_secondary()
                        }),
                    ui_icon(UiIcon::Copy, 13.0, p.ink_muted()),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            ]
            .spacing(10)
            .align_y(Alignment::Center);

            let otp_col = column![
                otp_top,
                progress_bar(0.0..=1.0, ratio)
                    .height(Length::Fixed(3.0))
                    .style(otp_progress_style(mode, urgent)),
            ]
            .spacing(10)
            .width(Length::Fill);

            content = content.push(
                button(otp_col)
                    .width(Length::Fill)
                    .padding([14, 16])
                    .style(otp_card_button(mode))
                    .on_press(copy_otp_msg),
            );
        } else {
            let hotp_copy_area = button(
                row![
                    column![
                        field_label(mode, "Counter One-Time Code (HOTP)"),
                        text(format_otp_code(&live.code))
                            .size(26)
                            .font(FONT_MONO)
                            .color(p.ink_primary()),
                    ]
                    .spacing(3)
                    .width(Length::Fill),
                    ui_icon(UiIcon::Copy, 13.0, p.ink_muted()),
                ]
                .spacing(10)
                .align_y(Alignment::Center)
                .width(Length::Fill),
            )
            .width(Length::Fill)
            .padding([14, 14])
            .style(field_row_button(mode))
            .on_press(copy_otp_msg);

            content = content.push(
                container(
                    row![
                        hotp_copy_area,
                        container(
                            button(text("Next Counter").size(12).font(FONT_MEDIUM))
                                .padding([8, 12])
                                .style(secondary_button(mode))
                                .on_press(Message::IncrementHotp(item.id.clone())),
                        )
                        .padding(Padding {
                            top: 0.0,
                            right: 12.0,
                            bottom: 0.0,
                            left: 4.0,
                        }),
                    ]
                    .spacing(4)
                    .align_y(Alignment::Center)
                    .width(Length::Fill),
                )
                .width(Length::Fill)
                .style(card_container(mode)),
            );
        }
    }

    // Notes Card
    if !item.notes.trim().is_empty() {
        content = content.push(
            container(
                column![
                    section_heading(mode, "Notes"),
                    text(&item.notes).size(13).color(p.ink_primary()),
                ]
                .spacing(8),
            )
            .width(Length::Fill)
            .padding([14, 16])
            .style(card_container(mode)),
        );
    }

    // Tags
    if !item.tags.is_empty() {
        let mut tag_row = row![section_heading(mode, "Tags")]
            .spacing(8)
            .align_y(Alignment::Center);
        for t in &item.tags {
            tag_row = tag_row.push(
                container(text(t).size(11).font(FONT_MEDIUM).color(p.ink_secondary()))
                    .padding([3, 9])
                    .style(badge_container(
                        p.surface(),
                        p.ink_secondary(),
                        p.border_subtle(),
                    )),
            );
        }
        content = content.push(tag_row);
    }

    // Recovery Codes Card (2-column monospace grid with click-to-toggle Used)
    content = content.push(backup_codes_card(app, item));

    // Encrypted Attachments Card
    content = content.push(attachments_card(app, item));

    container(
        scrollable(content.padding(Padding {
            top: 0.0,
            right: 14.0,
            bottom: 16.0,
            left: 0.0,
        }))
        .height(Length::Fill)
        .style(scrollable_style(mode)),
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

fn grouped_item_fields_card<'a>(
    app: &'a WssVaultApp,
    item: &'a VaultItemView,
) -> Element<'a, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let mut rows: Vec<Element<'a, Message>> = Vec::new();

    match &item.data {
        ItemData::Login(l) => {
            if !l.username.is_empty() {
                rows.push(copyable_field_row(
                    mode,
                    "Username",
                    &l.username,
                    None,
                    true,
                    false,
                ));
            }
            if !l.email.is_empty() {
                rows.push(copyable_field_row(
                    mode,
                    "Email",
                    &l.email,
                    None,
                    true,
                    false,
                ));
            }
            if !l.password.is_empty() {
                rows.push(copyable_field_row(
                    mode,
                    "Password",
                    &l.password,
                    Some("password"),
                    app.revealed_fields.contains("password"),
                    true,
                ));
            }
            let non_empty_urls: Vec<&str> = l
                .urls
                .iter()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect();
            let multi_urls = non_empty_urls.len() > 1;
            for (idx, u) in non_empty_urls.into_iter().enumerate() {
                let label = if multi_urls {
                    format!("Website {}", idx + 1)
                } else {
                    "Website".to_string()
                };
                rows.push(copyable_field_row(mode, label, u, None, true, false));
            }
        }
        ItemData::Authenticator(a) => {
            if !a.otp.issuer.is_empty() {
                rows.push(copyable_field_row(
                    mode,
                    "Issuer",
                    &a.otp.issuer,
                    None,
                    true,
                    false,
                ));
            }
            if !a.otp.account_name.is_empty() {
                rows.push(copyable_field_row(
                    mode,
                    "Account",
                    &a.otp.account_name,
                    None,
                    true,
                    false,
                ));
            }
            rows.push(copyable_field_row(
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
                    let rev = key.map(|k| app.revealed_fields.contains(k)).unwrap_or(true);
                    rows.push(copyable_field_row(mode, label, val, key, rev, mono));
                }
            }
        }
        ItemData::SecureNote(s) => {
            if !s.document_type.is_empty() {
                rows.push(copyable_field_row(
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
                    let key = if cf.sensitive {
                        Some(cf.id.as_str())
                    } else {
                        None
                    };
                    let rev = key.map(|k| app.revealed_fields.contains(k)).unwrap_or(true);
                    rows.push(copyable_field_row(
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

    let mut group_col = column![].width(Length::Fill);
    if rows.is_empty() {
        group_col = group_col.push(
            container(
                text("No credential fields saved yet. Click Edit to add fields.")
                    .size(12)
                    .color(p.ink_muted()),
            )
            .padding([14, 15]),
        );
    } else {
        let total = rows.len();
        for (idx, field_row) in rows.into_iter().enumerate() {
            group_col = group_col.push(field_row);
            if idx + 1 < total {
                group_col = group_col.push(horizontal_rule(1).style(hairline_rule(mode)));
            }
        }
    }

    container(group_col)
        .width(Length::Fill)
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
            text("Recovery Codes")
                .size(12.5)
                .font(FONT_MEDIUM)
                .color(p.ink_primary()),
            Space::with_width(Length::Fill),
            text(format!("{unused_count} / {total} unused · click to toggle"))
                .size(11)
                .font(FONT_MONO)
                .color(p.ink_muted()),
            button(
                text(if app.show_backup_import {
                    "Cancel"
                } else {
                    "+ Import"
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
    .spacing(11)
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
        // Draft v2 2-column monospace grid of click-to-toggle pills
        let mut grid = column![].spacing(7).width(Length::Fill);
        for chunk in item.backup_codes.chunks(2) {
            let mut r = row![].spacing(7).width(Length::Fill);
            for bc in chunk {
                let item_id = item.id.clone();
                let code_id = bc.id.clone();
                let code_val = bc.code.clone();

                let pill_row = row![
                    button(
                        row![
                            text(&bc.code)
                                .size(12)
                                .font(FONT_MONO)
                                .color(if bc.used {
                                    p.ink_muted()
                                } else {
                                    p.ink_primary()
                                })
                                .width(Length::Fill),
                            text(if bc.used { "Used" } else { "Unused" })
                                .size(10)
                                .font(FONT_MEDIUM)
                                .color(if bc.used {
                                    p.ink_muted()
                                } else {
                                    p.status_ok()
                                }),
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                    )
                    .width(Length::Fill)
                    .padding([7, 10])
                    .style(code_pill_button(mode, bc.used))
                    .on_press(Message::ToggleBackupCodeUsed(item_id, code_id)),
                    button(ui_icon(UiIcon::Copy, 12.0, p.ink_secondary()))
                        .padding([7, 8])
                        .style(secondary_button(mode))
                        .on_press(Message::CopySecret {
                            label: "Recovery Code".to_string(),
                            value: code_val,
                        }),
                    button(ui_icon(UiIcon::Close, 11.0, p.ink_muted()))
                        .padding([7, 6])
                        .style(ghost_button(mode))
                        .on_press(Message::DeleteBackupCode(item.id.clone(), bc.id.clone())),
                ]
                .spacing(4)
                .align_y(Alignment::Center)
                .width(Length::Fill);

                r = r.push(pill_row);
            }
            if chunk.len() == 1 {
                r = r.push(Space::with_width(Length::Fill));
            }
            grid = grid.push(r);
        }
        col = col.push(grid);
    }

    container(col)
        .width(Length::Fill)
        .padding([14, 16])
        .style(card_container(mode))
        .into()
}

fn attachments_card<'a>(app: &'a WssVaultApp, item: &'a VaultItemView) -> Element<'a, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();

    let mut col = column![
        row![
            text("Encrypted Attachments")
                .size(12.5)
                .font(FONT_MEDIUM)
                .color(p.ink_primary()),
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
                    ui_icon(UiIcon::Doc, 15.0, p.ink_secondary()),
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
                        .on_press(Message::ExportAttachment(
                            att.id.clone(),
                            att.filename.clone(),
                        )),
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
        .padding([14, 16])
        .style(card_container(mode))
        .into()
}

fn quick_start_view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();

    let header = column![
        brand_svg(36.0),
        text("Your vault is ready")
            .size(18)
            .font(FONT_SEMIBOLD)
            .color(p.ink_primary()),
        text("Everything stays encrypted locally on this device. Start wherever is easiest.")
            .size(12.5)
            .color(p.ink_secondary())
            .align_x(Alignment::Center),
    ]
    .spacing(8)
    .align_x(Alignment::Center)
    .width(Length::Fill);

    let card_import = quick_start_card(
        mode,
        UiIcon::Import,
        "Import existing passwords",
        "Bring in logins & 2FA from Proton Pass, Google Chrome, Bitwarden, 1Password, or KeePass.",
        button(text("Import").size(12).font(FONT_SEMIBOLD))
            .padding([7, 14])
            .style(primary_button(mode))
            .on_press(Message::OpenUniversalImportModal)
            .into(),
    );

    let card_add = quick_start_card(
        mode,
        UiIcon::Key,
        "Add your first item",
        "Save a login, bank card, or scan a 2FA QR code.",
        row![
            button(text("Scan 2FA QR").size(12).font(FONT_MEDIUM))
                .padding([7, 10])
                .style(ghost_button(mode))
                .on_press(Message::CaptureScreenQr),
            button(text("+ New Item").size(12).font(FONT_MEDIUM))
                .padding([7, 12])
                .style(secondary_button(mode))
                .on_press(Message::OpenNewItem(ItemType::Login)),
        ]
        .spacing(6)
        .align_y(Alignment::Center)
        .into(),
    );

    let card_sync = quick_start_card(
        mode,
        UiIcon::Sync,
        "Set up Sync",
        "Connect as many cloud providers and offline USB/folder mirrors as you want.",
        button(text("Set Up Sync").size(12).font(FONT_MEDIUM))
            .padding([7, 12])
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
    mode: ThemeMode,
    icon: UiIcon,
    title: &'a str,
    description: &'a str,
    action: Element<'a, Message>,
) -> Element<'a, Message> {
    let p = mode.palette();
    container(
        row![
            container(ui_icon(icon, 16.0, p.ink_primary()))
                .width(Length::Fixed(36.0))
                .height(Length::Fixed(36.0))
                .align_x(Alignment::Center)
                .align_y(Alignment::Center)
                .style(elevated_card_container(mode)),
            column![
                text(title)
                    .size(14)
                    .font(FONT_SEMIBOLD)
                    .color(p.ink_primary()),
                text(description).size(12).color(p.ink_secondary()),
            ]
            .spacing(3)
            .width(Length::Fill),
            action,
        ]
        .spacing(14)
        .align_y(Alignment::Center)
        .width(Length::Fill),
    )
    .width(Length::Fill)
    .padding([16, 18])
    .style(card_container(mode))
    .into()
}
