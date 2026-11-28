use iced::widget::{
    Space, button, column, container, horizontal_rule, row, scrollable, text, text_input,
};
use iced::{Alignment, Element, Length, Padding};

use wss_vault_core::vault::import::{DuplicatePolicy, ImportFormat};

use crate::app::{ImportInputMode, ImportSourceTile, ImportStep, Message, WssVaultApp};
use crate::icons::{BrandMark, UiIcon, brand_tile, ui_icon, vault_icon};
use crate::theme::{
    FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, ThemeMode, badge_container, canvas_container,
    card_container, chip_button, elevated_card_container, ghost_button, hairline_rule,
    primary_button, scrollable_style, secondary_button, source_tile_button,
    success_banner_container, text_input_style, warning_banner_container, with_alpha,
};
use crate::views::{
    SECRET_INPUT_LINE_HEIGHT, banner_icon_badge, clipped_input, error_banner, field_label,
    pluralize, redraw_guarded, section_heading,
};

struct BrandTileMeta {
    tile: ImportSourceTile,
    mark: BrandMark,
    name: &'static str,
    exts: &'static str,
}

const IMPORT_BRAND_GRID: &[BrandTileMeta] = &[
    BrandTileMeta {
        tile: ImportSourceTile::ProtonPass,
        mark: BrandMark::ProtonPass,
        name: "Proton Pass",
        exts: "JSON · ZIP · CSV",
    },
    BrandTileMeta {
        tile: ImportSourceTile::GoogleChrome,
        mark: BrandMark::GoogleChrome,
        name: "Google / Chrome",
        exts: "CSV",
    },
    BrandTileMeta {
        tile: ImportSourceTile::Bitwarden,
        mark: BrandMark::Bitwarden,
        name: "Bitwarden",
        exts: "JSON · CSV",
    },
    BrandTileMeta {
        tile: ImportSourceTile::OnePassword,
        mark: BrandMark::OnePassword,
        name: "1Password",
        exts: ".1pux · CSV",
    },
    BrandTileMeta {
        tile: ImportSourceTile::KeePassXc,
        mark: BrandMark::KeePassXc,
        name: "KeePassXC",
        exts: ".kdbx · CSV",
    },
    BrandTileMeta {
        tile: ImportSourceTile::ApplePasswords,
        mark: BrandMark::ApplePasswords,
        name: "Apple Passwords",
        exts: "CSV + OTPAuth",
    },
    BrandTileMeta {
        tile: ImportSourceTile::Firefox,
        mark: BrandMark::Firefox,
        name: "Firefox",
        exts: "CSV",
    },
    BrandTileMeta {
        tile: ImportSourceTile::TwoFaApps,
        mark: BrandMark::TwoFaApps,
        name: "2FA Apps",
        exts: "Aegis · 2FAS · Ente",
    },
    BrandTileMeta {
        tile: ImportSourceTile::LastPassOther,
        mark: BrandMark::LastPassOther,
        name: "LastPass / Other",
        exts: "Auto-detect CSV",
    },
];

pub fn view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let state = &app.import_modal;

    let header = row![
        column![
            text("Universal Import")
                .size(18)
                .font(FONT_SEMIBOLD)
                .color(p.ink_primary()),
            text("Pick your previous manager or drop any export file — 100% offline, previewed before saving.")
                .size(12.5)
                .color(p.ink_secondary()),
        ]
        .spacing(4)
        .width(Length::Fill),
        row![
            step_pill(
                mode,
                "1. Source",
                state.step == ImportStep::PickSource,
                state.step != ImportStep::PickSource,
            ),
            step_pill(
                mode,
                "2. Preview",
                state.step == ImportStep::Preview,
                state.step == ImportStep::Done,
            ),
            step_pill(mode, "3. Done", state.step == ImportStep::Done, false),
        ]
        .spacing(6),
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    let body: Element<'_, Message> = match state.step {
        ImportStep::PickSource => view_step_pick(app, mode),
        ImportStep::Preview => view_step_preview(app, mode),
        ImportStep::Done => view_step_done(app, mode),
    };

    let page = column![header, body]
        .spacing(18)
        .max_width(840)
        .width(Length::Fill);

    let centered = container(page).width(Length::Fill).align_x(Alignment::Center);

    container(
        scrollable(centered.padding(Padding {
            top: 20.0,
            right: 32.0,
            bottom: 26.0,
            left: 26.0,
        }))
        .height(Length::Fill)
        .style(scrollable_style(mode)),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .style(canvas_container(mode))
    .into()
}

fn step_pill<'a>(
    mode: ThemeMode,
    label: &'a str,
    active: bool,
    completed: bool,
) -> Element<'a, Message> {
    let p = mode.palette();
    let (bg, fg, border) = if active {
        (p.accent_tint(), p.ink_primary(), p.accent_highlight())
    } else if completed {
        (
            p.status_ok_tint(),
            p.status_ok(),
            with_alpha(p.status_ok(), 0.4),
        )
    } else {
        (p.surface(), p.ink_muted(), p.border_subtle())
    };
    container(
        text(label)
            .size(11)
            .font(if active { FONT_SEMIBOLD } else { FONT_MEDIUM })
            .color(fg),
    )
    .padding([4, 10])
    .style(badge_container(bg, fg, border))
    .into()
}

fn view_step_pick(app: &WssVaultApp, mode: ThemeMode) -> Element<'_, Message> {
    let p = mode.palette();
    let state = &app.import_modal;

    // 3x3 Brand Icon Tile Grid (brand-colored tiles with custom vector brand marks!)
    let mut source_grid = column![].spacing(9).width(Length::Fill);
    for chunk in IMPORT_BRAND_GRID.chunks(3) {
        let mut r = row![].spacing(9).width(Length::Fill);
        for meta in chunk {
            let selected = state.selected_source_tile == Some(meta.tile);
            r = r.push(
                button(
                    row![
                        brand_tile(meta.mark, mode, 32.0),
                        column![
                            text(meta.name)
                                .size(12.5)
                                .font(FONT_MEDIUM)
                                .color(p.ink_primary()),
                            text(meta.exts).size(10.5).color(p.ink_muted()),
                        ]
                        .spacing(2)
                        .width(Length::Fill),
                    ]
                    .spacing(11)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([11, 12])
                .style(source_tile_button(mode, selected))
                .on_press(Message::UniversalImportSourceTileSelected(meta.tile)),
            );
        }
        source_grid = source_grid.push(r);
    }

    let mode_tabs = row![
        button(text("Import from File").size(12).font(FONT_MEDIUM))
            .padding([6, 12])
            .style(chip_button(mode, state.input_mode == ImportInputMode::File))
            .on_press(Message::UniversalImportInputModeChanged(
                ImportInputMode::File
            )),
        button(text("Paste CSV / JSON / otpauth://").size(12).font(FONT_MEDIUM))
            .padding([6, 12])
            .style(chip_button(
                mode,
                state.input_mode == ImportInputMode::Paste
            ))
            .on_press(Message::UniversalImportInputModeChanged(
                ImportInputMode::Paste
            )),
        Space::with_width(Length::Fill),
        button(
            text(if state.show_format_picker {
                "Hide Format Override"
            } else if let Some(fmt) = state.format_override {
                fmt.short_label()
            } else {
                "Auto-detect Format"
            })
            .size(11.5)
            .font(FONT_MEDIUM),
        )
        .padding([5, 10])
        .style(ghost_button(mode))
        .on_press(Message::UniversalImportToggleFormatPicker),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let looks_like_kdbx = state.needs_passphrase
        || state.format_override == Some(ImportFormat::KeePassKdbx)
        || state.file_path.trim().to_ascii_lowercase().ends_with(".kdbx");

    let input_card = match state.input_mode {
        ImportInputMode::File => {
            let mut col = column![
                row![
                    clipped_input(
                        mode,
                        text_input(
                            "Choose an export file (.csv, .json, .zip, .1pux, .kdbx, .2fas, .txt)…",
                            &state.file_path,
                        )
                        .font(FONT_MONO)
                        .size(12)
                        .padding([9, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::UniversalImportFilePathChanged)
                        .on_submit(Message::UniversalImportRunPreview)
                        .width(Length::Fill),
                    ),
                    button(text("Choose File…").size(12).font(FONT_MEDIUM))
                        .padding([7, 12])
                        .style(secondary_button(mode))
                        .on_press(Message::UniversalImportPickFile),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(10);

            if looks_like_kdbx {
                col = col.push(
                    column![
                        field_label(mode, "KeePass .kdbx Passphrase (Required to Decrypt)"),
                        redraw_guarded(
                            clipped_input(
                                mode,
                                text_input(
                                    "Enter KeePass database passphrase…",
                                    state.kdbx_passphrase.as_str()
                                )
                                .secure(true)
                                .size(12)
                                .line_height(SECRET_INPUT_LINE_HEIGHT)
                                .padding([9, 10])
                                .style(text_input_style(mode))
                                .on_input(Message::UniversalImportPassphraseChanged)
                                .on_submit(Message::UniversalImportRunPreview),
                            ),
                            true,
                            state.kdbx_passphrase.as_str(),
                        ),
                    ]
                    .spacing(4),
                );
            }

            let cta_label = if state.busy {
                "Analyzing…"
            } else if looks_like_kdbx {
                "Unlock & Preview"
            } else {
                "Preview Import"
            };

            col = col.push(horizontal_rule(1).style(hairline_rule(mode)));
            col = col.push(
                row![
                    text("Temporary plaintext buffers are zeroized immediately after import")
                        .size(11.5)
                        .color(p.ink_muted())
                        .width(Length::Fill),
                    button(text(cta_label).size(12).font(FONT_SEMIBOLD))
                        .padding([7, 14])
                        .style(primary_button(mode))
                        .on_press(Message::UniversalImportRunPreview),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            );

            container(col)
                .width(Length::Fill)
                .padding([16, 18])
                .style(card_container(mode))
        }
        ImportInputMode::Paste => container(
            column![
                text("Paste CSV rows, JSON export, or otpauth:// lines directly (never written to disk).")
                    .size(11.5)
                    .color(p.ink_secondary()),
                clipped_input(
                    mode,
                    text_input(
                        "Paste CSV header + rows, JSON, or otpauth:// URI…",
                        &state.paste_content,
                    )
                    .font(FONT_MONO)
                    .size(12)
                    .padding([10, 10])
                    .style(text_input_style(mode))
                    .on_input(Message::UniversalImportPasteChanged)
                    .on_submit(Message::UniversalImportRunPreview),
                ),
                horizontal_rule(1).style(hairline_rule(mode)),
                row![
                    text("Temporary plaintext buffers are zeroized immediately after import")
                        .size(11.5)
                        .color(p.ink_muted())
                        .width(Length::Fill),
                    button(text("Preview Import").size(12).font(FONT_SEMIBOLD))
                        .padding([7, 14])
                        .style(primary_button(mode))
                        .on_press(Message::UniversalImportRunPreview),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            ]
            .spacing(10),
        )
        .width(Length::Fill)
        .padding([16, 18])
        .style(card_container(mode)),
    };

    let mut content = column![source_grid, mode_tabs, input_card]
        .spacing(14)
        .width(Length::Fill);

    if state.show_format_picker {
        let mut grid = column![
            button(text("Auto-detect (Recommended)").size(11).font(FONT_MEDIUM))
                .padding([5, 10])
                .style(chip_button(mode, state.format_override.is_none()))
                .on_press(Message::UniversalImportFormatOverride(None)),
        ]
        .spacing(6);

        for chunk in ImportFormat::all_formats().chunks(4) {
            let mut r = row![].spacing(6);
            for &fmt in chunk {
                let selected = state.format_override == Some(fmt);
                r = r.push(
                    button(text(fmt.short_label()).size(11).font(FONT_MEDIUM))
                        .padding([5, 8])
                        .style(chip_button(mode, selected))
                        .on_press(Message::UniversalImportFormatOverride(Some(fmt))),
                );
            }
            grid = grid.push(r);
        }

        content = content.push(
            container(grid)
                .width(Length::Fill)
                .padding(12)
                .style(elevated_card_container(mode)),
        );
    }

    if let Some(ref err) = state.error {
        content = content.push(error_banner(mode, err.clone()));
    }

    content.into()
}

fn view_step_preview(app: &WssVaultApp, mode: ThemeMode) -> Element<'_, Message> {
    let p = mode.palette();
    let state = &app.import_modal;
    let Some(ref preview) = state.preview else {
        return text("No preview loaded.").size(12).color(p.ink_muted()).into();
    };

    let format_row = row![
        container(
            text(format!("Detected: {}", preview.format.display_name()))
                .size(12)
                .font(FONT_SEMIBOLD)
                .color(p.ink_primary()),
        )
        .padding([5, 12])
        .style(badge_container(
            p.accent_tint(),
            p.ink_primary(),
            p.accent_highlight(),
        )),
        Space::with_width(Length::Fill),
        if preview.duplicate_count > 0 {
            Element::from(
                container(
                    text(format!(
                        "{} already in vault",
                        pluralize(preview.duplicate_count, "duplicate", "duplicates")
                    ))
                    .size(11)
                    .font(FONT_MEDIUM)
                    .color(p.status_warn()),
                )
                .padding([4, 10])
                .style(badge_container(
                    p.status_warn_tint(),
                    p.status_warn(),
                    with_alpha(p.status_warn(), 0.4),
                )),
            )
        } else {
            Element::from(
                container(
                    text("No duplicates detected")
                        .size(11)
                        .font(FONT_MEDIUM)
                        .color(p.status_ok()),
                )
                .padding([4, 10])
                .style(badge_container(
                    p.status_ok_tint(),
                    p.status_ok(),
                    with_alpha(p.status_ok(), 0.4),
                )),
            )
        },
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    // Draft v2 4-column Dry-Run Preview KPI boxes
    let kpi_row = row![
        kpi_box(mode, "Logins", preview.login_count),
        kpi_box(mode, "2FA Codes", preview.authenticator_count),
        kpi_box(mode, "Bank & Cards", preview.bank_card_count),
        kpi_box(
            mode,
            if state.duplicate_policy == DuplicatePolicy::Skip {
                "Duplicates skipped"
            } else {
                "Duplicates matched"
            },
            preview.duplicate_count,
        ),
    ]
    .spacing(10)
    .width(Length::Fill);

    // Vault Mapping Card
    let mut vault_col = column![
        section_heading(mode, "Vault Mapping"),
        row![
            button(text("Preserve source vaults").size(12).font(FONT_MEDIUM))
                .padding([6, 12])
                .style(chip_button(mode, state.vault_mapping_preserve))
                .on_press(Message::UniversalImportVaultMappingMode(true)),
            button(text("Import into single vault").size(12).font(FONT_MEDIUM))
                .padding([6, 12])
                .style(chip_button(mode, !state.vault_mapping_preserve))
                .on_press(Message::UniversalImportVaultMappingMode(false)),
        ]
        .spacing(8),
    ]
    .spacing(8);

    if state.vault_mapping_preserve {
        let info = if preview.source_vaults.is_empty() {
            "No source folders found — items will be placed into your default vault.".to_string()
        } else {
            format!(
                "Source vaults: {} (matching names reused, missing vaults created automatically).",
                preview.source_vaults.join(", ")
            )
        };
        vault_col = vault_col.push(text(info).size(11.5).color(p.ink_secondary()));
    } else {
        let mut vault_chips = row![].spacing(6);
        for v in &app.snapshot.vaults {
            let active = state.target_vault_id == v.id;
            let tint = if active {
                p.ink_primary()
            } else {
                p.ink_secondary()
            };
            vault_chips = vault_chips.push(
                button(
                    row![
                        vault_icon(&v.icon, 12.0, tint),
                        text(&v.name).size(11.5).font(FONT_MEDIUM),
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center),
                )
                .padding([5, 10])
                .style(chip_button(mode, active))
                .on_press(Message::UniversalImportTargetVaultChanged(v.id.clone())),
            );
        }
        vault_col = vault_col.push(vault_chips);
    }

    // Duplicate Policy
    let dup_col = column![
        section_heading(mode, "Duplicate Policy"),
        row![
            button(text("Skip duplicates").size(12).font(FONT_MEDIUM))
                .padding([6, 12])
                .style(chip_button(
                    mode,
                    state.duplicate_policy == DuplicatePolicy::Skip
                ))
                .on_press(Message::UniversalImportDuplicatePolicy(
                    DuplicatePolicy::Skip
                )),
            button(text("Update existing").size(12).font(FONT_MEDIUM))
                .padding([6, 12])
                .style(chip_button(
                    mode,
                    state.duplicate_policy == DuplicatePolicy::Update
                ))
                .on_press(Message::UniversalImportDuplicatePolicy(
                    DuplicatePolicy::Update
                )),
            button(text("Import all (Keep both)").size(12).font(FONT_MEDIUM))
                .padding([6, 12])
                .style(chip_button(
                    mode,
                    state.duplicate_policy == DuplicatePolicy::KeepBoth
                ))
                .on_press(Message::UniversalImportDuplicatePolicy(
                    DuplicatePolicy::KeepBoth
                )),
        ]
        .spacing(8),
    ]
    .spacing(8);

    let preview_total = preview.total_items();
    let effective_count = match state.duplicate_policy {
        DuplicatePolicy::Skip => preview_total.saturating_sub(preview.duplicate_count),
        DuplicatePolicy::Update | DuplicatePolicy::KeepBoth => preview_total,
    };
    let cta_label = format!("Import {}", pluralize(effective_count, "Item", "Items"));

    let mut preview_card_col = column![format_row, kpi_row]
        .spacing(14)
        .width(Length::Fill);

    if preview.secure_note_count > 0 {
        preview_card_col = preview_card_col.push(
            text(format!(
                "+ {} included",
                pluralize(preview.secure_note_count, "Secure Note", "Secure Notes")
            ))
            .size(11.5)
            .color(p.ink_secondary()),
        );
    }

    preview_card_col = preview_card_col
        .push(horizontal_rule(1).style(hairline_rule(mode)))
        .push(vault_col)
        .push(horizontal_rule(1).style(hairline_rule(mode)))
        .push(dup_col)
        .push(horizontal_rule(1).style(hairline_rule(mode)))
        .push(
            row![
                button(
                    row![
                        ui_icon(UiIcon::Back, 12.0, p.ink_primary()),
                        text("Back").size(12).font(FONT_MEDIUM),
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center),
                )
                .padding([8, 14])
                .style(secondary_button(mode))
                .on_press(Message::UniversalImportBackToPick),
                text("Temporary plaintext buffers are zeroized immediately after import")
                    .size(11.5)
                    .color(p.ink_muted())
                    .width(Length::Fill),
                button(text(cta_label).size(12).font(FONT_SEMIBOLD))
                    .padding([7, 15])
                    .style(primary_button(mode))
                    .on_press(Message::UniversalImportApply),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
        );

    let mut content = column![
        container(preview_card_col)
            .width(Length::Fill)
            .padding([16, 18])
            .style(card_container(mode)),
    ]
    .spacing(12)
    .width(Length::Fill);

    if !preview.warnings.is_empty() {
        let mut warn_col = column![
            text(pluralize(
                preview.warnings.len(),
                "Non-Fatal Warning",
                "Non-Fatal Warnings",
            ))
            .size(13)
            .font(FONT_SEMIBOLD)
            .color(p.ink_primary()),
        ]
        .spacing(4)
        .width(Length::Fill);

        for w in preview.warnings.iter().take(6) {
            warn_col = warn_col.push(text(format!("• {w}")).size(11.5).color(p.ink_secondary()));
        }
        if preview.warnings.len() > 6 {
            let extra = preview.warnings.len() - 6;
            warn_col = warn_col.push(
                text(format!(
                    "…and {} more {}",
                    extra,
                    if extra == 1 { "warning" } else { "warnings" }
                ))
                .size(11)
                .color(p.ink_muted()),
            );
        }

        content = content.push(
            container(
                row![
                    banner_icon_badge(
                        UiIcon::Warn,
                        13.0,
                        28.0,
                        p.status_warn_tint(),
                        p.status_warn(),
                        with_alpha(p.status_warn(), 0.35),
                    ),
                    warn_col,
                ]
                .spacing(12)
                .align_y(Alignment::Start),
            )
            .width(Length::Fill)
            .padding([14, 16])
            .style(warning_banner_container(mode)),
        );
    }

    if let Some(ref err) = state.error {
        content = content.push(error_banner(mode, err.clone()));
    }

    content.into()
}

fn view_step_done(app: &WssVaultApp, mode: ThemeMode) -> Element<'_, Message> {
    let p = mode.palette();
    let state = &app.import_modal;

    let Some(ref rep) = state.report else {
        return text("Import complete.").size(13).color(p.ink_primary()).into();
    };

    let mut headline_parts = Vec::new();
    if rep.imported_count > 0 {
        headline_parts.push(format!(
            "Imported {}",
            pluralize(rep.imported_count, "item", "items")
        ));
    }
    if rep.updated_count > 0 {
        headline_parts.push(format!("updated {}", rep.updated_count));
    }
    if headline_parts.is_empty() {
        headline_parts.push("No new items imported".to_string());
    }
    let vault_phrase = if rep.total_vaults_touched > 0 {
        format!(
            " across {}",
            pluralize(rep.total_vaults_touched, "vault", "vaults")
        )
    } else {
        String::new()
    };
    let headline = format!("{}{}", headline_parts.join(", "), vault_phrase);

    let mut detail_parts = Vec::new();
    if rep.vaults_created > 0 {
        detail_parts.push(format!(
            "{} created",
            pluralize(rep.vaults_created, "new vault", "new vaults")
        ));
    }
    if rep.skipped_duplicates > 0 {
        detail_parts.push(format!(
            "{} skipped",
            pluralize(rep.skipped_duplicates, "duplicate", "duplicates")
        ));
    }
    detail_parts.push("Encrypted & saved atomically to disk".to_string());

    let summary_card = container(
        row![
            banner_icon_badge(
                UiIcon::Check,
                15.0,
                32.0,
                p.status_ok_tint(),
                p.status_ok(),
                with_alpha(p.status_ok(), 0.35),
            ),
            column![
                text(headline)
                    .size(14)
                    .font(FONT_SEMIBOLD)
                    .color(p.ink_primary()),
                text(detail_parts.join(" · "))
                    .size(12)
                    .color(p.ink_secondary()),
            ]
            .spacing(4)
            .width(Length::Fill),
        ]
        .spacing(14)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([16, 18])
    .style(success_banner_container(mode));

    let is_encrypted_source = rep.format == Some(ImportFormat::KeePassKdbx);
    let hygiene_title = if is_encrypted_source {
        "Security Hygiene Check"
    } else {
        "Security Reminder: Delete Plaintext Export File"
    };
    let hygiene_body = if is_encrypted_source {
        "Your KeePass .kdbx items are now encrypted inside WSS Vault. Temporary decrypted buffers have been zeroized from memory."
    } else {
        "Your passwords and 2FA secrets are now encrypted with Argon2id + XChaCha20-Poly1305 inside WSS Vault. Permanently delete any plaintext export file from your Downloads folder and Trash."
    };

    let hygiene_banner = container(
        row![
            banner_icon_badge(
                UiIcon::Warn,
                15.0,
                32.0,
                p.status_warn_tint(),
                p.status_warn(),
                with_alpha(p.status_warn(), 0.35),
            ),
            column![
                text(hygiene_title)
                    .size(14)
                    .font(FONT_SEMIBOLD)
                    .color(p.ink_primary()),
                text(hygiene_body).size(12).color(p.ink_secondary()),
            ]
            .spacing(4)
            .width(Length::Fill),
        ]
        .spacing(14)
        .align_y(Alignment::Start),
    )
    .width(Length::Fill)
    .padding([16, 18])
    .style(warning_banner_container(mode));

    let footer = row![
        button(text("Import Another File").size(12).font(FONT_MEDIUM))
            .padding([8, 14])
            .style(secondary_button(mode))
            .on_press(Message::UniversalImportBackToPick),
        Space::with_width(Length::Fill),
        button(text("Back to Vault").size(12).font(FONT_SEMIBOLD))
            .padding([9, 18])
            .style(primary_button(mode))
            .on_press(Message::CloseModal),
    ]
    .align_y(Alignment::Center);

    column![summary_card, hygiene_banner, footer]
        .spacing(14)
        .width(Length::Fill)
        .into()
}

fn kpi_box<'a>(mode: ThemeMode, label: &'a str, count: usize) -> Element<'a, Message> {
    let p = mode.palette();
    container(
        column![
            text(count.to_string())
                .size(20)
                .font(FONT_MONO)
                .color(p.ink_primary()),
            text(label).size(11).color(p.ink_muted()),
        ]
        .spacing(3),
    )
    .width(Length::Fill)
    .padding([10, 12])
    .style(elevated_card_container(mode))
    .into()
}
