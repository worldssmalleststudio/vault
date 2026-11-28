use iced::widget::{
    Space, button, column, container, horizontal_rule, row, scrollable, text, text_input,
};
use iced::{Alignment, Element, Length};

use wss_vault_core::vault::import::{DuplicatePolicy, ImportFormat};

use crate::app::{ImportInputMode, ImportStep, Message, WssVaultApp};
use crate::theme::{
    FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, ThemeMode, badge_container, chip_button,
    elevated_card_container, ghost_button, hairline_rule, modal_card_container, primary_button,
    scrollable_style, secondary_button, text_input_style, with_alpha,
};
use crate::views::{
    SECRET_INPUT_LINE_HEIGHT, clipped_input, error_banner, field_label, redraw_guarded,
    section_heading,
};

const SUPPORTED_PROVIDERS: &[&str] = &[
    "Google / Chrome",
    "Proton Pass",
    "Bitwarden",
    "1Password",
    "KeePass .kdbx",
    "Apple",
    "Firefox",
    "LastPass",
    "Dashlane",
    "NordPass",
    "Aegis",
    "2FAS",
    "Ente / otpauth",
];

pub fn view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let state = &app.import_modal;

    let header = row![
        column![
            text("Universal Importer")
                .size(18)
                .font(FONT_SEMIBOLD)
                .color(p.ink_primary()),
            text("100% offline migration from Google, Proton Pass, Bitwarden, 1Password, KeePass, 2FA apps & more")
                .size(11)
                .color(p.ink_secondary()),
        ]
        .spacing(2)
        .width(Length::Fill),
        button(text("×").size(16))
            .padding([4, 10])
            .style(ghost_button(mode))
            .on_press(Message::CloseModal),
    ]
    .align_y(Alignment::Center);

    let step_bar = row![
        step_pill(mode, "1. Select Source", state.step == ImportStep::PickSource, state.step != ImportStep::PickSource),
        step_pill(mode, "2. Preview & Options", state.step == ImportStep::Preview, state.step == ImportStep::Done),
        step_pill(mode, "3. Complete", state.step == ImportStep::Done, false),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let body: Element<'_, Message> = match state.step {
        ImportStep::PickSource => view_step_pick(app, mode),
        ImportStep::Preview => view_step_preview(app, mode),
        ImportStep::Done => view_step_done(app, mode),
    };

    let footer = view_footer(app, mode);

    container(
        column![
            header,
            step_bar,
            horizontal_rule(1).style(hairline_rule(mode)),
            scrollable(body)
                .height(Length::Fill)
                .style(scrollable_style(mode)),
            horizontal_rule(1).style(hairline_rule(mode)),
            footer,
        ]
        .spacing(12)
        .width(Length::Fill)
        .height(Length::Fill),
    )
    .max_width(700)
    .max_height(680)
    .width(Length::Fill)
    .height(Length::Fill)
    .padding(20)
    .style(modal_card_container(mode))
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
        (p.status_ok_tint(), p.status_ok(), with_alpha(p.status_ok(), 0.4))
    } else {
        (p.elevated(), p.ink_muted(), p.border_subtle())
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

    let mode_tabs = row![
        button(text("Import from File").size(12).font(FONT_MEDIUM))
            .padding([6, 12])
            .style(chip_button(mode, state.input_mode == ImportInputMode::File))
            .on_press(Message::UniversalImportInputModeChanged(ImportInputMode::File)),
        button(text("Paste CSV / JSON / otpauth://").size(12).font(FONT_MEDIUM))
            .padding([6, 12])
            .style(chip_button(mode, state.input_mode == ImportInputMode::Paste))
            .on_press(Message::UniversalImportInputModeChanged(ImportInputMode::Paste)),
    ]
    .spacing(8);

    let looks_like_kdbx = state.needs_passphrase
        || state.format_override == Some(ImportFormat::KeePassKdbx)
        || state.file_path.trim().to_ascii_lowercase().ends_with(".kdbx");

    let input_card = match state.input_mode {
        ImportInputMode::File => {
            let mut col = column![
                section_heading(mode, "SOURCE EXPORT FILE"),
                row![
                    clipped_input(
                        mode,
                        text_input(
                            "/path/to/export.csv, .json, .zip, .1pux, .kdbx, .2fas, .txt",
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
                    button(text("Browse File").size(12).font(FONT_MEDIUM))
                        .padding([9, 14])
                        .style(secondary_button(mode))
                        .on_press(Message::UniversalImportPickFile),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(8);

            if looks_like_kdbx {
                col = col.push(
                    column![
                        field_label(mode, "KEEPASS .KDBX PASSPHRASE (REQUIRED TO DECRYPT)"),
                        redraw_guarded(
                            clipped_input(
                                mode,
                                text_input("Enter KeePass database passphrase…", state.kdbx_passphrase.as_str())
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

            container(col)
                .width(Length::Fill)
                .padding(14)
                .style(elevated_card_container(mode))
        }
        ImportInputMode::Paste => container(
            column![
                section_heading(mode, "PASTE EXPORT TEXT"),
                text("Paste CSV rows, JSON export, or otpauth:// lines directly (never written to disk).")
                    .size(11)
                    .color(p.ink_muted()),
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
            ]
            .spacing(8),
        )
        .width(Length::Fill)
        .padding(14)
        .style(elevated_card_container(mode)),
    };

    // Format override selector (Auto-detect default)
    let override_label = match state.format_override {
        None => "Auto-detect (Recommended)".to_string(),
        Some(fmt) => format!("Override: {}", fmt.display_name()),
    };

    let mut format_section = column![
        row![
            field_label(mode, "FORMAT DETECTION"),
            Space::with_width(Length::Fill),
            button(
                text(if state.show_format_picker {
                    "Hide Format Override"
                } else {
                    "Change Format"
                })
                .size(11)
                .font(FONT_MEDIUM),
            )
            .padding([3, 8])
            .style(ghost_button(mode))
            .on_press(Message::UniversalImportToggleFormatPicker),
        ]
        .align_y(Alignment::Center),
        row![
            container(
                text(override_label)
                    .size(11)
                    .font(FONT_MEDIUM)
                    .color(p.ink_primary()),
            )
            .padding([4, 10])
            .style(badge_container(
                p.elevated(),
                p.ink_primary(),
                p.border_subtle(),
            )),
        ],
    ]
    .spacing(6);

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

        format_section = format_section.push(
            container(grid)
                .width(Length::Fill)
                .padding(10)
                .style(elevated_card_container(mode)),
        );
    }

    // Supported providers badges
    let mut provider_rows = column![section_heading(mode, "SUPPORTED SOURCES")].spacing(6);
    for chunk in SUPPORTED_PROVIDERS.chunks(5) {
        let mut r = row![].spacing(6);
        for &prov in chunk {
            r = r.push(
                container(
                    text(prov)
                        .size(10)
                        .font(FONT_MEDIUM)
                        .color(p.ink_secondary()),
                )
                .padding([4, 9])
                .style(badge_container(
                    p.elevated(),
                    p.ink_secondary(),
                    p.border_subtle(),
                )),
            );
        }
        provider_rows = provider_rows.push(r);
    }

    let mut content = column![mode_tabs, input_card, format_section, provider_rows]
        .spacing(14)
        .padding([0, 6])
        .width(Length::Fill);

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
                    text(format!("{} duplicate(s) already in vault", preview.duplicate_count))
                        .size(11)
                        .font(FONT_MEDIUM)
                        .color(p.status_warn()),
                )
                .padding([4, 10])
                .style(badge_container(
                    with_alpha(p.status_warn(), 0.14),
                    p.status_warn(),
                    with_alpha(p.status_warn(), 0.45),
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

    // Breakdown KPI cards
    let stats_row = row![
        stat_card(mode, "Logins", preview.login_count),
        stat_card(mode, "Standalone 2FA", preview.authenticator_count),
        stat_card(mode, "Bank & Cards", preview.bank_card_count),
        stat_card(mode, "Notes", preview.secure_note_count),
        stat_card(mode, "Source Vaults", preview.source_vaults.len()),
    ]
    .spacing(8)
    .width(Length::Fill);

    // Vault Mapping options
    let mut vault_card_col = column![
        section_heading(mode, "VAULT MAPPING"),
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
        vault_card_col = vault_card_col.push(text(info).size(11).color(p.ink_secondary()));
    } else {
        let mut vault_chips = row![].spacing(6);
        for v in &app.snapshot.vaults {
            let active = state.target_vault_id == v.id;
            vault_chips = vault_chips.push(
                button(text(&v.name).size(11).font(FONT_MEDIUM))
                    .padding([5, 10])
                    .style(chip_button(mode, active))
                    .on_press(Message::UniversalImportTargetVaultChanged(v.id.clone())),
            );
        }
        vault_card_col = vault_card_col.push(vault_chips);
    }

    let vault_card = container(vault_card_col)
        .width(Length::Fill)
        .padding(12)
        .style(elevated_card_container(mode));

    // Duplicate Policy options
    let dup_card = container(
        column![
            section_heading(mode, "DUPLICATE HANDLING"),
            row![
                button(text("Skip duplicates").size(12).font(FONT_MEDIUM))
                    .padding([6, 12])
                    .style(chip_button(mode, state.duplicate_policy == DuplicatePolicy::Skip))
                    .on_press(Message::UniversalImportDuplicatePolicy(DuplicatePolicy::Skip)),
                button(text("Update existing").size(12).font(FONT_MEDIUM))
                    .padding([6, 12])
                    .style(chip_button(mode, state.duplicate_policy == DuplicatePolicy::Update))
                    .on_press(Message::UniversalImportDuplicatePolicy(DuplicatePolicy::Update)),
                button(text("Import all (Keep both)").size(12).font(FONT_MEDIUM))
                    .padding([6, 12])
                    .style(chip_button(mode, state.duplicate_policy == DuplicatePolicy::KeepBoth))
                    .on_press(Message::UniversalImportDuplicatePolicy(DuplicatePolicy::KeepBoth)),
            ]
            .spacing(8),
            text(match state.duplicate_policy {
                DuplicatePolicy::Skip => "Recommended: skips exact duplicates already present in your vault.",
                DuplicatePolicy::Update => "Updates matching existing items when the import has newer or non-empty data.",
                DuplicatePolicy::KeepBoth => "Imports every item as a brand-new entry without deduplicating.",
            })
            .size(11)
            .color(p.ink_secondary()),
        ]
        .spacing(8),
    )
    .width(Length::Fill)
    .padding(12)
    .style(elevated_card_container(mode));

    let mut content = column![format_row, stats_row, vault_card, dup_card]
        .spacing(12)
        .padding([0, 6])
        .width(Length::Fill);

    // Non-fatal warnings
    if !preview.warnings.is_empty() {
        let mut warn_col = column![
            text(format!("{} Non-Fatal Warning(s)", preview.warnings.len()))
                .size(12)
                .font(FONT_SEMIBOLD)
                .color(p.status_warn()),
        ]
        .spacing(4);

        for w in preview.warnings.iter().take(6) {
            warn_col = warn_col.push(
                text(format!("• {w}"))
                    .size(11)
                    .color(p.ink_primary()),
            );
        }
        if preview.warnings.len() > 6 {
            warn_col = warn_col.push(
                text(format!("…and {} more warning(s)", preview.warnings.len() - 6))
                    .size(11)
                    .color(p.ink_muted()),
            );
        }

        content = content.push(
            container(warn_col)
                .width(Length::Fill)
                .padding(12)
                .style(badge_container(
                    with_alpha(p.status_warn(), 0.12),
                    p.ink_primary(),
                    with_alpha(p.status_warn(), 0.45),
                )),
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
        headline_parts.push(format!("Imported {} item(s)", rep.imported_count));
    }
    if rep.updated_count > 0 {
        headline_parts.push(format!("updated {}", rep.updated_count));
    }
    if headline_parts.is_empty() {
        headline_parts.push("No new items imported".to_string());
    }
    let vault_phrase = if rep.total_vaults_touched > 0 {
        format!(" across {} vault(s)", rep.total_vaults_touched)
    } else {
        String::new()
    };
    let headline = format!("{}{}", headline_parts.join(", "), vault_phrase);

    let mut detail_parts = Vec::new();
    if rep.vaults_created > 0 {
        detail_parts.push(format!("{} new vault(s) created", rep.vaults_created));
    }
    if rep.skipped_duplicates > 0 {
        detail_parts.push(format!("{} duplicate(s) skipped", rep.skipped_duplicates));
    }
    detail_parts.push("Encrypted & saved atomically to disk".to_string());

    let summary_card = container(
        column![
            text(headline)
                .size(16)
                .font(FONT_SEMIBOLD)
                .color(p.status_ok()),
            text(detail_parts.join(" · "))
                .size(12)
                .color(p.ink_secondary()),
        ]
        .spacing(6),
    )
    .width(Length::Fill)
    .padding(16)
    .style(badge_container(
        p.status_ok_tint(),
        p.status_ok(),
        with_alpha(p.status_ok(), 0.45),
    ));

    let is_encrypted_source = rep.format == Some(ImportFormat::KeePassKdbx);
    let hygiene_title = if is_encrypted_source {
        "Security Hygiene Check"
    } else {
        "Security Reminder: Delete Plaintext Export File"
    };
    let hygiene_body = if is_encrypted_source {
        "Your KeePass .kdbx items are now encrypted inside WSS Vault. Temporary decrypted buffers have been zeroized from memory."
    } else {
        "Your passwords and 2FA secrets are now encrypted with Argon2id + XChaCha20-Poly1305 inside WSS Vault. Permanently delete any plaintext .csv, .json, .zip, .1pux, .2fas, or .txt export file from your Downloads folder and Trash."
    };

    let hygiene_banner = container(
        column![
            text(hygiene_title)
                .size(13)
                .font(FONT_SEMIBOLD)
                .color(p.status_warn()),
            text(hygiene_body)
                .size(12)
                .color(p.ink_primary()),
        ]
        .spacing(5),
    )
    .width(Length::Fill)
    .padding(14)
    .style(badge_container(
        with_alpha(p.status_warn(), 0.12),
        p.ink_primary(),
        with_alpha(p.status_warn(), 0.45),
    ));

    column![summary_card, hygiene_banner]
        .spacing(14)
        .padding([0, 6])
        .width(Length::Fill)
        .into()
}

fn stat_card<'a>(mode: ThemeMode, label: &'a str, count: usize) -> Element<'a, Message> {
    let p = mode.palette();
    container(
        column![
            text(count.to_string())
                .size(20)
                .font(FONT_SEMIBOLD)
                .color(p.ink_primary()),
            text(label).size(10).font(FONT_MEDIUM).color(p.ink_muted()),
        ]
        .spacing(2)
        .align_x(Alignment::Center),
    )
    .width(Length::Fill)
    .padding([10, 8])
    .align_x(Alignment::Center)
    .style(elevated_card_container(mode))
    .into()
}

fn view_footer(app: &WssVaultApp, mode: ThemeMode) -> Element<'_, Message> {
    let state = &app.import_modal;
    match state.step {
        ImportStep::PickSource => {
            let looks_like_kdbx = state.needs_passphrase
                || state.format_override == Some(ImportFormat::KeePassKdbx)
                || state.file_path.trim().to_ascii_lowercase().ends_with(".kdbx");
            let cta_label = if state.busy {
                "Analyzing…"
            } else if looks_like_kdbx {
                "Unlock & Preview"
            } else {
                "Preview Import"
            };
            row![
                button(text("Cancel").size(12).font(FONT_MEDIUM))
                    .padding([8, 14])
                    .style(secondary_button(mode))
                    .on_press(Message::CloseModal),
                Space::with_width(Length::Fill),
                button(text(cta_label).size(12).font(FONT_SEMIBOLD))
                    .padding([9, 18])
                    .style(primary_button(mode))
                    .on_press(Message::UniversalImportRunPreview),
            ]
            .align_y(Alignment::Center)
            .into()
        }
        ImportStep::Preview => {
            let preview_total = state.preview.as_ref().map(|p| p.total_items()).unwrap_or(0);
            let dup_count = state.preview.as_ref().map(|p| p.duplicate_count).unwrap_or(0);
            let effective_count = match state.duplicate_policy {
                DuplicatePolicy::Skip => preview_total.saturating_sub(dup_count),
                DuplicatePolicy::Update | DuplicatePolicy::KeepBoth => preview_total,
            };
            let cta_label = format!("Import {effective_count} Item{}", if effective_count == 1 { "" } else { "s" });

            row![
                button(text("← Back").size(12).font(FONT_MEDIUM))
                    .padding([8, 14])
                    .style(secondary_button(mode))
                    .on_press(Message::UniversalImportBackToPick),
                Space::with_width(Length::Fill),
                button(text(cta_label).size(12).font(FONT_SEMIBOLD))
                    .padding([9, 18])
                    .style(primary_button(mode))
                    .on_press(Message::UniversalImportApply),
            ]
            .align_y(Alignment::Center)
            .into()
        }
        ImportStep::Done => row![
            button(text("Import Another File").size(12).font(FONT_MEDIUM))
                .padding([8, 14])
                .style(secondary_button(mode))
                .on_press(Message::UniversalImportBackToPick),
            Space::with_width(Length::Fill),
            button(text("Done").size(12).font(FONT_SEMIBOLD))
                .padding([9, 20])
                .style(primary_button(mode))
                .on_press(Message::CloseModal),
        ]
        .align_y(Alignment::Center)
        .into(),
    }
}
