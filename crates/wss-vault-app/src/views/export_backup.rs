use iced::widget::{
    Space, button, column, container, horizontal_rule, row, scrollable, text, text_input,
};
use iced::{Alignment, Element, Length};

use crate::app::{Message, WssVaultApp};
use crate::theme::{
    FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, chip_button, elevated_card_container, ghost_button,
    hairline_rule, modal_card_container, primary_button, scrollable_style, secondary_button,
    text_input_style,
};
use crate::views::{
    SECRET_INPUT_LINE_HEIGHT, clipped_input, error_banner, field_label, ok_banner, redraw_guarded,
    section_heading,
};

pub fn view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let f = &app.export_form;

    let header = row![
        column![
            text("Portable Export, KeePass KDBX & Import")
                .size(17)
                .font(FONT_SEMIBOLD)
                .color(p.ink_primary()),
            text("Zero lock-in: export encrypted .wssvault backups or industry-standard KeePass .kdbx")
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

    // Scope selector (All Vaults or single Sub-Vault)
    let mut scope_row = row![
        button(text("All Vaults").size(11).font(FONT_MEDIUM))
            .padding([5, 10])
            .style(chip_button(mode, f.selected_sub_vault_id.is_none()))
            .on_press(Message::ExportSubVaultSelected(None)),
    ]
    .spacing(6);

    for v in &app.snapshot.vaults {
        let active = f.selected_sub_vault_id.as_deref() == Some(v.id.as_str());
        scope_row = scope_row.push(
            button(text(&v.name).size(11).font(FONT_MEDIUM))
                .padding([5, 10])
                .style(chip_button(mode, active))
                .on_press(Message::ExportSubVaultSelected(Some(v.id.clone()))),
        );
    }

    let export_wss_card = container(
        column![
            section_heading(mode, "EXPORT PORTABLE .WSSVAULT"),
            row![
                clipped_input(
                    mode,
                    text_input("/path/to/backup.wssvault", &f.export_wss_path)
                        .font(FONT_MONO)
                        .size(12)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::ExportWssPathChanged)
                        .width(Length::Fill),
                ),
                button(text("Browse").size(11))
                    .padding([8, 12])
                    .style(secondary_button(mode))
                    .on_press(Message::ExportPickWssDest),
            ]
            .spacing(8),
            redraw_guarded(
                clipped_input(
                    mode,
                    text_input(
                        "Optional separate export passphrase (leave blank to use current master key)",
                        &f.export_wss_passphrase
                    )
                    .secure(true)
                    .size(12)
                    .line_height(SECRET_INPUT_LINE_HEIGHT)
                    .padding([8, 10])
                    .style(text_input_style(mode))
                    .on_input(Message::ExportWssPassphraseChanged),
                ),
                true,
                &f.export_wss_passphrase,
            ),
            button(text("Export .wssvault").size(12).font(FONT_SEMIBOLD))
                .padding([8, 14])
                .style(primary_button(mode))
                .on_press(Message::ExportWssSubmit),
        ]
        .spacing(8),
    )
    .width(Length::Fill)
    .padding(14)
    .style(elevated_card_container(mode));

    let export_kdbx_card = container(
        column![
            section_heading(mode, "EXPORT STANDARD KEEPASS (.KDBX4)"),
            row![
                clipped_input(
                    mode,
                    text_input("/path/to/export.kdbx", &f.export_kdbx_path)
                        .font(FONT_MONO)
                        .size(12)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::ExportKdbxPathChanged)
                        .width(Length::Fill),
                ),
                button(text("Browse").size(11))
                    .padding([8, 12])
                    .style(secondary_button(mode))
                    .on_press(Message::ExportPickKdbxDest),
            ]
            .spacing(8),
            redraw_guarded(
                clipped_input(
                    mode,
                    text_input("Passphrase for .kdbx file (required)", &f.export_kdbx_passphrase)
                        .secure(true)
                        .size(12)
                        .line_height(SECRET_INPUT_LINE_HEIGHT)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::ExportKdbxPassphraseChanged),
                ),
                true,
                &f.export_kdbx_passphrase,
            ),
            button(text("Export KeePass .kdbx").size(12).font(FONT_MEDIUM))
                .padding([8, 14])
                .style(secondary_button(mode))
                .on_press(Message::ExportKdbxSubmit),
        ]
        .spacing(8),
    )
    .width(Length::Fill)
    .padding(14)
    .style(elevated_card_container(mode));

    let import_wss_card = container(
        column![
            section_heading(mode, "IMPORT & MERGE .WSSVAULT"),
            row![
                clipped_input(
                    mode,
                    text_input("/path/to/incoming.wssvault", &f.import_wss_path)
                        .font(FONT_MONO)
                        .size(12)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::ImportWssPathChanged)
                        .width(Length::Fill),
                ),
                button(text("Browse").size(11))
                    .padding([8, 12])
                    .style(secondary_button(mode))
                    .on_press(Message::ImportPickWssSource),
            ]
            .spacing(8),
            redraw_guarded(
                clipped_input(
                    mode,
                    text_input("Passphrase of imported vault", &f.import_wss_passphrase)
                        .secure(true)
                        .size(12)
                        .line_height(SECRET_INPUT_LINE_HEIGHT)
                        .padding([8, 10])
                        .style(text_input_style(mode))
                        .on_input(Message::ImportWssPassphraseChanged),
                ),
                true,
                &f.import_wss_passphrase,
            ),
            button(text("Import & Merge").size(12).font(FONT_MEDIUM))
                .padding([8, 14])
                .style(secondary_button(mode))
                .on_press(Message::ImportWssSubmit),
        ]
        .spacing(8),
    )
    .width(Length::Fill)
    .padding(14)
    .style(elevated_card_container(mode));

    let universal_import_banner = container(
        row![
            column![
                section_heading(mode, "MIGRATING FROM ANOTHER PASSWORD MANAGER?"),
                text("Import from Google/Chrome, Proton Pass, Bitwarden, 1Password, KeePass .kdbx, Apple, Firefox, LastPass, Dashlane, NordPass, Aegis, 2FAS & Ente.")
                    .size(11)
                    .color(p.ink_secondary()),
            ]
            .spacing(3)
            .width(Length::Fill),
            button(text("Universal Import →").size(12).font(FONT_SEMIBOLD))
                .padding([8, 14])
                .style(primary_button(mode))
                .on_press(Message::OpenUniversalImportModal),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding(14)
    .style(elevated_card_container(mode));

    let mut body = column![
        universal_import_banner,
        column![field_label(mode, "Export Scope"), scope_row].spacing(6),
        export_wss_card,
        export_kdbx_card,
        import_wss_card,
    ]
    .spacing(12)
    .width(Length::Fill);

    if let Some(ref ok) = f.status_message {
        body = body.push(ok_banner(mode, ok.clone()));
    }
    if let Some(ref err) = f.error {
        body = body.push(error_banner(mode, err.clone()));
    }

    let footer = row![
        Space::with_width(Length::Fill),
        button(text("Close").size(12).font(FONT_MEDIUM))
            .padding([8, 14])
            .style(secondary_button(mode))
            .on_press(Message::CloseModal),
    ];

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
    .max_height(660)
    .width(Length::Fill)
    .height(Length::Fill)
    .padding(20)
    .style(modal_card_container(mode))
    .into()
}
