use iced::widget::{
    button, column, container, row, scrollable, text, text_input,
};
use iced::{Alignment, Element, Length, Padding};

use crate::app::{Message, WssVaultApp};
use crate::icons::vault_icon;
use crate::theme::{
    FONT_MEDIUM, FONT_MONO, FONT_SEMIBOLD, canvas_container, card_container, chip_button,
    primary_button, scrollable_style, secondary_button, text_input_style,
};
use crate::views::{
    SECRET_INPUT_LINE_HEIGHT, clipped_input, error_banner, field_label, ok_banner, redraw_guarded,
    section_heading,
};

pub fn view(app: &WssVaultApp) -> Element<'_, Message> {
    let mode = app.theme_mode;
    let p = mode.palette();
    let f = &app.export_form;

    let header = column![
        text("Export & Backup")
            .size(18)
            .font(FONT_SEMIBOLD)
            .color(p.ink_primary()),
        text("Zero lock-in: export encrypted .wssvault backups or industry-standard KeePass .kdbx archives.")
            .size(12.5)
            .color(p.ink_secondary()),
    ]
    .spacing(4);

    // Scope selector (All Vaults or single Vault with icon)
    let mut scope_row = row![
        button(text("All Vaults").size(11.5).font(FONT_MEDIUM))
            .padding([5, 10])
            .style(chip_button(mode, f.selected_sub_vault_id.is_none()))
            .on_press(Message::ExportSubVaultSelected(None)),
    ]
    .spacing(6);

    for v in &app.snapshot.vaults {
        let active = f.selected_sub_vault_id.as_deref() == Some(v.id.as_str());
        let tint = if active {
            p.ink_primary()
        } else {
            p.ink_secondary()
        };
        scope_row = scope_row.push(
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
            .on_press(Message::ExportSubVaultSelected(Some(v.id.clone()))),
        );
    }

    let export_wss_card = container(
        column![
            section_heading(mode, "Export Portable .wssvault"),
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
                button(text("Browse").size(11.5).font(FONT_MEDIUM))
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
                .padding([7, 14])
                .style(primary_button(mode))
                .on_press(Message::ExportWssSubmit),
        ]
        .spacing(10),
    )
    .width(Length::Fill)
    .padding(16)
    .style(card_container(mode));

    let export_kdbx_card = container(
        column![
            section_heading(mode, "Export Standard KeePass (.kdbx4)"),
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
                button(text("Browse").size(11.5).font(FONT_MEDIUM))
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
                .padding([7, 13])
                .style(secondary_button(mode))
                .on_press(Message::ExportKdbxSubmit),
        ]
        .spacing(10),
    )
    .width(Length::Fill)
    .padding(16)
    .style(card_container(mode));

    let import_wss_card = container(
        column![
            section_heading(mode, "Import & Merge .wssvault"),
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
                button(text("Browse").size(11.5).font(FONT_MEDIUM))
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
                .padding([7, 13])
                .style(secondary_button(mode))
                .on_press(Message::ImportWssSubmit),
        ]
        .spacing(10),
    )
    .width(Length::Fill)
    .padding(16)
    .style(card_container(mode));

    let mut body = column![
        header,
        column![field_label(mode, "Export Scope"), scope_row].spacing(6),
        export_wss_card,
        export_kdbx_card,
        import_wss_card,
    ]
    .spacing(16)
    .max_width(840)
    .width(Length::Fill);

    if let Some(ref ok) = f.status_message {
        body = body.push(ok_banner(mode, ok.clone()));
    }
    if let Some(ref err) = f.error {
        body = body.push(error_banner(mode, err.clone()));
    }

    let centered = container(body).width(Length::Fill).align_x(Alignment::Center);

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
