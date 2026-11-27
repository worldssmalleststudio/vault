use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::error::VaultError;

/// Decodes all QR codes found inside PNG, JPEG, or WebP bytes fully in memory using `image` + `rqrr`.
pub fn decode_qr_bytes(image_bytes: &[u8]) -> Result<Vec<String>, VaultError> {
    let img = image::load_from_memory(image_bytes)
        .map_err(|e| VaultError::Qr(format!("Unable to decode image: {e}")))?;

    let luma = img.to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(luma);
    let grids = prepared.detect_grids();

    let mut decoded = Vec::new();
    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            let trimmed = content.trim().to_string();
            if !trimmed.is_empty() {
                decoded.push(trimmed);
            }
        }
    }

    if !decoded.is_empty() {
        return Ok(decoded);
    }

    // Fallback to `zbarimg` via stdin pipe (zero temp files written to disk) if installed
    if let Ok(fallback) = decode_with_zbarimg_stdin(image_bytes) {
        if !fallback.is_empty() {
            return Ok(fallback);
        }
    }

    Err(VaultError::Qr(
        "No readable QR code found in the image. Try cropping tighter around the QR code."
            .to_string(),
    ))
}

pub fn decode_qr_file(path: &Path) -> Result<Vec<String>, VaultError> {
    let bytes = std::fs::read(path)
        .map_err(|e| VaultError::Qr(format!("Failed to read image file: {e}")))?;
    decode_qr_bytes(&bytes)
}

fn decode_with_zbarimg_stdin(image_bytes: &[u8]) -> Result<Vec<String>, VaultError> {
    let mut child = Command::new("zbarimg")
        .args(["--raw", "-q", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| VaultError::Qr(format!("zbarimg unavailable: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(image_bytes);
    }

    let output = child
        .wait_with_output()
        .map_err(|e| VaultError::Qr(format!("zbarimg wait failed: {e}")))?;

    if !output.status.success() {
        return Ok(Vec::new());
    }

    let text = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<String> = text
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    Ok(lines)
}

/// 1-click Screen QR Capture on Linux Wayland/Hyprland using `slurp` + `grim -g <geom> -`
/// piped directly into memory with zero temporary files written to disk.
pub fn capture_screen_qr() -> Result<Vec<String>, VaultError> {
    #[cfg(not(target_os = "linux"))]
    {
        return Err(VaultError::Qr(
            "Screen QR region capture is currently supported on Linux Wayland (`slurp` + `grim`). Use 'Upload QR Image' on this platform.".to_string(),
        ));
    }

    #[cfg(target_os = "linux")]
    {
        let slurp_out = Command::new("slurp")
            .output()
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    VaultError::Qr(
                        "Screen QR capture requires `slurp` and `grim` on Linux Wayland. Install them or use 'Upload QR Image'.".to_string(),
                    )
                } else {
                    VaultError::Qr(format!("Failed to launch slurp: {e}"))
                }
            })?;

        if !slurp_out.status.success() {
            return Err(VaultError::Qr(
                "Screen QR selection was cancelled.".to_string(),
            ));
        }

        let geometry = String::from_utf8_lossy(&slurp_out.stdout)
            .trim()
            .to_string();
        if geometry.is_empty() {
            return Err(VaultError::Qr(
                "Screen QR selection was cancelled.".to_string(),
            ));
        }

        let grim_out = Command::new("grim")
            .args(["-g", &geometry, "-"])
            .output()
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    VaultError::Qr(
                        "Screen QR capture requires `grim` on Linux Wayland. Install `grim` or use 'Upload QR Image'.".to_string(),
                    )
                } else {
                    VaultError::Qr(format!("Failed to launch grim: {e}"))
                }
            })?;

        if !grim_out.status.success() || grim_out.stdout.is_empty() {
            let err_msg = String::from_utf8_lossy(&grim_out.stderr);
            return Err(VaultError::Qr(format!(
                "grim failed to capture screen region: {}",
                err_msg.trim()
            )));
        }

        decode_qr_bytes(&grim_out.stdout)
    }
}
