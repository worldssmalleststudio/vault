use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::error::VaultError;

static CLIPBOARD_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Copies a secret to the system clipboard and spawns a background timer that clears
/// the clipboard after `clear_after_seconds` ONLY IF the clipboard still matches the
/// copied secret (so anything the user copies afterward is never wiped).
/// Passing `0` disables clipboard auto-clear ("Never").
pub fn copy_secret_with_autoclear(secret: &str, clear_after_seconds: u32) -> Result<(), VaultError> {
    copy_secret_with_auto_clear(secret, clear_after_seconds as u64)
}

/// Copies a secret to the system clipboard with configurable auto-clear timeout in seconds.
/// Passing `0` leaves the clipboard untouched ("Never").
pub fn copy_secret_with_auto_clear(secret: &str, clear_after_seconds: u64) -> Result<(), VaultError> {
    write_clipboard(secret)?;

    if clear_after_seconds == 0 {
        return Ok(());
    }

    let gen = CLIPBOARD_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    let secret_copy = Zeroizing::new(secret.to_string());
    let delay = Duration::from_secs(clear_after_seconds);

    thread::spawn(move || {
        thread::sleep(delay);
        // Only proceed if no newer copy happened from WSS Vault
        if CLIPBOARD_GENERATION.load(Ordering::SeqCst) != gen {
            return;
        }
        if let Ok(current) = read_clipboard() {
            if current == *secret_copy {
                let _ = clear_clipboard();
            }
        }
    });

    Ok(())
}

fn is_wayland() -> bool {
    std::env::var_os("WAYLAND_DISPLAY").is_some()
}

fn write_clipboard(text: &str) -> Result<(), VaultError> {
    #[cfg(target_os = "linux")]
    if is_wayland() {
        if let Ok(mut child) = Command::new("wl-copy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                if stdin.write_all(text.as_bytes()).is_ok() {
                    drop(stdin);
                    if let Ok(status) = child.wait() {
                        if status.success() {
                            return Ok(());
                        }
                    }
                }
            }
        }
    }

    let mut clipboard = arboard::Clipboard::new()
        .map_err(|e| VaultError::Clipboard(format!("Clipboard unavailable: {e}")))?;
    clipboard
        .set_text(text.to_string())
        .map_err(|e| VaultError::Clipboard(format!("Failed to copy to clipboard: {e}")))
}

fn read_clipboard() -> Result<String, VaultError> {
    #[cfg(target_os = "linux")]
    if is_wayland() {
        if let Ok(out) = Command::new("wl-paste")
            .args(["--no-newline"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
        {
            if out.status.success() {
                return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
            }
        }
    }

    let mut clipboard = arboard::Clipboard::new()
        .map_err(|e| VaultError::Clipboard(format!("Clipboard unavailable: {e}")))?;
    clipboard
        .get_text()
        .map_err(|e| VaultError::Clipboard(format!("Failed to read clipboard: {e}")))
}

fn clear_clipboard() -> Result<(), VaultError> {
    #[cfg(target_os = "linux")]
    if is_wayland() {
        if let Ok(status) = Command::new("wl-copy")
            .arg("--clear")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            if status.success() {
                return Ok(());
            }
        }
    }

    let mut clipboard = arboard::Clipboard::new()
        .map_err(|e| VaultError::Clipboard(format!("Clipboard unavailable: {e}")))?;
    clipboard
        .set_text(String::new())
        .map_err(|e| VaultError::Clipboard(format!("Failed to clear clipboard: {e}")))
}
