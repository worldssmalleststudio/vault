use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use iced::widget::image as iced_image;
use image::imageops::FilterType;
use image::{GenericImageView, ImageFormat, RgbaImage};

use wss_vault_core::crypto::atomic_io::write_atomic_secure;
use wss_vault_core::vault::domain::extract_registrable_domain;

/// Maximum raw favicon response payload accepted from remote hosts (256 KiB).
pub const MAX_FAVICON_BYTES: usize = 256 * 1024;
/// Normalized square PNG dimension written to the local cache.
pub const FAVICON_TARGET_SIZE: u32 = 64;
/// Maximum simultaneous background favicon HTTP fetches.
pub const MAX_CONCURRENT_FETCHES: usize = 4;
/// Maximum HTTP timeout per favicon request.
const FAVICON_HTTP_TIMEOUT_SECS: u64 = 5;
/// PNG file signature (`\x89PNG\r\n\x1a\n`).
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

fn shared_http_client() -> Result<&'static reqwest::Client, String> {
    static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(Duration::from_secs(FAVICON_HTTP_TIMEOUT_SECS))
                .redirect(reqwest::redirect::Policy::limited(3))
                .https_only(true)
                .user_agent("WSS-Vault/0.2")
                .build()
                .map_err(|e| format!("Failed to initialize HTTPS client: {e}"))
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Default local disk cache directory: `~/.cache/wss-vault/favicons` on Linux.
pub fn default_cache_dir() -> PathBuf {
    dirs::cache_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join(".cache")))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("wss-vault")
        .join("favicons")
}

/// Validates and converts a registrable domain into a strictly safe flat cache filename
/// (`<sanitized-domain>.png`), preventing any directory traversal or non-domain strings.
pub fn sanitize_domain_filename(domain: &str) -> Option<String> {
    let clean = extract_registrable_domain(domain)?;
    if clean.is_empty()
        || clean.len() > 240
        || clean.contains("..")
        || clean.contains('/')
        || clean.contains('\\')
        || !clean
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return None;
    }
    Some(format!("{clean}.png"))
}

/// Ensures the favicon cache directory exists with restricted Unix permissions.
fn ensure_cache_dir(cache_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(cache_dir)
        .map_err(|e| format!("Failed to create favicon cache directory: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(cache_dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Validates, decodes (ICO/PNG/JPEG/WebP/GIF), normalizes to a crisp 64×64 centered RGBA PNG,
/// and returns the encoded PNG bytes. Rejects oversized payloads, corrupt files, or invalid sizes.
pub fn decode_and_normalize_favicon(raw_bytes: &[u8]) -> Result<Vec<u8>, String> {
    if raw_bytes.is_empty() || raw_bytes.len() > MAX_FAVICON_BYTES {
        return Err("Favicon payload empty or exceeds 256 KB limit".to_string());
    }

    let img = image::load_from_memory(raw_bytes)
        .map_err(|e| format!("Invalid favicon image data: {e}"))?;
    let (w, h) = img.dimensions();
    if w == 0 || h == 0 || w > 2048 || h > 2048 {
        return Err(format!("Favicon dimensions out of bounds ({w}x{h})"));
    }

    // Preserve aspect ratio centered on a transparent 64x64 canvas.
    let resized = if w == FAVICON_TARGET_SIZE && h == FAVICON_TARGET_SIZE {
        img.to_rgba8()
    } else {
        let fitted = img
            .resize(FAVICON_TARGET_SIZE, FAVICON_TARGET_SIZE, FilterType::Lanczos3)
            .to_rgba8();
        let (fw, fh) = fitted.dimensions();
        if fw == FAVICON_TARGET_SIZE && fh == FAVICON_TARGET_SIZE {
            fitted
        } else {
            let mut canvas = RgbaImage::new(FAVICON_TARGET_SIZE, FAVICON_TARGET_SIZE);
            let ox = (FAVICON_TARGET_SIZE - fw) / 2;
            let oy = (FAVICON_TARGET_SIZE - fh) / 2;
            image::imageops::overlay(&mut canvas, &fitted, i64::from(ox), i64::from(oy));
            canvas
        }
    };

    let mut out = Cursor::new(Vec::new());
    resized
        .write_to(&mut out, ImageFormat::Png)
        .map_err(|e| format!("Failed to encode normalized PNG favicon: {e}"))?;
    Ok(out.into_inner())
}

/// Converts normalized PNG bytes into an `iced::widget::image::Handle` backed by decoded RGBA pixels.
pub fn png_bytes_to_handle(png_bytes: &[u8]) -> Option<iced_image::Handle> {
    if png_bytes.len() < PNG_MAGIC.len()
        || png_bytes.len() > MAX_FAVICON_BYTES
        || &png_bytes[..8] != PNG_MAGIC
    {
        return None;
    }
    let img = image::load_from_memory_with_format(png_bytes, ImageFormat::Png)
        .ok()?
        .to_rgba8();
    let (w, h) = img.dimensions();
    if w == 0 || h == 0 || w > 512 || h > 512 {
        return None;
    }
    Some(iced_image::Handle::from_rgba(w, h, img.into_raw()))
}

/// Loads a cached PNG favicon from `cache_dir` for `domain` if present and valid.
pub fn load_cached_favicon_from(cache_dir: &Path, domain: &str) -> Option<Vec<u8>> {
    let fname = sanitize_domain_filename(domain)?;
    let path = cache_dir.join(fname);
    let meta = fs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_FAVICON_BYTES as u64 {
        return None;
    }
    let bytes = fs::read(&path).ok()?;
    if bytes.len() < PNG_MAGIC.len() || &bytes[..8] != PNG_MAGIC {
        return None;
    }
    Some(bytes)
}

/// Atomically writes a normalized PNG favicon into `cache_dir` with `0o600` file permissions.
pub fn save_cached_favicon_to(
    cache_dir: &Path,
    domain: &str,
    png_bytes: &[u8],
) -> Result<PathBuf, String> {
    let fname = sanitize_domain_filename(domain)
        .ok_or_else(|| "Invalid registrable domain for favicon cache".to_string())?;
    if png_bytes.len() < PNG_MAGIC.len()
        || png_bytes.len() > MAX_FAVICON_BYTES
        || &png_bytes[..8] != PNG_MAGIC
    {
        return Err("Refusing to cache invalid PNG payload".to_string());
    }
    ensure_cache_dir(cache_dir)?;
    let target = cache_dir.join(fname);
    write_atomic_secure(&target, png_bytes)
        .map_err(|e| format!("Failed to write cached favicon: {e}"))?;
    Ok(target)
}

/// Removes all cached `.png` favicons inside `cache_dir`. Returns count of removed files.
pub fn clear_cache_in(cache_dir: &Path) -> Result<usize, String> {
    if !cache_dir.exists() {
        return Ok(0);
    }
    let entries =
        fs::read_dir(cache_dir).map_err(|e| format!("Failed to read favicon cache dir: {e}"))?;
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file()
            && path
                .extension()
                .and_then(|s| s.to_str())
                .map(|ext| ext.eq_ignore_ascii_case("png"))
                .unwrap_or(false)
            && fs::remove_file(&path).is_ok()
        {
            removed += 1;
        }
    }
    Ok(removed)
}

/// Counts cached `.png` favicon files inside `cache_dir`.
pub fn cache_entry_count_in(cache_dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(cache_dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| {
            let p = e.path();
            p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .map(|ext| ext.eq_ignore_ascii_case("png"))
                    .unwrap_or(false)
        })
        .count()
}

/// Fetches a single favicon over strict `rustls` HTTPS sending ONLY the registrable root domain.
/// Primary source: DuckDuckGo icon proxy (`https://icons.duckduckgo.com/ip3/<domain>.ico`).
/// Fallback source: Google S2 favicon endpoint (`https://www.google.com/s2/favicons?domain=<domain>&sz=64`).
/// Decodes, validates, normalizes to 64×64 PNG, and caches locally to `cache_dir`.
pub async fn fetch_and_cache_favicon(cache_dir: PathBuf, domain: String) -> Option<Vec<u8>> {
    let clean = extract_registrable_domain(&domain)?;

    // Check disk cache once more in case another task just populated it.
    if let Some(cached) = load_cached_favicon_from(&cache_dir, &clean) {
        return Some(cached);
    }

    let client = shared_http_client().ok()?;
    let endpoints = [
        format!("https://icons.duckduckgo.com/ip3/{clean}.ico"),
        format!("https://www.google.com/s2/favicons?domain={clean}&sz=64"),
    ];

    for url in endpoints {
        if let Some(raw) = fetch_bounded_bytes(client, &url).await {
            if let Ok(png_bytes) = decode_and_normalize_favicon(&raw) {
                let _ = save_cached_favicon_to(&cache_dir, &clean, &png_bytes);
                return Some(png_bytes);
            }
        }
    }

    None
}

async fn fetch_bounded_bytes(client: &reqwest::Client, url: &str) -> Option<Vec<u8>> {
    let mut resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    if let Some(cl) = resp.content_length() {
        if cl == 0 || cl > MAX_FAVICON_BYTES as u64 {
            return None;
        }
    }
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        if buf.len().saturating_add(chunk.len()) > MAX_FAVICON_BYTES {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    if buf.is_empty() { None } else { Some(buf) }
}

/// In-memory favicon session cache & bounded fetch queue owned by `WssVaultApp`.
/// Never blocks UI startup or scrolling; negative misses are cached for the session so
/// failing domains are never repeatedly requested.
#[derive(Debug)]
pub struct FaviconStore {
    cache_dir: PathBuf,
    entries: HashMap<String, Option<iced_image::Handle>>,
    in_flight: HashSet<String>,
    pending_queue: VecDeque<String>,
    active_fetches: usize,
    cached_disk_count: usize,
}

impl FaviconStore {
    pub fn new(cache_dir: PathBuf) -> Self {
        Self {
            cache_dir,
            entries: HashMap::new(),
            in_flight: HashSet::new(),
            pending_queue: VecDeque::new(),
            active_fetches: 0,
            cached_disk_count: 0,
        }
    }

    pub fn default_store() -> Self {
        Self::new(default_cache_dir())
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    pub fn cached_disk_count(&self) -> usize {
        self.cached_disk_count
    }

    pub fn refresh_disk_count(&mut self, portable_mode: bool) {
        self.cached_disk_count = if portable_mode {
            0
        } else {
            cache_entry_count_in(&self.cache_dir)
        };
    }

    pub fn get_handle(&self, domain: &str) -> Option<iced_image::Handle> {
        self.entries.get(domain)?.clone()
    }

    /// Returns true if this domain is not yet resolved, not in flight, and not queued.
    pub fn needs_lookup(&self, domain: &str) -> bool {
        !self.entries.contains_key(domain)
            && !self.in_flight.contains(domain)
            && !self.pending_queue.iter().any(|d| d == domain)
    }

    /// Marks domains as in-flight while a background disk-cache batch probe runs.
    pub fn mark_disk_probe_started(&mut self, domains: &[String]) {
        for d in domains {
            self.in_flight.insert(d.clone());
        }
    }

    /// Records hits from a disk probe and enqueues misses for bounded network fetching.
    pub fn apply_disk_probe_results(
        &mut self,
        hits: Vec<(String, Vec<u8>)>,
        misses: Vec<String>,
    ) {
        for (domain, png_bytes) in hits {
            self.in_flight.remove(&domain);
            if let Some(handle) = png_bytes_to_handle(&png_bytes) {
                self.entries.insert(domain, Some(handle));
            } else {
                self.pending_queue.push_back(domain);
            }
        }
        for domain in misses {
            self.in_flight.remove(&domain);
            if !self.entries.contains_key(&domain)
                && !self.pending_queue.iter().any(|d| d == &domain)
            {
                self.pending_queue.push_back(domain);
            }
        }
    }

    /// Pops up to `MAX_CONCURRENT_FETCHES - active_fetches` domains ready for background HTTP fetch.
    pub fn drain_fetch_slots(&mut self) -> Vec<String> {
        let mut batch = Vec::new();
        while self.active_fetches < MAX_CONCURRENT_FETCHES {
            let Some(domain) = self.pending_queue.pop_front() else {
                break;
            };
            if self.entries.contains_key(&domain) || self.in_flight.contains(&domain) {
                continue;
            }
            self.in_flight.insert(domain.clone());
            self.active_fetches += 1;
            batch.push(domain);
        }
        batch
    }

    /// Records the outcome of a single background HTTP fetch.
    pub fn record_fetch_result(&mut self, domain: String, png_bytes: Option<Vec<u8>>) {
        self.in_flight.remove(&domain);
        self.active_fetches = self.active_fetches.saturating_sub(1);
        match png_bytes.and_then(|b| png_bytes_to_handle(&b)) {
            Some(handle) => {
                self.entries.insert(domain, Some(handle));
                self.cached_disk_count = cache_entry_count_in(&self.cache_dir);
            }
            None => {
                // Negative cache for this session so failing domains are not retried.
                self.entries.insert(domain, None);
            }
        }
    }

    /// Clears all in-memory favicon handles, negative misses, and pending queue (e.g. on lock
    /// or when toggling favicons off). Does not delete the disk cache.
    pub fn clear_memory(&mut self) {
        self.entries.clear();
        self.in_flight.clear();
        self.pending_queue.clear();
        self.active_fetches = 0;
    }

    /// Clears both in-memory state and all cached PNG files on disk.
    pub fn clear_all(&mut self, portable_mode: bool) -> Result<usize, String> {
        self.clear_memory();
        if portable_mode {
            self.cached_disk_count = 0;
            return Ok(0);
        }
        let removed = clear_cache_in(&self.cache_dir)?;
        self.cached_disk_count = 0;
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::Rgba;
    use uuid::Uuid;

    fn sample_png_bytes(w: u32, h: u32) -> Vec<u8> {
        let mut img = RgbaImage::new(w, h);
        for (x, y, px) in img.enumerate_pixels_mut() {
            *px = Rgba([
                ((x * 17) % 255) as u8,
                ((y * 23) % 255) as u8,
                0x80,
                0xFF,
            ]);
        }
        let mut buf = Cursor::new(Vec::new());
        img.write_to(&mut buf, ImageFormat::Png).unwrap();
        buf.into_inner()
    }

    #[test]
    fn test_sanitize_domain_filename_rejects_traversal_and_non_domains() {
        assert_eq!(
            sanitize_domain_filename("https://accounts.digitallocker.gov.in/login"),
            Some("digitallocker.gov.in.png".to_string())
        );
        assert_eq!(
            sanitize_domain_filename("2captcha.com"),
            Some("2captcha.com.png".to_string())
        );
        assert_eq!(sanitize_domain_filename("../etc/passwd"), None);
        assert_eq!(sanitize_domain_filename("127.0.0.1"), None);
        assert_eq!(sanitize_domain_filename("localhost"), None);
        assert_eq!(sanitize_domain_filename(""), None);
    }

    #[test]
    fn test_decode_normalize_and_local_disk_cache_roundtrip() {
        let dir = std::env::temp_dir().join(format!("wss-favicon-cache-{}", Uuid::new_v4()));

        // Normalize a non-square 32x16 PNG into a clean 64x64 PNG
        let raw_png = sample_png_bytes(32, 16);
        let normalized = decode_and_normalize_favicon(&raw_png).unwrap();
        assert_eq!(&normalized[..8], PNG_MAGIC);

        let decoded = image::load_from_memory(&normalized).unwrap();
        assert_eq!(decoded.dimensions(), (64, 64));

        // Reject oversized payloads and corrupt bytes
        let oversized = vec![0u8; MAX_FAVICON_BYTES + 1];
        assert!(decode_and_normalize_favicon(&oversized).is_err());
        assert!(decode_and_normalize_favicon(b"not-an-image").is_err());

        // Save, verify 0o600 permissions on Unix, load back, convert to iced Handle, and clear
        let saved_path = save_cached_favicon_to(&dir, "2captcha.com", &normalized).unwrap();
        assert!(saved_path.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&saved_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "Cached favicon file must be 0o600");
        }
        assert_eq!(cache_entry_count_in(&dir), 1);

        let loaded = load_cached_favicon_from(&dir, "https://sub.2captcha.com/login").unwrap();
        assert_eq!(loaded, normalized);
        assert!(png_bytes_to_handle(&loaded).is_some());

        // In-memory store disk probe & negative caching
        let mut store = FaviconStore::new(dir.clone());
        assert!(store.needs_lookup("2captcha.com"));
        store.mark_disk_probe_started(&["2captcha.com".to_string(), "missing.example".to_string()]);
        store.apply_disk_probe_results(
            vec![("2captcha.com".to_string(), loaded)],
            vec!["missing.example".to_string()],
        );
        assert!(store.get_handle("2captcha.com").is_some());
        let slots = store.drain_fetch_slots();
        assert_eq!(slots, vec!["missing.example".to_string()]);
        store.record_fetch_result("missing.example".to_string(), None);
        // Negatively cached for session -> won't be requested again
        assert!(!store.needs_lookup("missing.example"));
        assert!(store.get_handle("missing.example").is_none());

        let removed = store.clear_all(false).unwrap();
        assert_eq!(removed, 1);
        assert_eq!(cache_entry_count_in(&dir), 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
