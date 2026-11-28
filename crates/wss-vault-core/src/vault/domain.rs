use url::Url;

/// Common multi-part public suffixes so `extract_registrable_domain` keeps the true
/// registrable root domain (e.g. `accounts.digitallocker.gov.in` -> `digitallocker.gov.in`).
const MULTI_PART_PUBLIC_SUFFIXES: &[&str] = &[
    // India
    "co.in", "gov.in", "org.in", "net.in", "ac.in", "edu.in", "nic.in", "res.in", "gen.in",
    "firm.in", "ind.in",
    // UK
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk",
    // Australia / New Zealand
    "com.au", "net.au", "org.au", "edu.au", "gov.au", "co.nz", "net.nz", "org.nz", "govt.nz",
    // Japan / Korea / East & SE Asia
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp", "ed.jp", "co.kr", "or.kr", "go.kr", "ne.kr",
    "com.sg", "org.sg", "gov.sg", "edu.sg", "com.hk", "org.hk", "gov.hk", "edu.hk", "com.tw",
    "org.tw", "gov.tw", "edu.tw", "com.cn", "net.cn", "org.cn", "gov.cn", "com.my", "com.ph",
    "co.id", "co.th", "com.vn",
    // Americas / Europe / Middle East / Africa
    "com.br", "net.br", "org.br", "gov.br", "edu.br", "com.mx", "org.mx", "gob.mx", "com.ar",
    "com.co", "com.tr", "org.tr", "gov.tr", "com.ua", "com.pl", "com.pk", "co.za", "org.za",
    "gov.za", "co.il", "eu.org",
];

/// Common auth/app/subdomain prefixes that should never contribute the first monogram letter
/// when a hostname or domain-like title is abbreviated.
const SUBDOMAIN_NOISE_PREFIXES: &[&str] = &[
    "www",
    "account",
    "accounts",
    "auth",
    "login",
    "signin",
    "sign-in",
    "sso",
    "id",
    "my",
    "app",
    "portal",
    "dashboard",
    "console",
    "mail",
    "web",
    "m",
    "mobile",
    "secure",
    "oauth",
    "identity",
    "myaccount",
];

/// Parses a URL or host-like string and returns the cleaned registrable root domain (eTLD+1),
/// e.g.:
/// - `"https://accounts.google.com/signin"` -> `Some("google.com")`
/// - `"account.proton.me"` -> `Some("proton.me")`
/// - `"algo-one.greythr.com"` -> `Some("greythr.com")`
/// - `"accounts.digitallocker.gov.in"` -> `Some("digitallocker.gov.in")`
///
/// Rejects raw IP addresses, single-label local hostnames, email addresses, and non-domain titles.
pub fn extract_registrable_domain(url_or_title: &str) -> Option<String> {
    let raw = url_or_title
        .trim()
        .trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | '<' | '>' | '"' | '\'' | ','));
    if raw.is_empty() || raw.contains(char::is_whitespace) {
        return None;
    }

    // Do not confuse bare email addresses (e.g. `user@proton.me`) with URLs.
    if !raw.contains("://") && raw.contains('@') {
        return None;
    }

    let parsed = if raw.contains("://") {
        Url::parse(raw).ok()?
    } else {
        // Must contain a dot to be a bare hostname / URL without scheme.
        if !raw.contains('.') {
            return None;
        }
        Url::parse(&format!("https://{raw}")).ok()?
    };

    match parsed.scheme() {
        "http" | "https" => {}
        _ => return None,
    }

    let host = match parsed.host()? {
        url::Host::Domain(d) => d.trim_end_matches('.').to_ascii_lowercase(),
        url::Host::Ipv4(_) | url::Host::Ipv6(_) => return None,
    };

    normalize_registrable_host(&host)
}

/// Normalizes a lowercase ASCII hostname (already parsed) into its registrable root domain.
pub fn normalize_registrable_host(host: &str) -> Option<String> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return None;
    }

    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return None;
    }

    // Validate every DNS label.
    for &label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return None;
        }
    }

    // Reject numeric-only TLDs (e.g., malformed IPs) and single-char TLDs.
    let tld = *labels.last()?;
    if tld.len() < 2
        || !(tld.bytes().all(|b| b.is_ascii_lowercase()) || tld.starts_with("xn--"))
    {
        return None;
    }

    // Check for multi-part public suffix (last 2 labels).
    let last_two = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
    let suffix_label_count = if MULTI_PART_PUBLIC_SUFFIXES.contains(&last_two.as_str()) {
        2
    } else {
        1
    };

    if labels.len() <= suffix_label_count {
        // Input is just a public suffix itself (e.g. "gov.in" or "co.uk").
        return None;
    }

    // Strip leading common auth/app prefixes first if we have extra labels beyond eTLD+1,
    // and ultimately return the clean registrable root domain (eTLD+1).
    let mut start = 0usize;
    while labels.len() - start > suffix_label_count + 1
        && SUBDOMAIN_NOISE_PREFIXES.contains(&labels[start])
    {
        start += 1;
    }

    // Reduce any remaining tenant/app subdomains (like `algo-one.greythr.com`) to eTLD+1.
    let registrable_start = labels.len() - (suffix_label_count + 1);
    let final_start = start.max(registrable_start);
    Some(labels[final_start..].join("."))
}

/// Returns the primary brand label of a registrable domain (e.g. `"digitallocker.gov.in"` -> `"digitallocker"`).
pub fn registrable_brand_label(domain: &str) -> Option<&str> {
    domain.split('.').next().filter(|s| !s.is_empty())
}

/// Computes a smart 2-character monogram for an item badge, skipping auth/app subdomain prefixes
/// (`account.`, `accounts.`, `www.`, `login.`, `auth.`, etc.) and using the cleaned brand/domain name.
///
/// Examples:
/// - `("accounts.google.com", Some("https://accounts.google.com/signin"))` -> `"GO"`
/// - `("account.mongodb.com", None)` -> `"MO"`
/// - `("accounts.razorpay.com", None)` -> `"RA"`
/// - `("accounts.digitallocker.gov.in", None)` -> `"DI"`
/// - `("2captcha.com", None)` -> `"2C"`
/// - `("GitHub", Some("https://github.com"))` -> `"GH"`
pub fn smart_monogram(title: &str, primary_url: Option<&str>) -> String {
    let trimmed_title = title.trim();

    // 1. If the title itself is a URL or domain/hostname, derive directly from its registrable brand label.
    if let Some(domain) = extract_registrable_domain(trimmed_title) {
        if let Some(brand) = registrable_brand_label(&domain) {
            return abbreviate_brand_token(brand);
        }
    }

    // 2. If the title is empty, fall back to primary_url's registrable brand label.
    if trimmed_title.is_empty() {
        if let Some(domain) = primary_url.and_then(extract_registrable_domain) {
            if let Some(brand) = registrable_brand_label(&domain) {
                return abbreviate_brand_token(brand);
            }
        }
        return "VA".to_string();
    }

    // 3. Split human title into alphanumeric words, stripping leading subdomain-like noise words
    //    when another meaningful word follows (e.g. "Account Google" -> "Google").
    let words: Vec<&str> = trimmed_title
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();

    if words.is_empty() {
        if let Some(domain) = primary_url.and_then(extract_registrable_domain) {
            if let Some(brand) = registrable_brand_label(&domain) {
                return abbreviate_brand_token(brand);
            }
        }
        return "VA".to_string();
    }

    let mut meaningful: Vec<&str> = words.clone();
    while meaningful.len() > 1
        && SUBDOMAIN_NOISE_PREFIXES.contains(&meaningful[0].to_ascii_lowercase().as_str())
    {
        meaningful.remove(0);
    }

    let raw = if meaningful.len() >= 2 {
        let a = meaningful[0].chars().next().unwrap_or('?');
        let b = meaningful[1].chars().next().unwrap_or('?');
        format!("{a}{b}")
    } else {
        abbreviate_brand_token(meaningful[0])
    };

    raw.to_uppercase()
}

/// Abbreviates a single brand token to 2 uppercase characters:
/// - Preserves CamelCase brand initials like `"GitHub"` -> `"GH"`, `"PayPal"` -> `"PP"`, `"YouTube"` -> `"YT"`.
/// - Otherwise takes the first two alphanumeric characters (`"google"` -> `"GO"`, `"2captcha"` -> `"2C"`).
fn abbreviate_brand_token(token: &str) -> String {
    let chars: Vec<char> = token.chars().filter(|c| c.is_alphanumeric()).collect();
    if chars.is_empty() {
        return "VA".to_string();
    }
    if chars.len() == 1 {
        return chars[0].to_uppercase().to_string();
    }

    // Detect intentional CamelCase (e.g. GitHub, PayPal, OneDrive, LinkedIn, MongoDB)
    // where the word starts with an uppercase letter, has at least one lowercase letter,
    // and then has a subsequent uppercase letter.
    if chars[0].is_uppercase() {
        let mut saw_lower = false;
        for &ch in &chars[1..] {
            if ch.is_lowercase() {
                saw_lower = true;
            } else if saw_lower && ch.is_uppercase() {
                return format!("{}{}", chars[0], ch).to_uppercase();
            }
        }
    }

    format!("{}{}", chars[0], chars[1]).to_uppercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_registrable_domain_strips_subdomains_and_handles_multipart_suffixes() {
        assert_eq!(
            extract_registrable_domain("https://accounts.google.com/signin/v2"),
            Some("google.com".to_string())
        );
        assert_eq!(
            extract_registrable_domain("account.proton.me"),
            Some("proton.me".to_string())
        );
        assert_eq!(
            extract_registrable_domain("account.mongodb.com"),
            Some("mongodb.com".to_string())
        );
        assert_eq!(
            extract_registrable_domain("accounts.hetzner.com"),
            Some("hetzner.com".to_string())
        );
        assert_eq!(
            extract_registrable_domain("accounts.firefox.com"),
            Some("firefox.com".to_string())
        );
        assert_eq!(
            extract_registrable_domain("accounts.razorpay.com"),
            Some("razorpay.com".to_string())
        );
        assert_eq!(
            extract_registrable_domain("account.xiaomi.com"),
            Some("xiaomi.com".to_string())
        );
        assert_eq!(
            extract_registrable_domain("algo-one.greythr.com"),
            Some("greythr.com".to_string())
        );
        assert_eq!(
            extract_registrable_domain("accounts.digitallocker.gov.in"),
            Some("digitallocker.gov.in".to_string())
        );
        assert_eq!(
            extract_registrable_domain("https://login.portal.example.co.uk/auth?next=/"),
            Some("example.co.uk".to_string())
        );
        assert_eq!(
            extract_registrable_domain("https://2captcha.com/enterpage"),
            Some("2captcha.com".to_string())
        );
        assert_eq!(
            extract_registrable_domain("app.linear.app"),
            Some("linear.app".to_string())
        );
        assert_eq!(
            extract_registrable_domain("my.id.me"),
            Some("id.me".to_string())
        );

        // Reject non-domains, IPs, emails, and bare public suffixes
        assert_eq!(extract_registrable_domain("GitHub"), None);
        assert_eq!(extract_registrable_domain("My Personal Bank"), None);
        assert_eq!(extract_registrable_domain("user@proton.me"), None);
        assert_eq!(extract_registrable_domain("http://192.168.1.1/admin"), None);
        assert_eq!(extract_registrable_domain("http://localhost:8080"), None);
        assert_eq!(extract_registrable_domain("gov.in"), None);
        assert_eq!(extract_registrable_domain(""), None);
    }

    #[test]
    fn test_smart_monogram_avoids_account_prefix_and_preserves_brand_initials() {
        assert_eq!(
            smart_monogram("accounts.google.com", Some("https://accounts.google.com/signin")),
            "GO"
        );
        assert_eq!(
            smart_monogram("account.mongodb.com", Some("https://account.mongodb.com")),
            "MO"
        );
        assert_eq!(
            smart_monogram("accounts.razorpay.com", Some("https://accounts.razorpay.com")),
            "RA"
        );
        assert_eq!(
            smart_monogram(
                "accounts.digitallocker.gov.in",
                Some("https://accounts.digitallocker.gov.in")
            ),
            "DI"
        );
        assert_eq!(smart_monogram("account.proton.me", None), "PR");
        assert_eq!(smart_monogram("accounts.hetzner.com", None), "HE");
        assert_eq!(smart_monogram("accounts.firefox.com", None), "FI");
        assert_eq!(smart_monogram("account.xiaomi.com", None), "XI");
        assert_eq!(smart_monogram("algo-one.greythr.com", None), "GR");
        assert_eq!(
            smart_monogram("2captcha.com", Some("https://2captcha.com")),
            "2C"
        );
        assert_eq!(smart_monogram("GitHub", Some("https://github.com")), "GH");
        assert_eq!(smart_monogram("PayPal", None), "PP");
        assert_eq!(smart_monogram("HDFC Bank", None), "HB");
        assert_eq!(smart_monogram("", Some("https://accounts.google.com")), "GO");
        assert_eq!(smart_monogram("", None), "VA");
    }
}
