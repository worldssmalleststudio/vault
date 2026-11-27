use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rand::Rng;
use serde::{Deserialize, Serialize};

use crate::crypto::wordlist::WORDLIST;
use crate::error::VaultError;

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const LOWER_NO_AMBIG: &str = "abcdefghjkmnpqrstuvwxyz";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const UPPER_NO_AMBIG: &str = "ABCDEFGHJKMNPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const DIGITS_NO_AMBIG: &str = "23456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{};:,.?/";
const SYMBOLS_NO_AMBIG: &str = "!@#$%^&*-_=+?:.";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_ambiguous: bool,
}

impl Default for PasswordOptions {
    fn default() -> Self {
        Self {
            length: 20,
            uppercase: true,
            lowercase: true,
            digits: true,
            symbols: true,
            avoid_ambiguous: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassphraseOptions {
    pub word_count: usize,
    pub separator: String,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PassphraseOptions {
    fn default() -> Self {
        Self {
            word_count: 5,
            separator: "-".to_string(),
            capitalize: true,
            include_number: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordStrength {
    pub entropy_bits: f64,
    pub score: u8,
    pub label: String,
    pub feedback: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedSecret {
    pub value: String,
    pub strength: PasswordStrength,
}

pub fn generate_password(options: &PasswordOptions) -> Result<GeneratedSecret, VaultError> {
    let length = options.length.clamp(12, 64);

    let mut sets: Vec<Vec<char>> = Vec::new();
    if options.lowercase {
        sets.push(
            if options.avoid_ambiguous {
                LOWER_NO_AMBIG
            } else {
                LOWER
            }
            .chars()
            .collect(),
        );
    }
    if options.uppercase {
        sets.push(
            if options.avoid_ambiguous {
                UPPER_NO_AMBIG
            } else {
                UPPER
            }
            .chars()
            .collect(),
        );
    }
    if options.digits {
        sets.push(
            if options.avoid_ambiguous {
                DIGITS_NO_AMBIG
            } else {
                DIGITS
            }
            .chars()
            .collect(),
        );
    }
    if options.symbols {
        sets.push(
            if options.avoid_ambiguous {
                SYMBOLS_NO_AMBIG
            } else {
                SYMBOLS
            }
            .chars()
            .collect(),
        );
    }

    if sets.is_empty() {
        return Err(VaultError::Validation(
            "Select at least one character class for password generation".to_string(),
        ));
    }

    let pool: Vec<char> = sets.iter().flat_map(|s| s.iter().copied()).collect();
    let mut chars: Vec<char> = Vec::with_capacity(length);
    let mut rng = OsRng;

    // Guarantee at least one character from each selected class
    for set in &sets {
        let idx = rng.gen_range(0..set.len());
        chars.push(set[idx]);
    }

    while chars.len() < length {
        let idx = rng.gen_range(0..pool.len());
        chars.push(pool[idx]);
    }

    chars.shuffle(&mut rng);
    let value: String = chars.into_iter().collect();
    let pool_size = pool.len() as f64;
    let entropy_bits = (length as f64) * pool_size.log2();
    let strength = strength_from_entropy(entropy_bits, &value);

    Ok(GeneratedSecret { value, strength })
}

pub fn generate_passphrase(options: &PassphraseOptions) -> Result<GeneratedSecret, VaultError> {
    let word_count = options.word_count.clamp(4, 8);
    let mut rng = OsRng;
    let mut words: Vec<String> = Vec::with_capacity(word_count);

    for _ in 0..word_count {
        let idx = rng.gen_range(0..WORDLIST.len());
        let raw = WORDLIST[idx];
        let word = if options.capitalize {
            let mut c = raw.chars();
            match c.next() {
                None => String::new(),
                Some(first) => first.to_uppercase().collect::<String>() + c.as_str(),
            }
        } else {
            raw.to_string()
        };
        words.push(word);
    }

    let mut extra_bits = 0.0_f64;
    if options.include_number {
        let target_idx = rng.gen_range(0..words.len());
        let num: u32 = rng.gen_range(10..100);
        words[target_idx].push_str(&num.to_string());
        extra_bits += (90.0_f64 * (word_count as f64)).log2();
    }

    let value = words.join(&options.separator);
    let base_bits = (word_count as f64) * (WORDLIST.len() as f64).log2();
    let entropy_bits = base_bits + extra_bits;
    let strength = strength_from_entropy(entropy_bits, &value);

    Ok(GeneratedSecret { value, strength })
}

pub fn evaluate_password_strength(password: &str) -> PasswordStrength {
    if password.is_empty() {
        return PasswordStrength {
            entropy_bits: 0.0,
            score: 0,
            label: "weak".to_string(),
            feedback: vec!["Enter a password or passphrase.".to_string()],
        };
    }

    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_symbol = password
        .chars()
        .any(|c| !c.is_ascii_alphanumeric() && !c.is_whitespace());
    let has_space = password.chars().any(|c| c.is_whitespace());

    let mut charset = 0u32;
    if has_lower {
        charset += 26;
    }
    if has_upper {
        charset += 26;
    }
    if has_digit {
        charset += 10;
    }
    if has_symbol {
        charset += 32;
    }
    if has_space {
        charset += 1;
    }
    if charset == 0 {
        charset = 26;
    }

    let char_count = password.chars().count();
    let unique_count = {
        let mut chars: Vec<char> = password.chars().collect();
        chars.sort_unstable();
        chars.dedup();
        chars.len()
    };

    // Discount repeated-character passwords slightly
    let uniqueness_factor = (unique_count as f64 / char_count as f64).clamp(0.35, 1.0);
    let entropy_bits = (char_count as f64) * (charset as f64).log2() * uniqueness_factor;

    strength_from_entropy(entropy_bits, password)
}

fn strength_from_entropy(entropy_bits: f64, password: &str) -> PasswordStrength {
    let rounded = (entropy_bits * 10.0).round() / 10.0;
    let score = ((entropy_bits / 110.0) * 100.0).clamp(0.0, 100.0).round() as u8;
    let label = if entropy_bits < 36.0 {
        "weak"
    } else if entropy_bits < 55.0 {
        "fair"
    } else if entropy_bits < 75.0 {
        "good"
    } else if entropy_bits < 95.0 {
        "strong"
    } else {
        "excellent"
    }
    .to_string();

    let mut feedback = Vec::new();
    if password.chars().count() < 12 {
        feedback.push("Use at least 12 characters (16+ recommended).".to_string());
    }
    if !password.chars().any(|c| c.is_ascii_uppercase()) {
        feedback.push("Add uppercase letters to increase search space.".to_string());
    }
    if !password.chars().any(|c| c.is_ascii_digit()) {
        feedback.push("Add digits or use a longer multi-word passphrase.".to_string());
    }
    if !password
        .chars()
        .any(|c| !c.is_ascii_alphanumeric())
    {
        feedback.push("Add symbols or separators for extra entropy.".to_string());
    }

    PasswordStrength {
        entropy_bits: rounded,
        score,
        label,
        feedback,
    }
}
