use crate::progress::{ProgressUpdate, TerminalProgress, UnitKind};
use crate::settings::DedupeMode;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use regex::Regex;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub struct FormatItem {
    pub label: &'static str,
    pub desc: &'static str,
}

pub const ENCODE_FORMATS: &[FormatItem] = &[
    FormatItem { label: "Base64", desc: "Standard Base64 encoding." },
    FormatItem { label: "Hexadecimal", desc: "Base-16 encoding." },
    FormatItem { label: "Binary", desc: "Binary representation." },
    FormatItem { label: "Octal", desc: "Octal representation." },
    FormatItem { label: "URL Encoding", desc: "URL percent-encoding." },
    FormatItem { label: "ASCII/Decimal", desc: "Numeric ASCII byte values." },
    FormatItem { label: "ROT Shift (1-25)", desc: "All 25 rotation shifts at once." },
    FormatItem { label: "Morse Code", desc: "Dots and dashes." },
    FormatItem { label: "Atbash", desc: "Reversed alphabet cipher." },
    FormatItem { label: "A1Z26", desc: "Numbers 1-26 for letters." },
    FormatItem { label: "Reverse String", desc: "Reverse the text." },
    FormatItem { label: "Leetspeak", desc: "Replace letters with numbers/symbols." },
];

pub const DECODE_FORMATS: &[FormatItem] = &[
    FormatItem { label: "SMART", desc: "Auto-detects the format and decodes it." },
    FormatItem { label: "Base64", desc: "Standard Base64 decoding." },
    FormatItem { label: "Hexadecimal", desc: "Base-16 decoding." },
    FormatItem { label: "Binary", desc: "Binary byte decoding." },
    FormatItem { label: "Octal", desc: "Octal byte decoding." },
    FormatItem { label: "URL Encoding", desc: "URL percent-decoding." },
    FormatItem { label: "ASCII/Decimal", desc: "Numeric ASCII values to text." },
    FormatItem { label: "ROT Shift (1-25)", desc: "All 25 rotation shifts at once." },
    FormatItem { label: "Morse Code", desc: "Morse dots and dashes to text." },
    FormatItem { label: "Atbash", desc: "Reversed alphabet cipher." },
    FormatItem { label: "A1Z26", desc: "Numbers 1-26 back to letters." },
    FormatItem { label: "Reverse String", desc: "Reverse the text." },
    FormatItem { label: "Leetspeak", desc: "Convert leetspeak numbers back to letters." },
];

pub struct ExtractorOption {
    pub label: &'static str,
    pub desc: &'static str,
    pub pattern: &'static str,
}

pub const EXTRACTOR_OPTIONS: &[ExtractorOption] = &[
    ExtractorOption {
        label: "Extract Emails",
        desc: "Extract email addresses from text, files, or folders.",
        pattern: r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    },
    ExtractorOption {
        label: "Extract URLs",
        desc: "Extract web URLs from text, files, or folders.",
        pattern: r#"https?://[^\s/$.?#].[^\s"'<>]*"#,
    },
    ExtractorOption {
        label: "Extract IP Addresses",
        desc: "Extract IPv4 addresses from text, files, or folders.",
        pattern: r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    },
    ExtractorOption {
        label: "Extract Secrets & API Keys",
        desc: "Scan logs, code, or folders for leaked AWS/GitHub/Stripe/OpenAI/Slack/DB/Private keys.",
        pattern: r#"(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|sk_live_[0-9a-zA-Z]{24,}|sk-[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z\-_]{35}|-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----|mongodb(?:\+srv)?://[^\s"']+|postgres(?:ql)?://[^:\s"']+:[^@\s"']+@[^\s"']+)"#,
    },
    ExtractorOption {
        label: "Extract JWT Tokens",
        desc: "Extract JSON Web Tokens (header.payload.signature) from logs, configs, or folders.",
        pattern: r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
    },
    ExtractorOption {
        label: "Extract File Hashes (MD5/SHA)",
        desc: "Extract MD5, SHA-1, SHA-256, and SHA-512 hex digests from dumps or logs.",
        pattern: r"\b(?:[0-9a-fA-F]{128}|[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b",
    },
    ExtractorOption {
        label: "Extract Phone Numbers",
        desc: "Extract phone numbers from text, files, or folders.",
        pattern: r"\+?\d{1,4}?[-.\s]?\(?\d{1,3}?\)?[-.\s]?\d{1,4}[-.\s]?\d{1,4}[-.\s]?\d{1,9}",
    },
    ExtractorOption {
        label: "Extract Hex Colors",
        desc: "Extract hex color codes from text, files, or folders.",
        pattern: r"#(?:[0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b",
    },
    ExtractorOption {
        label: "Extract Discord Invites",
        desc: "Extract Discord invite links from text, files, or folders.",
        pattern: r"(?:discord\.gg/|discord\.com/invite/)[a-zA-Z0-9]+",
    },
    ExtractorOption {
        label: "Custom Regex Extractor",
        desc: "Supply your own Rust regex pattern to scan pasted text, a file, or an entire folder.",
        pattern: "",
    },
];

const MORSE_TABLE: &[(&str, char)] = &[
    (".-", 'A'), ("-...", 'B'), ("-.-.", 'C'), ("-..", 'D'), (".", 'E'),
    ("..-.", 'F'), ("--.", 'G'), ("....", 'H'), ("..", 'I'), (".---", 'J'),
    ("-.-", 'K'), (".-..", 'L'), ("--", 'M'), ("-.", 'N'), ("---", 'O'),
    (".--.", 'P'), ("--.-", 'Q'), (".-.", 'R'), ("...", 'S'), ("-", 'T'),
    ("..-", 'U'), ("...-", 'V'), (".--", 'W'), ("-..-", 'X'), ("-.--", 'Y'),
    ("--..", 'Z'), ("-----", '0'), (".----", '1'), ("..---", '2'), ("...--", '3'),
    ("....-", '4'), (".....", '5'), ("-....", '6'), ("--...", '7'), ("---..", '8'),
    ("----.", '9'),
];

fn rot_shift_char(c: char, shift: u8) -> char {
    if c.is_ascii_lowercase() {
        let base = b'a';
        ((c as u8 - base + shift) % 26 + base) as char
    } else if c.is_ascii_uppercase() {
        let base = b'A';
        ((c as u8 - base + shift) % 26 + base) as char
    } else {
        c
    }
}

fn atbash(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_lowercase() {
                (b'z' - (c as u8 - b'a')) as char
            } else if c.is_ascii_uppercase() {
                (b'Z' - (c as u8 - b'A')) as char
            } else {
                c
            }
        })
        .collect()
}

fn a1z26_encode(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| ((c.to_ascii_lowercase() as u8) - b'a' + 1).to_string())
        .collect::<Vec<_>>()
        .join("-")
}

fn a1z26_decode(text: &str) -> String {
    text.split('-')
        .filter_map(|part| {
            let s = part.trim();
            if let Ok(n) = s.parse::<u8>() {
                if (1..=26).contains(&n) {
                    return Some((b'a' + n - 1) as char);
                }
            }
            None
        })
        .collect()
}

fn leetspeak_encode(text: &str) -> String {
    text.chars()
        .map(|c| match c.to_ascii_lowercase() {
            'a' => '4',
            'e' => '3',
            'i' | 'l' => '1',
            'o' => '0',
            's' => '5',
            't' => '7',
            _ => c,
        })
        .collect()
}

fn leetspeak_decode(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '4' => 'a',
            '3' => 'e',
            '1' => 'i',
            '0' => 'o',
            '5' => 's',
            '7' => 't',
            _ => c,
        })
        .collect()
}

fn to_morse(text: &str) -> String {
    text.to_uppercase()
        .chars()
        .map(|c| {
            MORSE_TABLE
                .iter()
                .find(|&&(_, ch)| ch == c)
                .map(|&(code, _)| code)
                .unwrap_or("/")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn from_morse(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c == '.' || c == '-' || c == '/' || c.is_whitespace())
    {
        return None;
    }
    let mut out = String::new();
    for tok in trimmed.split_whitespace() {
        if tok == "/" {
            out.push(' ');
            continue;
        }
        let found = MORSE_TABLE.iter().find(|&&(code, _)| code == tok)?;
        out.push(found.1);
    }
    Some(out)
}

fn url_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for &b in text.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn url_decode(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("Incomplete percent escape".to_string());
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                }
                _ => return Err("Invalid hex escape in URL".to_string()),
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "Invalid UTF-8 in URL decoded bytes".to_string())
}

fn binary_decode(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<String> = if trimmed.contains(' ') {
        trimmed.split_whitespace().map(|s| s.to_string()).collect()
    } else {
        trimmed
            .as_bytes()
            .chunks(8)
            .map(|c| String::from_utf8_lossy(c).to_string())
            .collect()
    };
    if parts.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(parts.len());
    for p in parts {
        if p.is_empty() || p.len() > 8 || !p.chars().all(|c| c == '0' || c == '1') {
            return None;
        }
        out.push(u8::from_str_radix(&p, 2).ok()?);
    }
    Some(String::from_utf8_lossy(&out).to_string())
}

fn octal_decode(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for p in trimmed.split_whitespace() {
        if p.len() > 3 || !p.chars().all(|c| ('0'..='7').contains(&c)) {
            return None;
        }
        let val = u16::from_str_radix(p, 8).ok()?;
        if val > 255 {
            return None;
        }
        out.push(val as u8);
    }
    if out.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(&out).to_string())
    }
}

fn ascii_decimal_decode(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for p in trimmed.split(|c: char| c.is_whitespace() || c == ',').filter(|s| !s.is_empty()) {
        if p.len() > 3 || !p.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let val = p.parse::<u16>().ok()?;
        if val > 255 {
            return None;
        }
        out.push(val as u8);
    }
    if out.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(&out).to_string())
    }
}

fn decode_hex_flexible(text: &str) -> Option<Vec<u8>> {
    let cleaned: String = text
        .trim()
        .strip_prefix("0x")
        .or_else(|| text.trim().strip_prefix("0X"))
        .unwrap_or(text.trim())
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if cleaned.is_empty() || cleaned.len() % 2 != 0 {
        return None;
    }
    hex::decode(cleaned).ok()
}

fn is_readable_text(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let printable = bytes
        .iter()
        .filter(|&&b| (32..=126).contains(&b) || b == 9 || b == 10 || b == 13)
        .count();
    (printable as f64 / bytes.len() as f64) >= 0.85
}

pub fn smart_decode(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return "Could not auto-detect format.".to_string();
    }

    let bin_rx = Regex::new(r"^[01]{8}(\s+[01]{8})*$").unwrap();
    if bin_rx.is_match(trimmed) {
        if let Some(dec) = binary_decode(trimmed) {
            return format!("Binary: {dec}");
        }
    }

    let oct_rx = Regex::new(r"^[0-7]{3}(\s+[0-7]{3})*$").unwrap();
    if oct_rx.is_match(trimmed) {
        if let Some(dec) = octal_decode(trimmed) {
            return format!("Octal: {dec}");
        }
    }

    if (trimmed.contains('.') || trimmed.contains('-'))
        && trimmed
            .chars()
            .all(|c| c == '.' || c == '-' || c == '/' || c.is_whitespace())
    {
        if let Some(dec) = from_morse(trimmed) {
            return format!("Morse: {dec}");
        }
    }

    let dec_rx = Regex::new(r"^\d{1,3}(\s+\d{1,3})+$").unwrap();
    if dec_rx.is_match(trimmed) {
        if let Some(dec) = ascii_decimal_decode(trimmed) {
            if is_readable_text(dec.as_bytes()) {
                return format!("ASCII/Decimal: {dec}");
            }
        }
    }

    if Regex::new(r"%[0-9A-Fa-f]{2}").unwrap().is_match(trimmed) {
        if let Ok(u) = url_decode(trimmed) {
            if u != trimmed {
                return format!("URL: {u}");
            }
        }
    }

    if let Some(hx) = decode_hex_flexible(trimmed) {
        if hx.len() >= 2 && is_readable_text(&hx) {
            return format!("Hex: {}", String::from_utf8_lossy(&hx));
        }
    }

    if let Ok(b64) = STANDARD.decode(trimmed) {
        if is_readable_text(&b64) {
            return format!("Base64: {}", String::from_utf8_lossy(&b64));
        }
    }

    "Could not auto-detect format.".to_string()
}

pub fn encode_text(format: &str, text: &str) -> String {
    let bytes = text.as_bytes();
    match format {
        "Base64" => STANDARD.encode(bytes),
        "Hexadecimal" => hex::encode(bytes),
        "Binary" => bytes
            .iter()
            .map(|b| format!("{b:08b}"))
            .collect::<Vec<_>>()
            .join(" "),
        "Octal" => bytes
            .iter()
            .map(|b| format!("{b:03o}"))
            .collect::<Vec<_>>()
            .join(" "),
        "URL Encoding" => url_encode(text),
        "ASCII/Decimal" => bytes
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(" "),
        "ROT Shift (1-25)" => {
            let mut out = String::new();
            for shift in 1u8..=25 {
                let shifted: String = text.chars().map(|c| rot_shift_char(c, shift)).collect();
                out.push_str(&format!("ROT{shift}: {shifted}\n"));
            }
            out
        }
        "Morse Code" => to_morse(text),
        "Atbash" => atbash(text),
        "A1Z26" => a1z26_encode(text),
        "Reverse String" => text.chars().rev().collect(),
        "Leetspeak" => leetspeak_encode(text),
        _ => "Error: Unknown format.".to_string(),
    }
}

pub fn decode_text(format: &str, text: &str) -> String {
    match format {
        "SMART" => smart_decode(text),
        "Base64" => match STANDARD.decode(text.trim()) {
            Ok(b) => String::from_utf8_lossy(&b).to_string(),
            Err(_) => "Error: Invalid Base64 input.".to_string(),
        },
        "Hexadecimal" => match decode_hex_flexible(text) {
            Some(b) => String::from_utf8_lossy(&b).to_string(),
            None => "Error: Invalid Hexadecimal input.".to_string(),
        },
        "Binary" => {
            binary_decode(text).unwrap_or_else(|| "Error: Invalid Binary input (expected 8-bit 0/1 bytes).".to_string())
        }
        "Octal" => {
            octal_decode(text).unwrap_or_else(|| "Error: Invalid Octal input (expected space-separated octal bytes).".to_string())
        }
        "URL Encoding" => url_decode(text).unwrap_or_else(|_| "Error: Invalid URL-encoded input.".to_string()),
        "ASCII/Decimal" => ascii_decimal_decode(text)
            .unwrap_or_else(|| "Error: Invalid ASCII/Decimal input (expected 0-255 values).".to_string()),
        "ROT Shift (1-25)" => {
            let mut out = String::new();
            for shift in 1u8..=25 {
                let shifted: String = text.chars().map(|c| rot_shift_char(c, shift)).collect();
                out.push_str(&format!("ROT{shift}: {shifted}\n"));
            }
            out
        }
        "Morse Code" => from_morse(text).unwrap_or_else(|| "Error: Invalid Morse Code input.".to_string()),
        "Atbash" => atbash(text),
        "A1Z26" => a1z26_decode(text),
        "Reverse String" => text.chars().rev().collect(),
        "Leetspeak" => leetspeak_decode(text),
        _ => "Error: Unknown format.".to_string(),
    }
}

fn apply_dedupe(mut matches: Vec<String>, mode: DedupeMode) -> Vec<String> {
    if mode == DedupeMode::None {
        return matches;
    }
    let mut seen = HashSet::new();
    matches.retain(|m| seen.insert(m.clone()));
    if mode == DedupeMode::UniqueSorted {
        matches.sort();
    }
    matches
}

pub fn run_extractor(
    label: &str,
    text: &str,
    dedupe: DedupeMode,
    custom_pattern: Option<&str>,
) -> Result<Vec<String>, String> {
    let pattern = if label == "Custom Regex Extractor" {
        let pat = custom_pattern.unwrap_or("").trim();
        if pat.is_empty() {
            return Err("Custom regex pattern cannot be empty.".to_string());
        }
        pat
    } else {
        EXTRACTOR_OPTIONS
            .iter()
            .find(|e| e.label == label)
            .ok_or_else(|| format!("Unknown extractor: {label}"))?
            .pattern
    };

    let rx = Regex::new(pattern).map_err(|e| format!("Invalid regex: {e}"))?;
    let raw: Vec<String> = rx
        .find_iter(text)
        .map(|m| m.as_str().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    Ok(apply_dedupe(raw, dedupe))
}

#[derive(Debug, Clone)]
pub struct DiscoveredFile {
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub size: u64,
}

pub fn collect_files_recursive(root: &Path) -> Result<Vec<DiscoveredFile>, String> {
    if !root.exists() {
        return Err(format!("Path does not exist: {}", root.display()));
    }
    if root.is_file() {
        let meta = fs::metadata(root).map_err(|e| format!("Cannot stat {}: {e}", root.display()))?;
        let name = root
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| root.display().to_string());
        return Ok(vec![DiscoveredFile {
            abs_path: root.to_path_buf(),
            rel_path: name,
            size: meta.len(),
        }]);
    }
    if !root.is_dir() {
        return Err(format!("Path is neither a file nor directory: {}", root.display()));
    }

    let mut files = Vec::new();
    for entry in WalkDir::new(root).follow_links(false).into_iter() {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let abs = entry.path().to_path_buf();
        let rel = abs
            .strip_prefix(root)
            .unwrap_or(&abs)
            .to_string_lossy()
            .replace('\\', "/");
        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
        files.push(DiscoveredFile {
            abs_path: abs,
            rel_path: rel,
            size,
        });
    }
    if files.is_empty() {
        return Err(format!("No readable files found inside {}", root.display()));
    }
    Ok(files)
}

pub fn run_batch_encode_decode(
    is_encode: bool,
    format: &str,
    files: &[DiscoveredFile],
    prog: &mut TerminalProgress,
) -> Result<(String, usize, usize), String> {
    let total_bytes: u64 = files.iter().map(|f| f.size).sum::<u64>().max(1);
    let mut completed_bytes: u64 = 0;
    let mut error_count = 0usize;
    let mut sections = Vec::with_capacity(files.len());

    for (idx, f) in files.iter().enumerate() {
        if prog.poll_cancel() {
            return Err("Operation cancelled by user.".to_string());
        }
        prog.update(
            &ProgressUpdate {
                stage_current: 1,
                stage_total: 1,
                stage_label: format!(
                    "{} {} ({}/{})",
                    if is_encode { "Encoding" } else { "Decoding" },
                    format,
                    idx + 1,
                    files.len()
                ),
                completed_units: completed_bytes,
                total_units: total_bytes,
                unit_kind: UnitKind::Bytes,
                current_item: Some(f.rel_path.clone()),
                log_line: None,
            },
            idx == 0,
        );

        let raw = fs::read(&f.abs_path)
            .map_err(|e| format!("Failed reading {}: {e}", f.abs_path.display()))?;
        let text = String::from_utf8_lossy(&raw);
        let converted = if is_encode {
            encode_text(format, &text)
        } else {
            decode_text(format, &text)
        };
        if !is_encode && converted.starts_with("Error:") {
            error_count += 1;
        }

        completed_bytes += f.size;
        if files.len() == 1 {
            prog.update(
                &ProgressUpdate {
                    stage_current: 1,
                    stage_total: 1,
                    stage_label: "Complete".to_string(),
                    completed_units: total_bytes,
                    total_units: total_bytes,
                    unit_kind: UnitKind::Bytes,
                    current_item: Some(f.rel_path.clone()),
                    log_line: Some(format!("Processed {}", f.rel_path)),
                },
                true,
            );
            return Ok((converted, 1, error_count));
        }

        sections.push(format!("=== {} ===\n{}", f.rel_path, converted));
        prog.update(
            &ProgressUpdate {
                stage_current: 1,
                stage_total: 1,
                stage_label: format!(
                    "{} {} ({}/{})",
                    if is_encode { "Encoding" } else { "Decoding" },
                    format,
                    idx + 1,
                    files.len()
                ),
                completed_units: completed_bytes,
                total_units: total_bytes,
                unit_kind: UnitKind::Bytes,
                current_item: Some(f.rel_path.clone()),
                log_line: Some(format!(
                    "{} {}",
                    if is_encode { "Encoded" } else { "Decoded" },
                    f.rel_path
                )),
            },
            idx + 1 == files.len(),
        );
    }

    Ok((sections.join("\n\n"), files.len(), error_count))
}

pub fn run_batch_extractor(
    label: &str,
    files: &[DiscoveredFile],
    dedupe: DedupeMode,
    custom_pattern: Option<&str>,
    prog: &mut TerminalProgress,
) -> Result<(Vec<String>, usize, u64), String> {
    let total_bytes: u64 = files.iter().map(|f| f.size).sum::<u64>().max(1);
    let mut completed_bytes: u64 = 0;
    let mut all_matches = Vec::new();
    let mut files_with_hits = 0usize;

    for (idx, f) in files.iter().enumerate() {
        if prog.poll_cancel() {
            return Err("Operation cancelled by user.".to_string());
        }
        prog.update(
            &ProgressUpdate {
                stage_current: 1,
                stage_total: 1,
                stage_label: format!("{label} ({}/{})", idx + 1, files.len()),
                completed_units: completed_bytes,
                total_units: total_bytes,
                unit_kind: UnitKind::Bytes,
                current_item: Some(f.rel_path.clone()),
                log_line: None,
            },
            idx == 0,
        );

        let raw = fs::read(&f.abs_path)
            .map_err(|e| format!("Failed reading {}: {e}", f.abs_path.display()))?;
        let text = String::from_utf8_lossy(&raw);
        let hits = run_extractor(label, &text, DedupeMode::None, custom_pattern)?;
        let hit_len = hits.len();
        if hit_len > 0 {
            files_with_hits += 1;
            if files.len() > 1 {
                for h in hits {
                    all_matches.push(format!("[{}] {}", f.rel_path, h));
                }
            } else {
                all_matches.extend(hits);
            }
        }
        completed_bytes += f.size;

        prog.update(
            &ProgressUpdate {
                stage_current: 1,
                stage_total: 1,
                stage_label: format!("{label} ({}/{})", idx + 1, files.len()),
                completed_units: completed_bytes,
                total_units: total_bytes,
                unit_kind: UnitKind::Bytes,
                current_item: Some(f.rel_path.clone()),
                log_line: if hit_len > 0 {
                    Some(format!("{hit_len} match(es) in {}", f.rel_path))
                } else {
                    None
                },
            },
            idx + 1 == files.len(),
        );
    }

    Ok((apply_dedupe(all_matches, dedupe), files_with_hits, total_bytes))
}
