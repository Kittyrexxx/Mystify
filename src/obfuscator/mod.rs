pub mod js_vm;
pub mod lua_vm;
pub mod ps1_bat;

use crate::progress::{ProgressUpdate, TerminalProgress, UnitKind};
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use rand::{Rng, RngCore};

pub const EARLY_STAGE_OBFUSCATOR_NOTICE: &str = "Notice: Mystify's Code Obfuscator & Custom VM engines are still early-stage—please test your compiled outputs before deploying to production.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObfuscateTarget {
    Js,
    Ps1,
    Bat,
    Lua,
}

impl ObfuscateTarget {
    pub fn ext(&self) -> &'static str {
        match self {
            ObfuscateTarget::Js => "js",
            ObfuscateTarget::Ps1 => "ps1",
            ObfuscateTarget::Bat => "bat",
            ObfuscateTarget::Lua => "lua",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            ObfuscateTarget::Js => "JavaScript (.js)",
            ObfuscateTarget::Ps1 => "PowerShell (.ps1)",
            ObfuscateTarget::Bat => "Windows Batch (.bat)",
            ObfuscateTarget::Lua => "Lua (.lua)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObfuscateMode {
    Hardened,
    AesLocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObfuscateBundleMode {
    Split,
    Single,
}

#[derive(Debug, Clone)]
pub struct ObfuscateStats {
    pub original_bytes: usize,
    pub output_bytes: usize,
    pub payload_bytes: Option<usize>,
    pub payload_entropy_bits: Option<f64>,
    pub entropy_bits: f64,
    pub identifiers_mangled: usize,
    pub strings_encrypted: usize,
    pub control_blocks: usize,
    pub passes_applied: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ObfuscateResult {
    pub obfuscated: String,
    pub payload_bytes: Option<Vec<u8>>,
    pub payload_filename: Option<String>,
    pub payload_hex_preview: Option<String>,
    pub stats: ObfuscateStats,
}

pub fn random_hex(num_bytes: usize) -> String {
    let mut b = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

pub fn rand_inclusive(min: usize, max: usize) -> usize {
    OsRng.gen_range(min..=max)
}

pub fn shuffle_vec<T>(mut v: Vec<T>) -> Vec<T> {
    v.shuffle(&mut OsRng);
    v
}

pub fn compute_entropy_bytes(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0f64;
    for c in counts {
        if c == 0 {
            continue;
        }
        let p = c as f64 / len;
        ent -= p * p.log2();
    }
    (ent * 100.0).round() / 100.0
}

pub fn random_case(word: &str) -> String {
    word.chars()
        .map(|ch| {
            if OsRng.gen_bool(0.5) {
                ch.to_ascii_lowercase()
            } else {
                ch.to_ascii_uppercase()
            }
        })
        .collect()
}

pub fn format_hex_preview(bytes: &[u8], max_bytes: usize) -> String {
    let limit = bytes.len().min(max_bytes);
    let mut lines = Vec::new();
    for off in (0..limit).step_by(16) {
        let row = &bytes[off..limit.min(off + 16)];
        let hex_parts: String = row
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        let ascii: String = row
            .iter()
            .map(|&b| if (32..=126).contains(&b) { b as char } else { '.' })
            .collect();
        lines.push(format!("{off:04x}  {hex_parts:<47}  |{ascii}|"));
    }
    if bytes.len() > max_bytes {
        lines.push(format!("... ({} more encrypted bytes)", bytes.len() - max_bytes));
    }
    lines.join("\n")
}

pub fn run_obfuscation(
    target: ObfuscateTarget,
    mode: ObfuscateMode,
    bundle_mode: ObfuscateBundleMode,
    source: &str,
    passphrase: Option<&str>,
    prog: &mut TerminalProgress,
) -> Result<ObfuscateResult, String> {
    if source.trim().is_empty() {
        return Err("Source script cannot be empty.".to_string());
    }
    let pass = passphrase.unwrap_or("").trim();
    if mode == ObfuscateMode::AesLocked && pass.chars().count() < 4 {
        return Err("Passphrase must be at least 4 characters for AES-256 locked mode.".to_string());
    }

    let src_bytes = source.len();
    let line_count = source.lines().count();

    prog.update(
        &ProgressUpdate {
            stage_current: 1,
            stage_total: 4,
            stage_label: format!("Validating & tokenizing .{} source", target.ext()),
            completed_units: 1,
            total_units: 4,
            unit_kind: UnitKind::Steps,
            current_item: Some(format!("{src_bytes} bytes")),
            log_line: Some(format!("Parsed {line_count} lines ({src_bytes} B)")),
        },
        true,
    );
    if prog.poll_cancel() {
        return Err("Obfuscation cancelled by user.".to_string());
    }

    prog.update(
        &ProgressUpdate {
            stage_current: 2,
            stage_total: 4,
            stage_label: format!(
                "Compiling .{} {}obfuscation passes",
                target.ext(),
                if mode == ObfuscateMode::AesLocked {
                    "AES-256 locked "
                } else {
                    ""
                }
            ),
            completed_units: 2,
            total_units: 4,
            unit_kind: UnitKind::Steps,
            current_item: Some(target.label().to_string()),
            log_line: None,
        },
        true,
    );

    let result = match target {
        ObfuscateTarget::Ps1 => match mode {
            ObfuscateMode::Hardened => ps1_bat::obfuscate_powershell_hardened(source),
            ObfuscateMode::AesLocked => ps1_bat::obfuscate_powershell_aes_locked(source, pass)?,
        },
        ObfuscateTarget::Bat => match mode {
            ObfuscateMode::Hardened => ps1_bat::obfuscate_batch_hardened(source),
            ObfuscateMode::AesLocked => ps1_bat::obfuscate_batch_aes_locked(source, pass)?,
        },
        ObfuscateTarget::Lua => lua_vm::obfuscate_lua_via_vm(
            source,
            if mode == ObfuscateMode::AesLocked {
                Some(pass)
            } else {
                None
            },
        )?,
        ObfuscateTarget::Js => js_vm::obfuscate_js_via_vm(
            source,
            bundle_mode,
            if mode == ObfuscateMode::AesLocked {
                Some(pass)
            } else {
                None
            },
        )?,
    };

    prog.update(
        &ProgressUpdate {
            stage_current: 3,
            stage_total: 4,
            stage_label: "Verifying output entropy & packing runtime".to_string(),
            completed_units: 3,
            total_units: 4,
            unit_kind: UnitKind::Steps,
            current_item: Some(format!(
                "{} B ({:.2} b/B)",
                result.stats.output_bytes, result.stats.entropy_bits
            )),
            log_line: Some(format!(
                "Applied {} passes ({} mangled symbols, {} encrypted strings)",
                result.stats.passes_applied.len(),
                result.stats.identifiers_mangled,
                result.stats.strings_encrypted
            )),
        },
        true,
    );

    prog.update(
        &ProgressUpdate {
            stage_current: 4,
            stage_total: 4,
            stage_label: "Obfuscation build complete".to_string(),
            completed_units: 4,
            total_units: 4,
            unit_kind: UnitKind::Steps,
            current_item: Some(target.label().to_string()),
            log_line: None,
        },
        true,
    );

    Ok(result)
}
