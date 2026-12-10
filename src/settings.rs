use arboard::Clipboard;
use crossterm::style::Color;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

pub const CURRENT_VERSION: &str = "1.3.0";

pub const ASCII_BANNER: &[&str] = &[
    r"   __  __           _   _  __       ",
    r"  |  \/  |_   _ ___| |_(_)/ _|_   _ ",
    r"  | |\/| | | | / __| __| |  _| | | |",
    r"  | |  | | |_| \__ \ |_| | | | |_| |",
    r"  |_|  |_|\__, |___/\__|_|_|  \__, |",
    r"           |___/               |___/ ",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeId {
    Cyan,
    Green,
    Amber,
    Crimson,
    Blue,
    Mono,
}

impl ThemeId {
    pub const ALL: &'static [ThemeId] = &[
        ThemeId::Cyan,
        ThemeId::Green,
        ThemeId::Amber,
        ThemeId::Crimson,
        ThemeId::Blue,
        ThemeId::Mono,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            ThemeId::Cyan => "Mystify Cyan",
            ThemeId::Green => "Phosphor Green",
            ThemeId::Amber => "Amber CRT",
            ThemeId::Crimson => "Crimson Red",
            ThemeId::Blue => "Arctic Blue",
            ThemeId::Mono => "High-Contrast Mono",
        }
    }

    pub fn next(&self) -> Self {
        let idx = Self::ALL.iter().position(|t| t == self).unwrap_or(0);
        Self::ALL[(idx + 1) % Self::ALL.len()]
    }

    pub fn palette(&self) -> ThemePalette {
        match self {
            ThemeId::Cyan => ThemePalette {
                accent: Color::Rgb { r: 59, g: 206, b: 216 },
                text: Color::Rgb { r: 242, g: 242, b: 242 },
                muted: Color::Rgb { r: 128, g: 128, b: 128 },
                green: Color::Rgb { r: 22, g: 198, b: 12 },
                yellow: Color::Rgb { r: 249, g: 241, b: 165 },
                red: Color::Rgb { r: 231, g: 72, b: 86 },
                highlight_bg: Color::Rgb { r: 24, g: 52, b: 56 },
            },
            ThemeId::Green => ThemePalette {
                accent: Color::Rgb { r: 51, g: 255, b: 51 },
                text: Color::Rgb { r: 212, g: 247, b: 212 },
                muted: Color::Rgb { r: 108, g: 156, b: 108 },
                green: Color::Rgb { r: 93, g: 255, b: 93 },
                yellow: Color::Rgb { r: 216, g: 255, b: 110 },
                red: Color::Rgb { r: 255, g: 92, b: 92 },
                highlight_bg: Color::Rgb { r: 20, g: 48, b: 20 },
            },
            ThemeId::Amber => ThemePalette {
                accent: Color::Rgb { r: 255, g: 176, b: 0 },
                text: Color::Rgb { r: 255, g: 232, b: 189 },
                muted: Color::Rgb { r: 163, g: 132, b: 79 },
                green: Color::Rgb { r: 201, g: 226, b: 101 },
                yellow: Color::Rgb { r: 255, g: 217, b: 125 },
                red: Color::Rgb { r: 255, g: 107, b: 87 },
                highlight_bg: Color::Rgb { r: 54, g: 38, b: 12 },
            },
            ThemeId::Crimson => ThemePalette {
                accent: Color::Rgb { r: 255, g: 77, b: 90 },
                text: Color::Rgb { r: 247, g: 228, b: 230 },
                muted: Color::Rgb { r: 158, g: 112, b: 119 },
                green: Color::Rgb { r: 107, g: 227, b: 140 },
                yellow: Color::Rgb { r: 255, g: 210, b: 128 },
                red: Color::Rgb { r: 255, g: 110, b: 122 },
                highlight_bg: Color::Rgb { r: 58, g: 22, b: 28 },
            },
            ThemeId::Blue => ThemePalette {
                accent: Color::Rgb { r: 90, g: 169, b: 255 },
                text: Color::Rgb { r: 230, g: 239, b: 250 },
                muted: Color::Rgb { r: 115, g: 137, b: 171 },
                green: Color::Rgb { r: 77, g: 227, b: 164 },
                yellow: Color::Rgb { r: 255, g: 227, b: 143 },
                red: Color::Rgb { r: 255, g: 107, b: 120 },
                highlight_bg: Color::Rgb { r: 22, g: 38, b: 64 },
            },
            ThemeId::Mono => ThemePalette {
                accent: Color::White,
                text: Color::White,
                muted: Color::Grey,
                green: Color::Rgb { r: 217, g: 217, b: 217 },
                yellow: Color::Rgb { r: 230, g: 230, b: 230 },
                red: Color::Rgb { r: 255, g: 112, b: 112 },
                highlight_bg: Color::Rgb { r: 45, g: 45, b: 45 },
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub accent: Color,
    pub text: Color,
    pub muted: Color,
    pub green: Color,
    pub yellow: Color,
    pub red: Color,
    pub highlight_bg: Color,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DedupeMode {
    None,
    Unique,
    UniqueSorted,
}

impl DedupeMode {
    pub fn label(&self) -> &'static str {
        match self {
            DedupeMode::None => "Off (Keep All)",
            DedupeMode::Unique => "Unique Only",
            DedupeMode::UniqueSorted => "Unique + Sorted",
        }
    }

    pub fn next(&self) -> Self {
        match self {
            DedupeMode::None => DedupeMode::Unique,
            DedupeMode::Unique => DedupeMode::UniqueSorted,
            DedupeMode::UniqueSorted => DedupeMode::None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DefaultJsBundleMode {
    Ask,
    Split,
    Single,
}

impl DefaultJsBundleMode {
    pub fn label(&self) -> &'static str {
        match self {
            DefaultJsBundleMode::Ask => "Ask Every Time",
            DefaultJsBundleMode::Split => "Split (.js + .bin)",
            DefaultJsBundleMode::Single => "Single (.js)",
        }
    }

    pub fn next(&self) -> Self {
        match self {
            DefaultJsBundleMode::Ask => DefaultJsBundleMode::Split,
            DefaultJsBundleMode::Split => DefaultJsBundleMode::Single,
            DefaultJsBundleMode::Single => DefaultJsBundleMode::Ask,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MystifySettings {
    pub theme: ThemeId,
    pub show_banner: bool,
    pub show_desc_bar: bool,
    pub auto_copy: bool,
    pub auto_check_updates: bool,
    pub shred_passes: u8,
    pub extractor_dedupe: DedupeMode,
    pub default_js_bundle: DefaultJsBundleMode,
    pub default_ports: String,
}

impl Default for MystifySettings {
    fn default() -> Self {
        Self {
            theme: ThemeId::Cyan,
            show_banner: true,
            show_desc_bar: true,
            auto_copy: false,
            auto_check_updates: false,
            shred_passes: 3,
            extractor_dedupe: DedupeMode::None,
            default_js_bundle: DefaultJsBundleMode::Ask,
            default_ports: "21, 22, 80, 443, 3389, 8080, 25565".to_string(),
        }
    }
}

impl MystifySettings {
    pub fn sanitize(mut self) -> Self {
        if self.shred_passes != 1 && self.shred_passes != 3 && self.shred_passes != 7 {
            self.shred_passes = 3;
        }
        let trimmed_ports = self.default_ports.trim();
        if trimmed_ports.is_empty() {
            self.default_ports = Self::default().default_ports;
        } else {
            self.default_ports = trimmed_ports.chars().take(200).collect();
        }
        self
    }

    pub fn next_shred_passes(&self) -> u8 {
        match self.shred_passes {
            1 => 3,
            3 => 7,
            _ => 1,
        }
    }
}

pub fn settings_file_path() -> PathBuf {
    if let Some(mut dir) = dirs::config_dir() {
        dir.push("mystify");
        if fs::create_dir_all(&dir).is_ok() {
            dir.push("mystify_settings.json");
            return dir;
        }
    }
    PathBuf::from("mystify_settings.json")
}

pub fn load_settings() -> MystifySettings {
    let path = settings_file_path();
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(parsed) = serde_json::from_str::<MystifySettings>(&raw) {
            return parsed.sanitize();
        }
    }
    MystifySettings::default()
}

pub fn save_settings(settings: &MystifySettings) -> Result<(), String> {
    let path = settings_file_path();
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let json = serde_json::to_string_pretty(settings)
        .map_err(|e| format!("Failed to serialize settings: {e}"))?;
    fs::write(&path, json).map_err(|e| format!("Failed to write settings to {}: {e}", path.display()))
}

pub fn copy_to_clipboard(text: &str) -> Result<(), String> {
    let mut cb = Clipboard::new().map_err(|e| format!("Clipboard unavailable: {e}"))?;
    cb.set_text(text.to_string())
        .map_err(|e| format!("Failed to copy to clipboard: {e}"))
}
