use crate::settings::{MystifySettings, ThemePalette, ASCII_BANNER, CURRENT_VERSION};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::style::Color;
use crossterm::terminal;
use std::fmt::Write as FmtWrite;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

#[cfg(windows)]
pub fn enable_ansi_support() {
    type Handle = *mut core::ffi::c_void;
    const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5; // (DWORD)-11
    const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;

    extern "system" {
        fn GetStdHandle(n_std_handle: u32) -> Handle;
        fn GetConsoleMode(h_console_handle: Handle, lp_mode: *mut u32) -> i32;
        fn SetConsoleMode(h_console_handle: Handle, dw_mode: u32) -> i32;
    }

    unsafe {
        let handle = GetStdHandle(STD_OUTPUT_HANDLE);
        if !handle.is_null() && handle != (-1isize as Handle) {
            let mut mode: u32 = 0;
            if GetConsoleMode(handle, &mut mode) != 0 {
                let _ = SetConsoleMode(handle, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            }
        }
    }
}

#[cfg(not(windows))]
pub fn enable_ansi_support() {}

pub struct RawModeGuard;

impl RawModeGuard {
    pub fn enter() -> io::Result<Self> {
        enable_ansi_support();
        terminal::enable_raw_mode()?;
        Ok(Self)
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = stdout.write_all(b"\x1b[0m\x1b[?25h");
        let _ = stdout.flush();
    }
}

#[derive(Debug, Clone)]
pub struct MenuItem {
    pub label: String,
    pub desc: String,
}

impl MenuItem {
    pub fn new(label: &str, desc: &str) -> Self {
        Self {
            label: label.to_string(),
            desc: desc.to_string(),
        }
    }
}

fn ansi_fg(c: Color) -> String {
    match c {
        Color::Rgb { r, g, b } => format!("\x1b[38;2;{r};{g};{b}m"),
        Color::White => "\x1b[97m".to_string(),
        Color::Grey => "\x1b[37m".to_string(),
        _ => "\x1b[39m".to_string(),
    }
}

fn ansi_bg(c: Color) -> String {
    match c {
        Color::Rgb { r, g, b } => format!("\x1b[48;2;{r};{g};{b}m"),
        _ => "\x1b[49m".to_string(),
    }
}

pub fn hard_clear() {
    enable_ansi_support();
    let mut stdout = io::stdout();
    let _ = stdout.write_all(b"\x1b[0m\x1b[2J\x1b[1;1H");
    let _ = stdout.flush();
}

fn write_frame(frame: &str) {
    let mut stdout = io::stdout();
    let _ = stdout.write_all(frame.as_bytes());
    let _ = stdout.flush();
}

fn drain_pending_keys() {
    while event::poll(Duration::from_millis(0)).unwrap_or(false) {
        let _ = event::read();
    }
}

fn without_raw_mode<F, R>(f: F) -> R
where
    F: FnOnce() -> R,
{
    let _ = terminal::disable_raw_mode();
    let mut stdout = io::stdout();
    let _ = stdout.write_all(b"\x1b[0m\x1b[?25h");
    let _ = stdout.flush();
    let res = f();
    enable_ansi_support();
    let _ = terminal::enable_raw_mode();
    drain_pending_keys();
    hard_clear();
    res
}

pub fn pick_file(title: &str) -> Option<PathBuf> {
    hard_clear();
    let mut frame = String::new();
    let _ = write!(
        frame,
        "\x1b[H\x1b[96m  === {title} ===\x1b[K\r\n\x1b[K\r\n\x1b[93m  Opening native file picker...\x1b[0m\x1b[K\r\n\x1b[J"
    );
    write_frame(&frame);
    without_raw_mode(|| rfd::FileDialog::new().set_title(title).pick_file())
}

pub fn pick_folder(title: &str) -> Option<PathBuf> {
    hard_clear();
    let mut frame = String::new();
    let _ = write!(
        frame,
        "\x1b[H\x1b[96m  === {title} ===\x1b[K\r\n\x1b[K\r\n\x1b[93m  Opening native folder picker...\x1b[0m\x1b[K\r\n\x1b[J"
    );
    write_frame(&frame);
    without_raw_mode(|| rfd::FileDialog::new().set_title(title).pick_folder())
}

pub fn pick_save_file(title: &str, default_name: &str) -> Option<PathBuf> {
    hard_clear();
    let mut frame = String::new();
    let _ = write!(
        frame,
        "\x1b[H\x1b[96m  === {title} ===\x1b[K\r\n\x1b[K\r\n\x1b[93m  Opening native Save As dialog...\x1b[0m\x1b[K\r\n\x1b[J"
    );
    write_frame(&frame);
    without_raw_mode(|| {
        rfd::FileDialog::new()
            .set_title(title)
            .set_file_name(default_name)
            .save_file()
    })
}

pub fn show_menu(
    title: &str,
    items: &[MenuItem],
    settings: &MystifySettings,
    status_line: Option<&str>,
    selected_hint: usize,
) -> Option<usize> {
    let palette = settings.theme.palette();
    let c_accent = ansi_fg(palette.accent);
    let c_text = ansi_fg(palette.text);
    let c_muted = ansi_fg(palette.muted);
    let c_yellow = ansi_fg(palette.yellow);
    let c_red = ansi_fg(palette.red);
    let c_hl_bg = ansi_bg(palette.highlight_bg);

    let mut selected = selected_hint.min(items.len().saturating_sub(1));
    let mut filter = String::new();

    // Clear screen ONCE before entering menu loop (1.2.1 flicker-free method).
    let _ = io::stdout().write_all(b"\x1b[?25l\x1b[2J\x1b[1;1H");
    let _ = io::stdout().flush();

    loop {
        let filtered: Vec<usize> = if filter.is_empty() {
            (0..items.len()).collect()
        } else {
            let needle = filter.to_lowercase();
            items
                .iter()
                .enumerate()
                .filter(|(_, it)| {
                    it.label.to_lowercase().contains(&needle)
                        || it.desc.to_lowercase().contains(&needle)
                })
                .map(|(i, _)| i)
                .collect()
        };

        if filtered.is_empty() {
            selected = 0;
        } else if selected >= filtered.len() {
            selected = filtered.len() - 1;
        }

        let (cols, rows) = terminal::size().unwrap_or((90, 28));
        let max_w = (cols as usize).max(40);

        let mut frame = String::with_capacity(4096);
        frame.push_str("\x1b[H");

        if settings.show_banner {
            for line in ASCII_BANNER {
                let _ = write!(frame, "{c_accent}  {line}\x1b[K\r\n");
            }
            let _ = write!(
                frame,
                "{c_muted}  Mystify v{CURRENT_VERSION}  |  Native Security, Obfuscation & Toolkit\x1b[K\r\n\x1b[K\r\n"
            );
        }

        let _ = write!(
            frame,
            "{c_accent}  > {title}\x1b[K\r\n{c_muted}  [Up/Down] Move  [Enter] Select  [Type] Filter  [Esc] Back\x1b[K\r\n"
        );

        if let Some(st) = status_line {
            let clipped: String = st.chars().take(max_w.saturating_sub(4)).collect();
            let _ = write!(frame, "{c_yellow}  {clipped}\x1b[K\r\n");
        }

        if !filter.is_empty() {
            let _ = write!(frame, "{c_yellow}  Filter: {filter}_\x1b[K\r\n");
        }

        frame.push_str("\x1b[K\r\n");

        let reserved_rows = if settings.show_banner { 15 } else { 8 };
        let visible_rows = (rows as usize).saturating_sub(reserved_rows).max(6);
        let start_idx = if filtered.len() <= visible_rows {
            0
        } else if selected >= visible_rows / 2 {
            (selected - visible_rows / 2).min(filtered.len() - visible_rows)
        } else {
            0
        };
        let end_idx = (start_idx + visible_rows).min(filtered.len());

        if filtered.is_empty() {
            let _ = write!(frame, "{c_red}  (No menu items match filter)\x1b[K\r\n");
        } else {
            for (pos, &orig_idx) in filtered[start_idx..end_idx].iter().enumerate() {
                let abs_pos = start_idx + pos;
                let item = &items[orig_idx];
                let clipped_label: String =
                    item.label.chars().take(max_w.saturating_sub(8)).collect();
                if abs_pos == selected {
                    let _ = write!(
                        frame,
                        "{c_hl_bg}{c_accent}  > {clipped_label}  \x1b[0m\x1b[K\r\n"
                    );
                } else {
                    let _ = write!(frame, "{c_text}    {clipped_label}\x1b[K\r\n");
                }
            }
        }

        if settings.show_desc_bar && !filtered.is_empty() {
            let desc = &items[filtered[selected]].desc;
            let clipped_desc: String = desc.chars().take(max_w.saturating_sub(10)).collect();
            let _ = write!(
                frame,
                "\x1b[K\r\n{c_muted}  INFO: {clipped_desc}\x1b[K\r\n"
            );
        }

        frame.push_str("\x1b[0m\x1b[J");
        write_frame(&frame);

        if let Ok(Event::Key(key)) = event::read() {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match key.code {
                KeyCode::Up => {
                    if !filtered.is_empty() {
                        selected = if selected == 0 {
                            filtered.len() - 1
                        } else {
                            selected - 1
                        };
                    }
                }
                KeyCode::Down => {
                    if !filtered.is_empty() {
                        selected = (selected + 1) % filtered.len();
                    }
                }
                KeyCode::Enter => {
                    if !filtered.is_empty() {
                        return Some(filtered[selected]);
                    }
                }
                KeyCode::Esc => {
                    if !filter.is_empty() {
                        filter.clear();
                    } else {
                        return None;
                    }
                }
                KeyCode::Backspace => {
                    filter.pop();
                }
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    return None;
                }
                KeyCode::Char(c) if !c.is_control() => {
                    filter.push(c);
                    selected = 0;
                }
                _ => {}
            }
        }
    }
}

pub fn prompt_line(
    title: &str,
    prompt: &str,
    default_val: Option<&str>,
    palette: ThemePalette,
) -> Option<String> {
    let c_accent = ansi_fg(palette.accent);
    let c_text = ansi_fg(palette.text);
    let c_muted = ansi_fg(palette.muted);
    let c_yellow = ansi_fg(palette.yellow);
    let mut buf = default_val.unwrap_or("").to_string();

    hard_clear();
    let _ = io::stdout().write_all(b"\x1b[?25h");
    let _ = io::stdout().flush();

    loop {
        let mut frame = String::with_capacity(512);
        let _ = write!(
            frame,
            "\x1b[H{c_accent}  === {title} ===\x1b[K\r\n\x1b[K\r\n\
             {c_text}  {prompt}\x1b[K\r\n\
             {c_muted}  [Enter] Submit  [Esc] Cancel\x1b[K\r\n\x1b[K\r\n\
             {c_yellow}  > {buf}\x1b[0m\x1b[K\x1b[J"
        );
        write_frame(&frame);

        if let Ok(Event::Key(key)) = event::read() {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match key.code {
                KeyCode::Enter => {
                    let _ = io::stdout().write_all(b"\x1b[?25l");
                    let _ = io::stdout().flush();
                    return Some(buf);
                }
                KeyCode::Esc => {
                    let _ = io::stdout().write_all(b"\x1b[?25l");
                    let _ = io::stdout().flush();
                    return None;
                }
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    let _ = io::stdout().write_all(b"\x1b[?25l");
                    let _ = io::stdout().flush();
                    return None;
                }
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Char(c) if !c.is_control() => {
                    buf.push(c);
                }
                _ => {}
            }
        }
    }
}

pub fn prompt_password(title: &str, prompt: &str, palette: ThemePalette) -> Option<String> {
    let c_accent = ansi_fg(palette.accent);
    let c_text = ansi_fg(palette.text);
    let c_muted = ansi_fg(palette.muted);
    let c_yellow = ansi_fg(palette.yellow);
    let mut buf = String::new();

    hard_clear();
    let _ = io::stdout().write_all(b"\x1b[?25h");
    let _ = io::stdout().flush();

    loop {
        let masked = "*".repeat(buf.chars().count());
        let mut frame = String::with_capacity(512);
        let _ = write!(
            frame,
            "\x1b[H{c_accent}  === {title} ===\x1b[K\r\n\x1b[K\r\n\
             {c_text}  {prompt}\x1b[K\r\n\
             {c_muted}  [Enter] Confirm  [Esc] Cancel\x1b[K\r\n\x1b[K\r\n\
             {c_yellow}  > {masked}\x1b[0m\x1b[K\x1b[J"
        );
        write_frame(&frame);

        if let Ok(Event::Key(key)) = event::read() {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match key.code {
                KeyCode::Enter => {
                    let _ = io::stdout().write_all(b"\x1b[?25l");
                    let _ = io::stdout().flush();
                    return Some(buf);
                }
                KeyCode::Esc => {
                    let _ = io::stdout().write_all(b"\x1b[?25l");
                    let _ = io::stdout().flush();
                    return None;
                }
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    let _ = io::stdout().write_all(b"\x1b[?25l");
                    let _ = io::stdout().flush();
                    return None;
                }
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Char(c) if !c.is_control() => {
                    buf.push(c);
                }
                _ => {}
            }
        }
    }
}

pub fn prompt_confirm(title: &str, warning: &str, palette: ThemePalette) -> bool {
    let c_red = ansi_fg(palette.red);
    let c_yellow = ansi_fg(palette.yellow);
    let c_text = ansi_fg(palette.text);

    hard_clear();
    let mut frame = String::with_capacity(512);
    let _ = write!(frame, "\x1b[H\x1b[?25l{c_red}  === {title} ===\x1b[K\r\n\x1b[K\r\n");
    for line in warning.lines() {
        let _ = write!(frame, "{c_yellow}  {line}\x1b[K\r\n");
    }
    let _ = write!(
        frame,
        "\x1b[K\r\n{c_text}  Press [Y] to confirm or [N] / [Esc] to cancel.\x1b[0m\x1b[K\x1b[J"
    );
    write_frame(&frame);

    loop {
        if let Ok(Event::Key(key)) = event::read() {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => return true,
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => return false,
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return false,
                _ => {}
            }
        }
    }
}

/// Opens a native topmost paste popup window on Windows (just like Mystify 1.2.1)
/// so the user can paste multi-line text or scripts without clipboard hijacking.
#[cfg(windows)]
pub fn prompt_paste_window(title: &str, settings: &MystifySettings) -> Option<String> {
    let palette = settings.theme.palette();
    let c_accent = ansi_fg(palette.accent);
    let c_yellow = ansi_fg(palette.yellow);
    hard_clear();
    let mut frame = String::new();
    let _ = write!(
        frame,
        "\x1b[H{c_accent}  === {title} ===\x1b[K\r\n\x1b[K\r\n{c_yellow}  Opening text input window... (Submit to continue, Cancel/Close to abort)\x1b[0m\x1b[K\r\n\x1b[J"
    );
    write_frame(&frame);

    let temp_path = std::env::temp_dir().join(format!("mystify_input_{}.txt", std::process::id()));
    let _ = std::fs::remove_file(&temp_path);

    let ps_script = r#"
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$form = New-Object System.Windows.Forms.Form
$form.Text = $env:MYSTIFY_INPUT_TITLE
$form.Size = New-Object System.Drawing.Size(680, 440)
$form.StartPosition = 'CenterScreen'
$form.TopMost = $true
$textBox = New-Object System.Windows.Forms.TextBox
$textBox.Multiline = $true
$textBox.AcceptsReturn = $true
$textBox.AcceptsTab = $true
$textBox.ScrollBars = 'Both'
$textBox.WordWrap = $false
$textBox.Dock = 'Fill'
$textBox.Font = New-Object System.Drawing.Font('Consolas', 11)
$form.Controls.Add($textBox)
$panel = New-Object System.Windows.Forms.FlowLayoutPanel
$panel.Dock = 'Bottom'
$panel.FlowDirection = 'RightToLeft'
$panel.Height = 40
$panel.Padding = New-Object System.Windows.Forms.Padding(6)
$btnCancel = New-Object System.Windows.Forms.Button
$btnCancel.Text = 'Cancel'
$btnCancel.Width = 95
$btnCancel.Height = 28
$btnCancel.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
$btnOk = New-Object System.Windows.Forms.Button
$btnOk.Text = 'Submit'
$btnOk.Width = 110
$btnOk.Height = 28
$btnOk.DialogResult = [System.Windows.Forms.DialogResult]::OK
$panel.Controls.Add($btnCancel)
$panel.Controls.Add($btnOk)
$form.Controls.Add($panel)
$form.CancelButton = $btnCancel
$form.Add_Shown({ $textBox.Focus() })
$dr = $form.ShowDialog()
if ($dr -eq [System.Windows.Forms.DialogResult]::OK) {
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($env:MYSTIFY_INPUT_OUT, $textBox.Text, $utf8NoBom)
    exit 0
}
exit 2
"#;

    let res = without_raw_mode(|| {
        std::process::Command::new("powershell")
            .args(["-NoProfile", "-Sta", "-Command", ps_script])
            .env("MYSTIFY_INPUT_TITLE", title)
            .env("MYSTIFY_INPUT_OUT", &temp_path)
            .output()
    });

    let result = match res {
        Ok(out) if out.status.success() => {
            std::fs::read_to_string(&temp_path).ok().map(|s| s.replace("\r\n", "\n"))
        }
        _ => None,
    };
    let _ = std::fs::remove_file(&temp_path);

    match result {
        Some(s) if !s.trim().is_empty() => Some(s),
        Some(_) => {
            display_message(title, "Input was empty.", true, settings);
            None
        }
        None => None,
    }
}

#[cfg(not(windows))]
pub fn prompt_paste_window(title: &str, settings: &MystifySettings) -> Option<String> {
    let s = prompt_multiline(title, settings.theme.palette())?;
    if s.trim().is_empty() {
        display_message(title, "Input was empty.", true, settings);
        None
    } else {
        Some(s)
    }
}

#[cfg(not(windows))]
fn prompt_multiline(title: &str, palette: ThemePalette) -> Option<String> {
    let c_accent = ansi_fg(palette.accent);
    let c_muted = ansi_fg(palette.muted);
    let c_text = ansi_fg(palette.text);
    let mut buf = String::new();

    hard_clear();
    let _ = io::stdout().write_all(b"\x1b[?25h");
    let _ = io::stdout().flush();

    loop {
        let (_, rows) = terminal::size().unwrap_or((90, 28));
        let max_lines = (rows as usize).saturating_sub(9).max(5);
        let lines: Vec<&str> = buf.split('\n').collect();
        let start = lines.len().saturating_sub(max_lines);

        let mut frame = String::with_capacity(2048);
        let _ = write!(
            frame,
            "\x1b[H{c_accent}  === {title} ===\x1b[K\r\n{c_muted}  [Enter] New line  [Ctrl+S / Ctrl+D] Submit  [Esc] Cancel\x1b[K\r\n\x1b[K\r\n{c_text}"
        );
        for l in &lines[start..] {
            let _ = write!(frame, "  {l}\x1b[K\r\n");
        }
        frame.push_str("\x1b[0m\x1b[J");
        write_frame(&frame);

        if let Ok(Event::Key(key)) = event::read() {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match key.code {
                KeyCode::Esc => return None,
                KeyCode::Char('s') | KeyCode::Char('d')
                    if key.modifiers.contains(KeyModifiers::CONTROL) =>
                {
                    return Some(buf);
                }
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    return None;
                }
                KeyCode::Enter => buf.push('\n'),
                KeyCode::Tab => buf.push_str("  "),
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Char(c) if !c.is_control() => buf.push(c),
                _ => {}
            }
        }
    }
}

/// Lets the user either paste/type into the popup window OR pick a file via native Explorer.
pub fn prompt_text_or_file(title: &str, settings: &MystifySettings) -> Option<String> {
    let choices = vec![
        MenuItem::new(
            "Paste / Type Text (Popup Window)",
            "Opens a dedicated text window to paste or type code/text.",
        ),
        MenuItem::new(
            "Pick File (Explorer)",
            "Select a local file using the native file explorer.",
        ),
        MenuItem::new("Back", "Cancel and return."),
    ];

    match show_menu(title, &choices, settings, None, 0)? {
        0 => prompt_paste_window(title, settings),
        1 => {
            let p = pick_file(title)?;
            match std::fs::read_to_string(&p) {
                Ok(s) => Some(s),
                Err(e) => {
                    display_message(
                        title,
                        &format!("Failed to read {}: {e}", p.display()),
                        true,
                        settings,
                    );
                    None
                }
            }
        }
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputSourceChoice {
    PastedText,
    SingleFile,
    Folder,
}

pub fn prompt_input_source(title: &str, settings: &MystifySettings) -> Option<InputSourceChoice> {
    let items = vec![
        MenuItem::new(
            "Paste / Type Text (Popup Window)",
            "Opens a text window to paste or type your input.",
        ),
        MenuItem::new(
            "Pick File (Explorer)",
            "Select a single file using the native file picker.",
        ),
        MenuItem::new(
            "Pick Folder (Explorer)",
            "Select a folder to process all files inside recursively.",
        ),
        MenuItem::new("Back", "Return to previous menu."),
    ];
    match show_menu(title, &items, settings, None, 0)? {
        0 => Some(InputSourceChoice::PastedText),
        1 => Some(InputSourceChoice::SingleFile),
        2 => Some(InputSourceChoice::Folder),
        _ => None,
    }
}

pub fn display_message(title: &str, body: &str, is_error: bool, settings: &MystifySettings) {
    let palette = settings.theme.palette();
    let c_title = ansi_fg(if is_error { palette.red } else { palette.accent });
    let c_muted = ansi_fg(palette.muted);
    let c_green = ansi_fg(palette.green);
    let c_body = ansi_fg(if is_error { palette.red } else { palette.text });

    let lines: Vec<&str> = body.lines().collect();
    let mut scroll: usize = 0;
    let mut note = String::new();

    if !is_error && settings.auto_copy && !body.trim().is_empty() {
        if crate::settings::copy_to_clipboard(body).is_ok() {
            note = "Auto-copied output to clipboard.".to_string();
        }
    }

    let _ = io::stdout().write_all(b"\x1b[?25l\x1b[2J\x1b[1;1H");
    let _ = io::stdout().flush();

    loop {
        let (cols, rows) = terminal::size().unwrap_or((90, 28));
        let max_w = (cols as usize).max(40).saturating_sub(4);
        let page = (rows as usize).saturating_sub(8).max(5);
        let max_scroll = lines.len().saturating_sub(page);
        if scroll > max_scroll {
            scroll = max_scroll;
        }

        let mut frame = String::with_capacity(4096);
        let _ = write!(
            frame,
            "\x1b[H{c_title}  === {title} ===\x1b[K\r\n\
             {c_muted}  [Up/Down/PgUp/PgDn] Scroll  [C] Copy  [S] Save As  [Enter/Esc] Done\x1b[K\r\n"
        );
        if !note.is_empty() {
            let _ = write!(frame, "{c_green}  {note}\x1b[K\r\n");
        }
        frame.push_str("\x1b[K\r\n");

        let end = (scroll + page).min(lines.len());
        for line in &lines[scroll..end] {
            let clipped: String = line.chars().take(max_w).collect();
            let _ = write!(frame, "{c_body}  {clipped}\x1b[K\r\n");
        }

        if lines.len() > page {
            let _ = write!(
                frame,
                "\x1b[K\r\n{c_muted}  Lines {}-{} of {}\x1b[K\r\n",
                scroll + 1,
                end,
                lines.len()
            );
        }

        frame.push_str("\x1b[0m\x1b[J");
        write_frame(&frame);

        if let Ok(Event::Key(key)) = event::read() {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            match key.code {
                KeyCode::Enter | KeyCode::Esc | KeyCode::Char('q') => break,
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => break,
                KeyCode::Up => scroll = scroll.saturating_sub(1),
                KeyCode::Down => scroll = (scroll + 1).min(max_scroll),
                KeyCode::PageUp => scroll = scroll.saturating_sub(page),
                KeyCode::PageDown => scroll = (scroll + page).min(max_scroll),
                KeyCode::Home => scroll = 0,
                KeyCode::End => scroll = max_scroll,
                KeyCode::Char('c') | KeyCode::Char('C') => {
                    match crate::settings::copy_to_clipboard(body) {
                        Ok(_) => note = "Copied full output to clipboard!".to_string(),
                        Err(e) => note = e,
                    }
                }
                KeyCode::Char('s') | KeyCode::Char('S') => {
                    if let Some(p) = pick_save_file("Save Output", "mystify_output.txt") {
                        match std::fs::write(&p, body.as_bytes()) {
                            Ok(_) => note = format!("Saved to {}", p.display()),
                            Err(e) => note = format!("Save failed: {e}"),
                        }
                    }
                }
                _ => {}
            }
        }
    }
}
