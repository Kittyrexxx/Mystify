use crate::settings::ThemePalette;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::style::Color;
use crossterm::terminal;
use std::collections::VecDeque;
use std::fmt::Write as FmtWrite;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitKind {
    Bytes,
    Files,
    Steps,
    Probes,
}

#[derive(Debug, Clone)]
pub struct ProgressUpdate {
    pub stage_current: usize,
    pub stage_total: usize,
    pub stage_label: String,
    pub completed_units: u64,
    pub total_units: u64,
    pub unit_kind: UnitKind,
    pub current_item: Option<String>,
    pub log_line: Option<String>,
}

pub fn format_bytes_human(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < MB {
        format!("{:.1} KB", b / KB)
    } else if b < GB {
        format!("{:.2} MB", b / MB)
    } else {
        format!("{:.2} GB", b / GB)
    }
}

pub fn format_elapsed(dur: Duration) -> String {
    let secs = dur.as_secs();
    if secs < 60 {
        format!("{:.1}s", dur.as_secs_f64())
    } else {
        format!("{}m {:02}s", secs / 60, secs % 60)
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

pub struct TerminalProgress {
    title: String,
    palette: ThemePalette,
    started_at: Instant,
    last_draw: Instant,
    logs: VecDeque<String>,
    cancelled: Arc<AtomicBool>,
}

impl TerminalProgress {
    pub fn new(title: &str, palette: ThemePalette, cancelled: Arc<AtomicBool>) -> Self {
        crate::tui::enable_ansi_support();
        let mut stdout = io::stdout();
        let _ = stdout.write_all(b"\x1b[?25l\x1b[2J\x1b[1;1H");
        let _ = stdout.flush();
        Self {
            title: title.to_string(),
            palette,
            started_at: Instant::now(),
            last_draw: Instant::now() - Duration::from_secs(1),
            logs: VecDeque::with_capacity(8),
            cancelled,
        }
    }

    pub fn poll_cancel(&self) -> bool {
        while event::poll(Duration::from_millis(0)).unwrap_or(false) {
            if let Ok(Event::Key(key)) = event::read() {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                if key.code == KeyCode::Esc
                    || (key.code == KeyCode::Char('c')
                        && key.modifiers.contains(KeyModifiers::CONTROL))
                {
                    self.cancelled.store(true, Ordering::SeqCst);
                    return true;
                }
            }
        }
        self.cancelled.load(Ordering::SeqCst)
    }

    pub fn update(&mut self, upd: &ProgressUpdate, force: bool) {
        if let Some(ref line) = upd.log_line {
            if !line.trim().is_empty() {
                if self.logs.len() >= 8 {
                    self.logs.pop_front();
                }
                self.logs.push_back(line.clone());
            }
        }

        let _ = self.poll_cancel();

        let now = Instant::now();
        if !force && now.duration_since(self.last_draw) < Duration::from_millis(55) {
            return;
        }
        self.last_draw = now;

        let (cols, _) = terminal::size().unwrap_or((80, 24));
        let max_w = (cols as usize).max(40);
        let bar_width = (max_w.saturating_sub(28)).clamp(16, 44);

        let total = upd.total_units.max(1);
        let done = upd.completed_units.min(total);
        let ratio = (done as f64 / total as f64).clamp(0.0, 1.0);
        let pct = (ratio * 100.0).round() as u64;
        let filled = ((ratio * bar_width as f64).round() as usize).min(bar_width);
        let empty = bar_width.saturating_sub(filled);

        let bar = format!("[{}{}]", "█".repeat(filled), "░".repeat(empty));
        let unit_str = match upd.unit_kind {
            UnitKind::Bytes => format!("{} / {}", format_bytes_human(done), format_bytes_human(total)),
            UnitKind::Files => format!("{done} / {total} files"),
            UnitKind::Probes => format!("{done} / {total} probes"),
            UnitKind::Steps => format!("{done} / {total} steps"),
        };

        let elapsed = format_elapsed(now.duration_since(self.started_at));
        let item_line = upd
            .current_item
            .as_deref()
            .unwrap_or("-")
            .chars()
            .take(max_w.saturating_sub(14))
            .collect::<String>();

        let c_accent = ansi_fg(self.palette.accent);
        let c_yellow = ansi_fg(self.palette.yellow);
        let c_text = ansi_fg(self.palette.text);
        let c_muted = ansi_fg(self.palette.muted);
        let c_green = ansi_fg(self.palette.green);

        // Single buffered frame using \x1b[H + \x1b[K per line (zero flicker).
        let mut frame = String::with_capacity(2048);
        let _ = write!(
            frame,
            "\x1b[H{c_accent}  === {} ===\x1b[K\r\n\x1b[K\r\n\
             {c_yellow}  [Stage {}/{}] {}\x1b[K\r\n\
             {c_accent}  {bar}  {c_text}{pct:>3}%  |  {unit_str}  |  {elapsed}\x1b[K\r\n\
             {c_muted}  Current: {item_line}\x1b[K\r\n\
             {c_muted}  Press Esc or Ctrl+C to cancel.\x1b[K\r\n\x1b[K\r\n",
            self.title, upd.stage_current, upd.stage_total, upd.stage_label
        );

        if !self.logs.is_empty() {
            let _ = write!(frame, "{c_muted}  --- Live Activity ---\x1b[K\r\n");
            for line in &self.logs {
                let clipped: String = line.chars().take(max_w.saturating_sub(6)).collect();
                let _ = write!(frame, "{c_green}  {clipped}\x1b[K\r\n");
            }
        }
        frame.push_str("\x1b[0m\x1b[J");

        let mut stdout = io::stdout();
        let _ = stdout.write_all(frame.as_bytes());
        let _ = stdout.flush();
    }
}

impl Drop for TerminalProgress {
    fn drop(&mut self) {
        let mut stdout = io::stdout();
        let _ = stdout.write_all(b"\x1b[0m\x1b[?25h");
        let _ = stdout.flush();
    }
}
