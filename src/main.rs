mod logic;
mod network;
mod obfuscator;
mod progress;
mod security;
mod settings;
mod tui;

use crate::logic::{
    collect_files_recursive, decode_text, encode_text, run_batch_encode_decode,
    run_batch_extractor, run_extractor, DECODE_FORMATS, ENCODE_FORMATS, EXTRACTOR_OPTIONS,
};
use crate::network::{
    check_for_updates, dns_lookup, flush_dns_cache, get_local_ip, http_benchmark, http_inspect,
    multi_target_sweep, ping_host, tcp_port_check,
};
use crate::obfuscator::{
    run_obfuscation, ObfuscateBundleMode, ObfuscateMode, ObfuscateTarget,
    EARLY_STAGE_OBFUSCATOR_NOTICE,
};
use crate::progress::{format_bytes_human, TerminalProgress};
use crate::security::{
    compute_file_checksums, create_integrity_snapshot, decrypt_myst_file, encrypt_file_to_myst,
    find_folder_duplicates, pack_encrypted_vault, shred_target_path, unpack_encrypted_vault,
    verify_integrity_snapshot, VaultRawEntry,
};
use crate::settings::{
    load_settings, save_settings, settings_file_path, DefaultJsBundleMode, MystifySettings,
    CURRENT_VERSION,
};
use crate::tui::{
    display_message, enable_ansi_support, hard_clear, pick_file, pick_folder, pick_save_file,
    prompt_confirm, prompt_input_source, prompt_line, prompt_password, prompt_paste_window,
    prompt_text_or_file, show_menu, InputSourceChoice, MenuItem, RawModeGuard,
};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

fn new_progress(title: &str, settings: &MystifySettings) -> TerminalProgress {
    let cancel = Arc::new(AtomicBool::new(false));
    TerminalProgress::new(title, settings.theme.palette(), cancel)
}

fn prompt_confirmed_passphrase(title: &str, settings: &MystifySettings) -> Option<String> {
    let palette = settings.theme.palette();
    let p1 = prompt_password(title, "Enter passphrase (min 4 characters):", palette)?;
    if p1.chars().count() < 4 {
        display_message(
            title,
            "Passphrase must be at least 4 characters.",
            true,
            settings,
        );
        return None;
    }
    let p2 = prompt_password(title, "Confirm passphrase:", palette)?;
    if p1 != p2 {
        display_message(title, "Passphrases did not match.", true, settings);
        return None;
    }
    Some(p1)
}

fn run_obfuscator_menu(settings: &MystifySettings) {
    let palette = settings.theme.palette();
    let mut hint = 0usize;
    loop {
        let items = vec![
            MenuItem::new(
                "JavaScript (.js)",
                "Compile JS AST to custom randomized bytecode VM (Split or Single bundle).",
            ),
            MenuItem::new(
                "PowerShell (.ps1)",
                "Strip comments, mangle symbols, XOR string matrix & AES-256-CBC lock.",
            ),
            MenuItem::new(
                "Windows Batch (.bat)",
                "Environment-slicing cipher, shuffled GOTO spaghetti & AES-256 hybrid lock.",
            ),
            MenuItem::new(
                "Lua (.lua)",
                "Compile Lua 5.1-5.4 AST to custom opcode VM + optional SHA-256 key lock.",
            ),
            MenuItem::new("Back", "Return to Main Menu."),
        ];

        let choice = show_menu(
            "Code Obfuscator",
            &items,
            settings,
            Some(EARLY_STAGE_OBFUSCATOR_NOTICE),
            hint,
        );
        let Some(idx) = choice else { return };
        hint = idx;
        if idx >= 4 {
            return;
        }

        let target = match idx {
            0 => ObfuscateTarget::Js,
            1 => ObfuscateTarget::Ps1,
            2 => ObfuscateTarget::Bat,
            _ => ObfuscateTarget::Lua,
        };

        let mode_items = vec![
            MenuItem::new(
                "Hardened (Standalone)",
                "Multi-pass AST/VM + cipher obfuscation that executes without a password.",
            ),
            MenuItem::new(
                "AES / Key-Locked",
                "Encrypts obfuscated output under a passphrase (prompts for MYSTIFY_KEY at runtime).",
            ),
            MenuItem::new("Back", "Choose a different language."),
        ];
        let Some(midx) = show_menu(
            &format!("{} — Mode", target.label()),
            &mode_items,
            settings,
            Some(EARLY_STAGE_OBFUSCATOR_NOTICE),
            0,
        ) else {
            continue;
        };
        if midx >= 2 {
            continue;
        }
        let mode = if midx == 0 {
            ObfuscateMode::Hardened
        } else {
            ObfuscateMode::AesLocked
        };

        let bundle_mode = if target == ObfuscateTarget::Js {
            match settings.default_js_bundle {
                DefaultJsBundleMode::Split => ObfuscateBundleMode::Split,
                DefaultJsBundleMode::Single => ObfuscateBundleMode::Single,
                DefaultJsBundleMode::Ask => {
                    let b_items = vec![
                        MenuItem::new(
                            "Split Bundle (mystify_vm.js + mystify_payload.bin)",
                            "Separates binary bytecode packet from JS VM loader.",
                        ),
                        MenuItem::new(
                            "Single File (.js)",
                            "Embeds encrypted bytecode packet directly inside one .js file.",
                        ),
                        MenuItem::new("Back", "Cancel."),
                    ];
                    let Some(bidx) =
                        show_menu("JS Bundle Format", &b_items, settings, None, 0)
                    else {
                        continue;
                    };
                    if bidx >= 2 {
                        continue;
                    }
                    if bidx == 0 {
                        ObfuscateBundleMode::Split
                    } else {
                        ObfuscateBundleMode::Single
                    }
                }
            }
        } else {
            ObfuscateBundleMode::Single
        };

        let passphrase = if mode == ObfuscateMode::AesLocked {
            match prompt_confirmed_passphrase("Obfuscator Runtime Key", settings) {
                Some(p) => Some(p),
                None => continue,
            }
        } else {
            None
        };

        let Some(source) =
            prompt_text_or_file(&format!("Input {} Source", target.label()), settings)
        else {
            continue;
        };

        let mut prog = new_progress(&format!("Obfuscating {}", target.label()), settings);
        let res = run_obfuscation(
            target,
            mode,
            bundle_mode,
            &source,
            passphrase.as_deref(),
            &mut prog,
        );
        drop(prog);

        match res {
            Ok(out) => {
                if let (Some(payload_bin), Some(payload_name)) =
                    (&out.payload_bytes, &out.payload_filename)
                {
                    if prompt_confirm(
                        "Save Split JS VM Bundle",
                        &format!(
                            "Generated mystify_vm.js ({} B) and {} ({} B).\n\
                             Would you like to pick an output folder to save both files now?",
                            out.obfuscated.len(),
                            payload_name,
                            payload_bin.len()
                        ),
                        palette,
                    ) {
                        if let Some(dir) = pick_folder("Select Destination Folder for JS VM Bundle") {
                            let _ = fs::create_dir_all(&dir);
                            let vm_path = dir.join("mystify_vm.js");
                            let bin_path = dir.join(payload_name);
                            match (
                                fs::write(&vm_path, out.obfuscated.as_bytes()),
                                fs::write(&bin_path, payload_bin),
                            ) {
                                (Ok(_), Ok(_)) => display_message(
                                    "Bundle Saved",
                                    &format!(
                                        "Saved:\n  {}\n  {}",
                                        vm_path.display(),
                                        bin_path.display()
                                    ),
                                    false,
                                    settings,
                                ),
                                (e1, e2) => display_message(
                                    "Save Error",
                                    &format!("Write errors: {e1:?} / {e2:?}"),
                                    true,
                                    settings,
                                ),
                            }
                        }
                    }
                } else if prompt_confirm(
                    "Save Obfuscated Output",
                    &format!(
                        "Obfuscation finished ({} -> {} bytes, entropy {:.2} b/B).\n\
                         Choose a destination file to save .{} output before viewing?",
                        out.stats.original_bytes,
                        out.stats.output_bytes,
                        out.stats.entropy_bits,
                        target.ext()
                    ),
                    palette,
                ) {
                    let def_name = format!("output.obf.{}", target.ext());
                    if let Some(dest) = pick_save_file("Save Obfuscated Output", &def_name) {
                        match fs::write(&dest, out.obfuscated.as_bytes()) {
                            Ok(_) => display_message(
                                "Saved",
                                &format!("Wrote obfuscated output to {}", dest.display()),
                                false,
                                settings,
                            ),
                            Err(e) => display_message(
                                "Save Error",
                                &format!("Failed writing {}: {e}", dest.display()),
                                true,
                                settings,
                            ),
                        }
                    }
                }

                let mut report = vec![
                    EARLY_STAGE_OBFUSCATOR_NOTICE.to_string(),
                    String::new(),
                    format!("Target:              {}", target.label()),
                    format!("Original Size:       {} B", out.stats.original_bytes),
                    format!("Output Size:         {} B", out.stats.output_bytes),
                    format!("Output Entropy:      {:.2} b/B", out.stats.entropy_bits),
                    format!("Identifiers Mangled: {}", out.stats.identifiers_mangled),
                    format!("Strings Encrypted:   {}", out.stats.strings_encrypted),
                    format!("Control Blocks:      {}", out.stats.control_blocks),
                    format!("Passes Applied:      {}", out.stats.passes_applied.join(" | ")),
                ];
                if let (Some(pb), Some(pe)) =
                    (out.stats.payload_bytes, out.stats.payload_entropy_bits)
                {
                    report.push(format!("Binary Payload Size: {pb} B (entropy: {pe:.2} b/B)"));
                }
                if let Some(ref hexp) = out.payload_hex_preview {
                    report.push(String::new());
                    report.push("--- Encrypted Payload Preview ---".to_string());
                    report.push(hexp.clone());
                }
                report.push(String::new());
                report.push("--- Obfuscated Code ---".to_string());
                report.push(out.obfuscated);

                display_message(
                    &format!("{} Obfuscated Output", target.label()),
                    &report.join("\n"),
                    false,
                    settings,
                );
            }
            Err(e) => display_message("Obfuscation Error", &e, true, settings),
        }
    }
}

fn run_encoding_decoding_menu(settings: &MystifySettings) {
    let mut action_hint = 0usize;
    loop {
        let action_items = vec![
            MenuItem::new("Encode", "Convert text, files, or folders into an encoded format."),
            MenuItem::new(
                "Decode",
                "Convert encoded text or files back to readable text (includes SMART auto-detect).",
            ),
            MenuItem::new("Back", "Return to Main Menu."),
        ];

        let Some(action_idx) = show_menu(
            "Encoding & Decoding",
            &action_items,
            settings,
            None,
            action_hint,
        ) else {
            return;
        };
        action_hint = action_idx;
        if action_idx >= 2 {
            return;
        }

        let is_encode = action_idx == 0;
        let title = if is_encode { "Encode" } else { "Decode" };
        let table = if is_encode {
            ENCODE_FORMATS
        } else {
            DECODE_FORMATS
        };
        let mut fmt_hint = 0usize;

        loop {
            let mut items: Vec<MenuItem> = table
                .iter()
                .map(|f| MenuItem::new(f.label, f.desc))
                .collect();
            items.push(MenuItem::new("Back", "Return to Encoding & Decoding."));

            let Some(idx) = show_menu(
                &format!("Encoding & Decoding — {title}"),
                &items,
                settings,
                None,
                fmt_hint,
            ) else {
                break;
            };
            fmt_hint = idx;
            if idx >= table.len() {
                break;
            }
            let fmt = table[idx].label;

            let Some(src_choice) = prompt_input_source(&format!("{title} — {fmt}"), settings)
            else {
                continue;
            };

            match src_choice {
                InputSourceChoice::PastedText => {
                    if let Some(txt) = prompt_paste_window(&format!("{title}: {fmt}"), settings) {
                        let result = if is_encode {
                            encode_text(fmt, &txt)
                        } else {
                            decode_text(fmt, &txt)
                        };
                        let is_err = !is_encode && result.starts_with("Error:");
                        display_message(&format!("{fmt} Result"), &result, is_err, settings);
                    }
                }
                InputSourceChoice::SingleFile | InputSourceChoice::Folder => {
                    let picked = if src_choice == InputSourceChoice::SingleFile {
                        pick_file(&format!("Select File to {title} ({fmt})"))
                    } else {
                        pick_folder(&format!("Select Folder to {title} ({fmt})"))
                    };
                    let Some(path) = picked else {
                        continue;
                    };
                    match collect_files_recursive(&path) {
                        Ok(files) => {
                            let mut prog = new_progress(&format!("{fmt} Batch"), settings);
                            let res = run_batch_encode_decode(is_encode, fmt, &files, &mut prog);
                            drop(prog);
                            match res {
                                Ok((out, count, errs)) => {
                                    let hdr = format!(
                                        "Processed {count} file(s) | Errors: {errs}\n============================================================\n\n{out}"
                                    );
                                    display_message(&format!("{fmt} Output"), &hdr, false, settings);
                                }
                                Err(e) => display_message("Batch Error", &e, true, settings),
                            }
                        }
                        Err(e) => display_message("Path Error", &e, true, settings),
                    }
                }
            }
        }
    }
}

fn run_extractor_menu(settings: &MystifySettings) {
    let palette = settings.theme.palette();
    let mut hint = 0usize;
    loop {
        let mut items: Vec<MenuItem> = EXTRACTOR_OPTIONS
            .iter()
            .map(|o| MenuItem::new(o.label, o.desc))
            .collect();
        items.push(MenuItem::new("Back", "Return to Main Menu."));

        let Some(idx) = show_menu(
            "Extractors",
            &items,
            settings,
            Some(&format!(
                "Deduplication: {}",
                settings.extractor_dedupe.label()
            )),
            hint,
        ) else {
            return;
        };
        hint = idx;
        if idx >= EXTRACTOR_OPTIONS.len() {
            return;
        }
        let opt = &EXTRACTOR_OPTIONS[idx];

        let custom_rx = if opt.label == "Custom Regex Extractor" {
            match prompt_line(
                "Custom Regex",
                "Enter Rust regular expression pattern:",
                None,
                palette,
            ) {
                Some(p) if !p.trim().is_empty() => Some(p),
                _ => continue,
            }
        } else {
            None
        };

        let Some(src_choice) = prompt_input_source(opt.label, settings) else {
            continue;
        };

        match src_choice {
            InputSourceChoice::PastedText => {
                if let Some(txt) = prompt_paste_window(opt.label, settings) {
                    match run_extractor(
                        opt.label,
                        &txt,
                        settings.extractor_dedupe,
                        custom_rx.as_deref(),
                    ) {
                        Ok(matches) => {
                            let body = if matches.is_empty() {
                                "No matches found.".to_string()
                            } else {
                                format!(
                                    "Found {} match(es) (mode: {}):\n\n{}",
                                    matches.len(),
                                    settings.extractor_dedupe.label(),
                                    matches.join("\n")
                                )
                            };
                            display_message(opt.label, &body, false, settings);
                        }
                        Err(e) => display_message("Extractor Error", &e, true, settings),
                    }
                }
            }
            InputSourceChoice::SingleFile | InputSourceChoice::Folder => {
                let picked = if src_choice == InputSourceChoice::SingleFile {
                    pick_file(&format!("Select File — {}", opt.label))
                } else {
                    pick_folder(&format!("Select Folder — {}", opt.label))
                };
                let Some(path) = picked else {
                    continue;
                };
                match collect_files_recursive(&path) {
                    Ok(files) => {
                        let mut prog = new_progress(opt.label, settings);
                        let res = run_batch_extractor(
                            opt.label,
                            &files,
                            settings.extractor_dedupe,
                            custom_rx.as_deref(),
                            &mut prog,
                        );
                        drop(prog);
                        match res {
                            Ok((matches, files_hit, bytes)) => {
                                let body = if matches.is_empty() {
                                    format!(
                                        "Scanned {} file(s) ({}). No matches found.",
                                        files.len(),
                                        format_bytes_human(bytes)
                                    )
                                } else {
                                    format!(
                                        "Scanned {} file(s) ({}) | Files with hits: {files_hit} | Matches: {}\n\n{}",
                                        files.len(),
                                        format_bytes_human(bytes),
                                        matches.len(),
                                        matches.join("\n")
                                    )
                                };
                                display_message(opt.label, &body, false, settings);
                            }
                            Err(e) => display_message("Extractor Error", &e, true, settings),
                        }
                    }
                    Err(e) => display_message("Path Error", &e, true, settings),
                }
            }
        }
    }
}

fn run_privacy_menu(settings: &MystifySettings) {
    let palette = settings.theme.palette();
    let mut hint = 0usize;
    loop {
        let items = vec![
            MenuItem::new(
                "Encrypt File (.myst AES-256-GCM)",
                "Lock any file with PBKDF2-SHA256 (250k rounds) + AES-256-GCM.",
            ),
            MenuItem::new(
                "Decrypt .myst File",
                "Verify AES-GCM tag and restore the original file to disk.",
            ),
            MenuItem::new(
                "Pack Encrypted Vault (.mystvault)",
                "Compress & AES-256-GCM encrypt a folder, file, or secret note with SHA-256 manifest.",
            ),
            MenuItem::new(
                "Unpack & Verify Vault (.mystvault)",
                "Decrypt vault, verify every file SHA-256 checksum, and extract to disk.",
            ),
            MenuItem::new(
                "Create Folder Snapshot (.mystsnap)",
                "Generate signed SHA-256 baseline manifest for tamper detection.",
            ),
            MenuItem::new(
                "Verify Folder Against Snapshot",
                "Compare current folder against .mystsnap baseline (modified/added/missing).",
            ),
            MenuItem::new(
                "Exact Folder Duplicate Finder",
                "Find byte-identical files using size bucketing + streamed SHA-256.",
            ),
            MenuItem::new(
                "Verify File Checksums (SHA-256/512/1/MD5)",
                "Stream large files in 1 MB chunks and verify against an optional expected hash.",
            ),
            MenuItem::new(
                "File / Folder Shredder (Disk Wipe)",
                "Overwrite files with multi-pass random/zero/0xFF patterns, sync, rename & unlink.",
            ),
            MenuItem::new("Back", "Return to Main Menu."),
        ];

        let Some(idx) = show_menu("Privacy & Security", &items, settings, None, hint) else {
            return;
        };
        hint = idx;
        if idx >= 9 {
            return;
        }

        match idx {
            0 => {
                // Encrypt .myst
                let Some(in_path) = pick_file("Select File to Encrypt (.myst)") else {
                    continue;
                };
                if !in_path.is_file() {
                    display_message("Error", "Target must be an existing file.", true, settings);
                    continue;
                }
                let def_name = in_path
                    .file_name()
                    .map(|n| format!("{}.myst", n.to_string_lossy()))
                    .unwrap_or_else(|| "locked.myst".to_string());
                let Some(out_path) = pick_save_file("Save Encrypted .myst File", &def_name) else {
                    continue;
                };
                let Some(pass) = prompt_confirmed_passphrase("Encrypt File (.myst)", settings)
                else {
                    continue;
                };
                let mut prog = new_progress("Encrypting .myst", settings);
                let res = encrypt_file_to_myst(&in_path, &out_path, &pass, &mut prog);
                drop(prog);
                match res {
                    Ok(msg) => display_message("Encrypted (.myst)", &msg, false, settings),
                    Err(e) => display_message("Encryption Error", &e, true, settings),
                }
            }
            1 => {
                // Decrypt .myst
                let Some(in_path) = pick_file("Select .myst File to Decrypt") else {
                    continue;
                };
                let Some(out_dir) = pick_folder("Select Destination Folder for Decrypted File")
                else {
                    continue;
                };
                let Some(pass) =
                    prompt_password("Decrypt .myst", "Enter decryption passphrase:", palette)
                else {
                    continue;
                };
                let mut prog = new_progress("Decrypting .myst", settings);
                let res = decrypt_myst_file(&in_path, &out_dir, &pass, &mut prog);
                drop(prog);
                match res {
                    Ok(msg) => display_message("Decrypted (.myst)", &msg, false, settings),
                    Err(e) => display_message("Decryption Error", &e, true, settings),
                }
            }
            2 => {
                // Pack .mystvault
                let src_menu = vec![
                    MenuItem::new(
                        "Pick Folder (Explorer)",
                        "Pack every file inside a folder tree.",
                    ),
                    MenuItem::new(
                        "Pick Single File (Explorer)",
                        "Pack one file into an encrypted compressed vault.",
                    ),
                    MenuItem::new(
                        "Secret Note (Popup Window)",
                        "Type or paste a secret note in a popup window to store inside a vault.",
                    ),
                    MenuItem::new("Back", "Cancel."),
                ];
                let Some(sidx) = show_menu("Pack .mystvault — Source", &src_menu, settings, None, 0)
                else {
                    continue;
                };
                if sidx >= 3 {
                    continue;
                }
                let entries: Vec<VaultRawEntry> = match sidx {
                    0 | 1 => {
                        let picked = if sidx == 0 {
                            pick_folder("Select Folder to Pack into .mystvault")
                        } else {
                            pick_file("Select File to Pack into .mystvault")
                        };
                        let Some(path) = picked else {
                            continue;
                        };
                        match collect_files_recursive(&path) {
                            Ok(files) => {
                                let mut vec_out = Vec::with_capacity(files.len());
                                let mut read_err = None;
                                for f in files {
                                    match fs::read(&f.abs_path) {
                                        Ok(b) => vec_out.push(VaultRawEntry {
                                            rel_path: f.rel_path,
                                            bytes: b,
                                        }),
                                        Err(e) => {
                                            read_err = Some(format!(
                                                "Failed reading {}: {e}",
                                                f.abs_path.display()
                                            ));
                                            break;
                                        }
                                    }
                                }
                                if let Some(err) = read_err {
                                    display_message("Read Error", &err, true, settings);
                                    continue;
                                }
                                vec_out
                            }
                            Err(e) => {
                                display_message("Path Error", &e, true, settings);
                                continue;
                            }
                        }
                    }
                    _ => {
                        let Some(note) = prompt_paste_window("Secret Vault Note", settings) else {
                            continue;
                        };
                        let name = prompt_line(
                            "Secret Note Filename",
                            "Filename inside vault:",
                            Some("secret_note.txt"),
                            palette,
                        )
                        .unwrap_or_else(|| "secret_note.txt".to_string());
                        vec![VaultRawEntry {
                            rel_path: name,
                            bytes: note.into_bytes(),
                        }]
                    }
                };

                let Some(out_path) = pick_save_file("Save .mystvault Archive", "vault.mystvault")
                else {
                    continue;
                };
                let Some(pass) = prompt_confirmed_passphrase("Vault Passphrase", settings) else {
                    continue;
                };
                let mut prog = new_progress("Packing Encrypted Vault", settings);
                let res = pack_encrypted_vault(entries, &out_path, &pass, &mut prog);
                drop(prog);
                match res {
                    Ok(msg) => display_message("Vault Packed (.mystvault)", &msg, false, settings),
                    Err(e) => display_message("Vault Error", &e, true, settings),
                }
            }
            3 => {
                // Unpack .mystvault
                let Some(vpath) = pick_file("Select .mystvault Archive to Unpack") else {
                    continue;
                };
                let Some(extract_dir) = pick_folder("Select Destination Folder for Extracted Files")
                else {
                    continue;
                };
                let Some(pass) =
                    prompt_password("Unpack .mystvault", "Enter vault passphrase:", palette)
                else {
                    continue;
                };
                let mut prog = new_progress("Unpacking & Verifying Vault", settings);
                let res = unpack_encrypted_vault(&vpath, &extract_dir, &pass, &mut prog);
                drop(prog);
                match res {
                    Ok(msg) => display_message("Vault Restored", &msg, false, settings),
                    Err(e) => display_message("Vault Error", &e, true, settings),
                }
            }
            4 => {
                // Create snapshot
                let Some(dir) = pick_folder("Select Folder to Baseline (.mystsnap)") else {
                    continue;
                };
                let files = match collect_files_recursive(&dir) {
                    Ok(f) => f,
                    Err(e) => {
                        display_message("Path Error", &e, true, settings);
                        continue;
                    }
                };
                let Some(out_path) = pick_save_file("Save .mystsnap Baseline", "baseline.mystsnap")
                else {
                    continue;
                };
                let label = dir
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| dir.display().to_string());
                let mut prog = new_progress("Creating Integrity Snapshot", settings);
                let res = create_integrity_snapshot(&files, &label, &out_path, &mut prog);
                drop(prog);
                match res {
                    Ok(msg) => display_message("Snapshot Created", &msg, false, settings),
                    Err(e) => display_message("Snapshot Error", &e, true, settings),
                }
            }
            5 => {
                // Verify snapshot
                let Some(snap_path) = pick_file("Select .mystsnap Baseline File") else {
                    continue;
                };
                let Some(dir) = pick_folder("Select Target Folder to Verify Against Snapshot")
                else {
                    continue;
                };
                let files = match collect_files_recursive(&dir) {
                    Ok(f) => f,
                    Err(e) => {
                        display_message("Path Error", &e, true, settings);
                        continue;
                    }
                };
                let mut prog = new_progress("Verifying Against Baseline", settings);
                let res = verify_integrity_snapshot(&snap_path, &files, &mut prog);
                drop(prog);
                match res {
                    Ok(msg) => display_message("Integrity Verification", &msg, false, settings),
                    Err(e) => display_message("Verification Error", &e, true, settings),
                }
            }
            6 => {
                // Exact Duplicate Finder
                let Some(dir) = pick_folder("Select Folder to Scan for Exact Duplicates") else {
                    continue;
                };
                let files = match collect_files_recursive(&dir) {
                    Ok(f) => f,
                    Err(e) => {
                        display_message("Path Error", &e, true, settings);
                        continue;
                    }
                };
                let mut prog = new_progress("Scanning Exact Duplicates", settings);
                let res = find_folder_duplicates(&files, &mut prog);
                drop(prog);
                match res {
                    Ok(rep) => {
                        display_message("Duplicate Finder Report", &rep.report_text, false, settings);
                        if !rep.duplicate_abs_paths.is_empty() {
                            let act_menu = vec![
                                MenuItem::new(
                                    &format!(
                                        "Delete All {} Duplicate Files Now (Keep 1st Copy of Each)",
                                        rep.duplicate_abs_paths.len()
                                    ),
                                    "Deletes only the [DUP] files listed above, freeing disk space.",
                                ),
                                MenuItem::new(
                                    "Save Cleanup Script (.bat / .sh)",
                                    "Write a delete script so you can review before running.",
                                ),
                                MenuItem::new("Done", "Leave all files untouched."),
                            ];
                            if let Some(a) = show_menu(
                                "Duplicate Cleanup Action",
                                &act_menu,
                                settings,
                                Some(&format!(
                                    "Reclaimable Space: {}",
                                    format_bytes_human(rep.total_wasted)
                                )),
                                2,
                            ) {
                                if a == 0
                                    && prompt_confirm(
                                        "Confirm Duplicate Deletion",
                                        &format!(
                                            "This will permanently delete {} duplicate file(s) ({}), keeping the first [KEEP] copy in each group.",
                                            rep.duplicate_abs_paths.len(),
                                            format_bytes_human(rep.total_wasted)
                                        ),
                                        palette,
                                    )
                                {
                                    let mut deleted = 0usize;
                                    let mut errs = Vec::new();
                                    for p in &rep.duplicate_abs_paths {
                                        match fs::remove_file(p) {
                                            Ok(_) => deleted += 1,
                                            Err(e) => errs.push(format!("{}: {e}", p.display())),
                                        }
                                    }
                                    let summary = if errs.is_empty() {
                                        format!("Deleted {deleted} duplicate file(s).")
                                    } else {
                                        format!(
                                            "Deleted {deleted} duplicate(s), {} error(s):\n{}",
                                            errs.len(),
                                            errs.join("\n")
                                        )
                                    };
                                    display_message("Cleanup Result", &summary, !errs.is_empty(), settings);
                                } else if a == 1 {
                                    #[cfg(target_os = "windows")]
                                    let def_name = "cleanup_duplicates.bat";
                                    #[cfg(not(target_os = "windows"))]
                                    let def_name = "cleanup_duplicates.sh";
                                    if let Some(dest) =
                                        pick_save_file("Save Duplicate Cleanup Script", def_name)
                                    {
                                        #[cfg(target_os = "windows")]
                                        let script = {
                                            let mut lines = vec!["@echo off".to_string()];
                                            for p in &rep.duplicate_abs_paths {
                                                lines.push(format!("del /f /q \"{}\"", p.display()));
                                            }
                                            lines.join("\r\n")
                                        };
                                        #[cfg(not(target_os = "windows"))]
                                        let script = {
                                            let mut lines = vec!["#!/usr/bin/env bash".to_string()];
                                            for p in &rep.duplicate_abs_paths {
                                                let q = p.display().to_string().replace('\'', "'\\''");
                                                lines.push(format!("rm -f '{q}'"));
                                            }
                                            lines.join("\n")
                                        };
                                        match fs::write(&dest, script.as_bytes()) {
                                            Ok(_) => display_message(
                                                "Saved Script",
                                                &format!("Wrote cleanup script to {}", dest.display()),
                                                false,
                                                settings,
                                            ),
                                            Err(e) => display_message(
                                                "Save Error",
                                                &format!("Failed: {e}"),
                                                true,
                                                settings,
                                            ),
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => display_message("Duplicate Scan Error", &e, true, settings),
                }
            }
            7 => {
                // Verify File Checksums
                let Some(path) = pick_file("Select File to Compute Checksums") else {
                    continue;
                };
                if !path.is_file() {
                    display_message("Error", "Target must be an existing file.", true, settings);
                    continue;
                }
                let expected = prompt_line(
                    "Expected Hash (Optional)",
                    "Paste expected SHA-256/SHA-512/SHA-1/MD5 hash to verify, or press Enter to skip:",
                    None,
                    palette,
                );
                let mut prog = new_progress("Computing File Checksums", settings);
                let res = compute_file_checksums(&path, expected.as_deref(), &mut prog);
                drop(prog);
                match res {
                    Ok(msg) => display_message("File Checksums", &msg, false, settings),
                    Err(e) => display_message("Checksum Error", &e, true, settings),
                }
            }
            _ => {
                // Shredder
                let mode_items = vec![
                    MenuItem::new("Pick File (Explorer)", "Shred a single file permanently."),
                    MenuItem::new(
                        "Pick Folder (Explorer)",
                        "Shred every file and subfolder inside a directory.",
                    ),
                    MenuItem::new("Back", "Cancel."),
                ];
                let Some(midx) = show_menu("File / Folder Shredder", &mode_items, settings, None, 0)
                else {
                    continue;
                };
                if midx >= 2 {
                    continue;
                }
                let target = if midx == 0 {
                    pick_file("Select File to Permanently Shred")
                } else {
                    pick_folder("Select Folder to Permanently Shred")
                };
                let Some(target) = target else {
                    continue;
                };
                if !target.exists() {
                    display_message(
                        "Error",
                        &format!("Path does not exist: {}", target.display()),
                        true,
                        settings,
                    );
                    continue;
                }
                let warning = format!(
                    "IRREVERSIBLE DESTRUCTIVE DISK WIPE!\n\n\
                     Target: {}\n\
                     Mode:   {}-pass overwrite (Random + 0x00 + 0xFF) + fsync + filename scrub + unlink\n\n\
                     Once confirmed, this data CANNOT be recovered.",
                    target.display(),
                    settings.shred_passes
                );
                if !prompt_confirm("CONFIRM PERMANENT SHRED", &warning, palette) {
                    continue;
                }
                let mut prog = new_progress("Shredding Target", settings);
                let res = shred_target_path(&target, settings.shred_passes, &mut prog);
                drop(prog);
                match res {
                    Ok(msg) => display_message("Shred Complete", &msg, false, settings),
                    Err(e) => display_message("Shred Error", &e, true, settings),
                }
            }
        }
    }
}

fn run_network_menu(settings: &MystifySettings) {
    let palette = settings.theme.palette();
    let mut hint = 0usize;
    loop {
        let items = vec![
            MenuItem::new(
                "Ping Host",
                "ICMP ping with per-probe RTT stats & automatic TCP/443-80 fallback.",
            ),
            MenuItem::new("DNS Lookup", "Resolve A/AAAA records for a hostname."),
            MenuItem::new(
                "Local Network IP",
                "Detect primary outbound local interface IPv4 address.",
            ),
            MenuItem::new(
                "TCP Port Scan",
                "Check open/closed/timeout status on custom or default TCP ports.",
            ),
            MenuItem::new(
                "HTTP & TLS Certificate Inspector",
                "Inspect HTTP status, headers, TLS cipher & X.509 cert expiry.",
            ),
            MenuItem::new(
                "Multi-Target Sweep",
                "Sweep up to 50 hosts, host:ports, or HTTP URLs in one batch.",
            ),
            MenuItem::new(
                "HTTP Latency Benchmark",
                "Measure min/avg/p95/max HTTP latency over 1-25 requests.",
            ),
            MenuItem::new(
                "Flush OS DNS Cache",
                "Run native OS DNS resolver flush (ipconfig /flushdns on Windows).",
            ),
            MenuItem::new("Back", "Return to Main Menu."),
        ];

        let Some(idx) = show_menu("Network & Web Tools", &items, settings, None, hint) else {
            return;
        };
        hint = idx;
        if idx >= 8 {
            return;
        }

        match idx {
            0 => {
                if let Some(host) =
                    prompt_line("Ping Host", "Enter hostname or IP:", Some("1.1.1.1"), palette)
                {
                    let mut prog = new_progress(&format!("Pinging {host}"), settings);
                    let res = ping_host(&host, &mut prog);
                    drop(prog);
                    match res {
                        Ok(msg) => display_message("Ping Results", &msg, false, settings),
                        Err(e) => display_message("Ping Error", &e, true, settings),
                    }
                }
            }
            1 => {
                if let Some(host) =
                    prompt_line("DNS Lookup", "Enter domain name:", Some("github.com"), palette)
                {
                    match dns_lookup(&host) {
                        Ok(msg) => display_message("DNS Lookup", &msg, false, settings),
                        Err(e) => display_message("DNS Error", &e, true, settings),
                    }
                }
            }
            2 => match get_local_ip() {
                Ok(msg) => display_message("Local IP", &msg, false, settings),
                Err(e) => display_message("Network Error", &e, true, settings),
            },
            3 => {
                let Some(host) = prompt_line(
                    "TCP Port Scan",
                    "Enter target host or IP:",
                    Some("127.0.0.1"),
                    palette,
                ) else {
                    continue;
                };
                let Some(ports) = prompt_line(
                    "TCP Port Scan",
                    "Enter comma-separated ports:",
                    Some(&settings.default_ports),
                    palette,
                ) else {
                    continue;
                };
                let mut prog = new_progress(&format!("Scanning {host}"), settings);
                let res = tcp_port_check(&host, &ports, &settings.default_ports, &mut prog);
                drop(prog);
                match res {
                    Ok(msg) => display_message("TCP Port Scan", &msg, false, settings),
                    Err(e) => display_message("Port Scan Error", &e, true, settings),
                }
            }
            4 => {
                if let Some(url) = prompt_line(
                    "HTTP & TLS Inspector",
                    "Enter domain or HTTPS/HTTP URL:",
                    Some("https://github.com"),
                    palette,
                ) {
                    match http_inspect(&url) {
                        Ok(msg) => display_message("HTTP & TLS Inspector", &msg, false, settings),
                        Err(e) => display_message("HTTP Error", &e, true, settings),
                    }
                }
            }
            5 => {
                if let Some(raw) =
                    prompt_paste_window("Multi-Target Sweep (one host/URL per line)", settings)
                {
                    let mut prog = new_progress("Multi-Target Sweep", settings);
                    let res = multi_target_sweep(&raw, &mut prog);
                    drop(prog);
                    match res {
                        Ok(msg) => display_message("Multi-Target Sweep", &msg, false, settings),
                        Err(e) => display_message("Sweep Error", &e, true, settings),
                    }
                }
            }
            6 => {
                let Some(url) = prompt_line(
                    "HTTP Benchmark",
                    "Enter target HTTP/HTTPS URL:",
                    Some("https://example.com"),
                    palette,
                ) else {
                    continue;
                };
                let count_str = prompt_line(
                    "HTTP Benchmark",
                    "Number of requests (1-25):",
                    Some("10"),
                    palette,
                )
                .unwrap_or_else(|| "10".to_string());
                let count = count_str.trim().parse::<usize>().unwrap_or(10);
                let mut prog = new_progress("HTTP Benchmark", settings);
                let res = http_benchmark(&url, count, &mut prog);
                drop(prog);
                match res {
                    Ok(msg) => display_message("HTTP Benchmark", &msg, false, settings),
                    Err(e) => display_message("Benchmark Error", &e, true, settings),
                }
            }
            _ => match flush_dns_cache() {
                Ok(msg) => display_message("Flush DNS Cache", &msg, false, settings),
                Err(e) => display_message("Flush DNS Error", &e, true, settings),
            },
        }
    }
}

fn run_settings_menu(settings: &mut MystifySettings) {
    let mut hint = 0usize;
    loop {
        let palette = settings.theme.palette();
        let on_off = |b: bool| if b { "ON" } else { "OFF" };
        let items = vec![
            MenuItem::new(
                &format!("Theme: {}", settings.theme.label()),
                "Cycle terminal color theme palette.",
            ),
            MenuItem::new(
                &format!("ASCII Banner: {}", on_off(settings.show_banner)),
                "Show or hide the top Mystify ASCII logo.",
            ),
            MenuItem::new(
                &format!("Bottom Description Bar: {}", on_off(settings.show_desc_bar)),
                "Show or hide the INFO line at the bottom of menus.",
            ),
            MenuItem::new(
                &format!("Auto-Copy Output: {}", on_off(settings.auto_copy)),
                "Automatically copy non-error results to clipboard when viewed.",
            ),
            MenuItem::new(
                &format!(
                    "Auto-Check Updates on Launch: {}",
                    on_off(settings.auto_check_updates)
                ),
                "Query GitHub Releases silently at startup.",
            ),
            MenuItem::new(
                &format!("Default JS Bundle Mode: {}", settings.default_js_bundle.label()),
                "Cycle Ask / Split (.js + .bin) / Single (.js) for JS VM obfuscator.",
            ),
            MenuItem::new(
                &format!("Shredder Passes: {}-Pass", settings.shred_passes),
                "Cycle disk shredder overwrite passes (1, 3, or 7).",
            ),
            MenuItem::new(
                &format!("Extractor Dedupe: {}", settings.extractor_dedupe.label()),
                "Cycle Off / Unique / Unique + Sorted for extracted matches.",
            ),
            MenuItem::new(
                &format!("Default TCP Scan Ports: {}", settings.default_ports),
                "Edit default port list used by TCP Port Scan.",
            ),
            MenuItem::new(
                "View / Export Settings JSON",
                "Inspect mystify_settings.json path and serialized configuration.",
            ),
            MenuItem::new(
                "Import Settings JSON",
                "Pick a mystify_settings.json file using Explorer to import.",
            ),
            MenuItem::new(
                "Reset Defaults",
                "Restore factory default settings.",
            ),
            MenuItem::new("Back", "Return to Main Menu."),
        ];

        let Some(idx) = show_menu("Settings", &items, settings, None, hint) else {
            return;
        };
        hint = idx;
        match idx {
            0 => settings.theme = settings.theme.next(),
            1 => settings.show_banner = !settings.show_banner,
            2 => settings.show_desc_bar = !settings.show_desc_bar,
            3 => settings.auto_copy = !settings.auto_copy,
            4 => settings.auto_check_updates = !settings.auto_check_updates,
            5 => settings.default_js_bundle = settings.default_js_bundle.next(),
            6 => settings.shred_passes = settings.next_shred_passes(),
            7 => settings.extractor_dedupe = settings.extractor_dedupe.next(),
            8 => {
                if let Some(p) = prompt_line(
                    "Default Ports",
                    "Enter comma-separated default TCP ports:",
                    Some(&settings.default_ports),
                    palette,
                ) {
                    settings.default_ports = p;
                    *settings = settings.clone().sanitize();
                }
            }
            9 => {
                let path = settings_file_path();
                let json = serde_json::to_string_pretty(settings).unwrap_or_default();
                display_message(
                    "Settings JSON",
                    &format!("Config Path: {}\n\n{json}", path.display()),
                    false,
                    settings,
                );
                continue;
            }
            10 => {
                if let Some(p) = pick_file("Select mystify_settings.json to Import") {
                    match fs::read_to_string(&p)
                        .map_err(|e| e.to_string())
                        .and_then(|s| {
                            serde_json::from_str::<MystifySettings>(&s).map_err(|e| e.to_string())
                        }) {
                        Ok(loaded) => {
                            *settings = loaded.sanitize();
                            let _ = save_settings(settings);
                            display_message(
                                "Imported",
                                "Settings imported and saved.",
                                false,
                                settings,
                            );
                        }
                        Err(e) => display_message("Import Error", &e, true, settings),
                    }
                }
                continue;
            }
            11 => {
                if prompt_confirm(
                    "Reset Settings",
                    "Reset all Mystify settings back to factory defaults?",
                    palette,
                ) {
                    *settings = MystifySettings::default();
                }
            }
            _ => return,
        }

        if let Err(e) = save_settings(settings) {
            display_message("Save Warning", &e, true, settings);
        }
    }
}

fn restart_app() -> ! {
    let _ = crossterm::terminal::disable_raw_mode();
    let _ = std::io::Write::write_all(&mut std::io::stdout(), b"\x1b[0m\x1b[?25h");
    hard_clear();
    if let Ok(exe_path) = std::env::current_exe() {
        let _ = Command::new(exe_path).spawn();
    }
    std::process::exit(0);
}

fn main() {
    enable_ansi_support();
    let _guard = match RawModeGuard::enter() {
        Ok(g) => g,
        Err(e) => {
            eprintln!("Failed initializing terminal raw mode: {e}");
            std::process::exit(1);
        }
    };

    if Path::new("update.bat").exists() {
        let _ = fs::remove_file("update.bat");
    }

    let mut settings = load_settings();
    let mut startup_status: Option<String> = None;
    if settings.auto_check_updates {
        if let Ok(info) = check_for_updates() {
            if info.contains("Update available!") {
                startup_status = Some(format!(
                    "Update available! Select 'Check for Updates' (installed: v{CURRENT_VERSION})."
                ));
            }
        }
    }

    let mut hint = 0usize;
    loop {
        let items = vec![
            MenuItem::new(
                "Code Obfuscator",
                "Custom VM & hardened obfuscators for JS, PowerShell, Batch, and Lua.",
            ),
            MenuItem::new(
                "Encoding & Decoding",
                "Encode & decode text, files, or folders in 12 formats + SMART auto-detect.",
            ),
            MenuItem::new(
                "Network & Web Tools",
                "Ping, DNS lookup, Local IP, TCP ports, HTTP/TLS inspector, sweep, benchmark & Flush DNS.",
            ),
            MenuItem::new(
                "Extractors",
                "Extract Emails, URLs, IPs, Secrets/API keys, JWTs, hashes & custom regex.",
            ),
            MenuItem::new(
                "Privacy & Security",
                "AES-256 .myst locker, .mystvault, snapshots, duplicate finder, checksums & shredder.",
            ),
            MenuItem::new(
                "Settings",
                "Customize theme, UI toggles, shredder passes, JS bundle mode & ports.",
            ),
            MenuItem::new(
                "Check for Updates",
                "Check GitHub Releases for newer Mystify versions.",
            ),
            MenuItem::new("Restart Mystify", "Restart Mystify cleanly."),
            MenuItem::new("Exit", "Exit Mystify cleanly."),
        ];

        let Some(idx) = show_menu(
            "Main Menu",
            &items,
            &settings,
            startup_status.as_deref(),
            hint,
        ) else {
            break;
        };
        hint = idx;
        match idx {
            0 => run_obfuscator_menu(&settings),
            1 => run_encoding_decoding_menu(&settings),
            2 => run_network_menu(&settings),
            3 => run_extractor_menu(&settings),
            4 => run_privacy_menu(&settings),
            5 => run_settings_menu(&mut settings),
            6 => match check_for_updates() {
                Ok(msg) => display_message("Mystify Update Check", &msg, false, &settings),
                Err(e) => display_message("Update Check Failed", &e, true, &settings),
            },
            7 => restart_app(),
            _ => break,
        }
    }
}
