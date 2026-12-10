use crate::logic::DiscoveredFile;
use crate::progress::{format_bytes_human, ProgressUpdate, TerminalProgress, UnitKind};
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use chrono::Utc;
use flate2::read::{DeflateDecoder, ZlibDecoder};
use flate2::write::ZlibEncoder;
use flate2::Compression;
use md5::Md5;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

const MYST_MAGIC: &[u8; 4] = b"MYST";
const MYST_VERSION: u8 = 0x01;
const MYST_VAULT_MAGIC: &[u8; 6] = b"MYSTV1";
const MYST_VAULT_VERSION: u8 = 0x01;
const PBKDF2_ITERATIONS: u32 = 250_000;
const IO_CHUNK: usize = 1024 * 1024; // 1 MB chunks

fn derive_aes_key(passphrase: &str, salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), salt, PBKDF2_ITERATIONS, &mut key);
    key
}

fn sanitize_filename(name: &str) -> String {
    let base = name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("decrypted.bin")
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
        .collect::<String>();
    let cleaned = base.trim();
    if cleaned.is_empty() {
        "decrypted.bin".to_string()
    } else {
        cleaned.to_string()
    }
}

fn sanitize_rel_path(rel: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for seg in rel.replace('\\', "/").split('/') {
        let cleaned: String = seg
            .chars()
            .filter(|c| !c.is_control() && !matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
            .collect();
        let t = cleaned.trim();
        if t.is_empty() || t == "." || t == ".." {
            continue;
        }
        out.push(t);
    }
    if out.as_os_str().is_empty() {
        out.push("file.bin");
    }
    out
}

fn read_file_chunked_progress(
    path: &Path,
    stage_cur: usize,
    stage_tot: usize,
    stage_label: &str,
    prog: &mut TerminalProgress,
) -> Result<Vec<u8>, String> {
    let mut file = File::open(path).map_err(|e| format!("Failed to open {}: {e}", path.display()))?;
    let total_size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string());

    let mut out = Vec::with_capacity(total_size as usize);
    let mut buf = vec![0u8; IO_CHUNK];
    let mut read_so_far: u64 = 0;

    prog.update(
        &ProgressUpdate {
            stage_current: stage_cur,
            stage_total: stage_tot,
            stage_label: stage_label.to_string(),
            completed_units: 0,
            total_units: total_size.max(1),
            unit_kind: UnitKind::Bytes,
            current_item: Some(name.clone()),
            log_line: None,
        },
        true,
    );

    loop {
        if prog.poll_cancel() {
            return Err("Operation cancelled by user.".to_string());
        }
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Read error on {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        read_so_far += n as u64;
        prog.update(
            &ProgressUpdate {
                stage_current: stage_cur,
                stage_total: stage_tot,
                stage_label: stage_label.to_string(),
                completed_units: read_so_far,
                total_units: total_size.max(1),
                unit_kind: UnitKind::Bytes,
                current_item: Some(name.clone()),
                log_line: None,
            },
            false,
        );
    }
    Ok(out)
}

pub fn encrypt_file_to_myst(
    input_path: &Path,
    output_path: &Path,
    passphrase: &str,
    prog: &mut TerminalProgress,
) -> Result<String, String> {
    if passphrase.len() < 4 {
        return Err("Passphrase must be at least 4 characters.".to_string());
    }
    let file_bytes = read_file_chunked_progress(input_path, 1, 3, "Reading source file", prog)?;
    let orig_name = sanitize_filename(
        &input_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "file.bin".to_string()),
    );
    let name_bytes = orig_name.as_bytes();
    if name_bytes.len() > u16::MAX as usize {
        return Err("Filename exceeds 65535 bytes.".to_string());
    }

    let mut inner = Vec::with_capacity(2 + name_bytes.len() + file_bytes.len());
    inner.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    inner.extend_from_slice(name_bytes);
    inner.extend_from_slice(&file_bytes);

    prog.update(
        &ProgressUpdate {
            stage_current: 2,
            stage_total: 3,
            stage_label: "Deriving AES-256 key (PBKDF2-HMAC-SHA256, 250k rounds)".to_string(),
            completed_units: 1,
            total_units: 3,
            unit_kind: UnitKind::Steps,
            current_item: Some(orig_name.clone()),
            log_line: Some(format!(
                "Read {} from {}",
                format_bytes_human(file_bytes.len() as u64),
                orig_name
            )),
        },
        true,
    );
    if prog.poll_cancel() {
        return Err("Operation cancelled by user.".to_string());
    }

    let mut salt = [0u8; 16];
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut iv);
    let key = derive_aes_key(passphrase, &salt);

    prog.update(
        &ProgressUpdate {
            stage_current: 3,
            stage_total: 3,
            stage_label: "Encrypting payload with AES-256-GCM & writing .myst".to_string(),
            completed_units: 2,
            total_units: 3,
            unit_kind: UnitKind::Steps,
            current_item: Some(output_path.display().to_string()),
            log_line: Some("PBKDF2 key derived (250,000 iterations)".to_string()),
        },
        true,
    );

    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("Cipher init error: {e}"))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&iv), inner.as_slice())
        .map_err(|_| "AES-256-GCM encryption failed.".to_string())?;

    let mut out = Vec::with_capacity(4 + 1 + 16 + 12 + ciphertext.len());
    out.extend_from_slice(MYST_MAGIC);
    out.push(MYST_VERSION);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ciphertext);

    fs::write(output_path, &out)
        .map_err(|e| format!("Failed writing {}: {e}", output_path.display()))?;

    prog.update(
        &ProgressUpdate {
            stage_current: 3,
            stage_total: 3,
            stage_label: "Encryption complete".to_string(),
            completed_units: 3,
            total_units: 3,
            unit_kind: UnitKind::Steps,
            current_item: Some(output_path.display().to_string()),
            log_line: None,
        },
        true,
    );

    Ok(format!(
        "Encrypted cleanly using PBKDF2-SHA256 (250,000 rounds) + AES-256-GCM.\n\
         Source:      {} ({})\n\
         Output File: {} ({})",
        input_path.display(),
        format_bytes_human(file_bytes.len() as u64),
        output_path.display(),
        format_bytes_human(out.len() as u64)
    ))
}

pub fn decrypt_myst_file(
    input_path: &Path,
    output_dir: &Path,
    passphrase: &str,
    prog: &mut TerminalProgress,
) -> Result<String, String> {
    if passphrase.is_empty() {
        return Err("Passphrase is required.".to_string());
    }
    let raw = read_file_chunked_progress(input_path, 1, 3, "Reading .myst container", prog)?;
    if raw.len() < 33 + 16 + 2 {
        return Err("Invalid or truncated .myst file.".to_string());
    }
    if &raw[..4] != MYST_MAGIC {
        return Err("Not a valid .myst encrypted file (bad magic header).".to_string());
    }
    if raw[4] != MYST_VERSION {
        return Err(format!("Unsupported .myst format version ({}).", raw[4]));
    }
    let salt = &raw[5..21];
    let iv = &raw[21..33];
    let ciphertext = &raw[33..];

    prog.update(
        &ProgressUpdate {
            stage_current: 2,
            stage_total: 3,
            stage_label: "Deriving key via PBKDF2-SHA256 (250k rounds)".to_string(),
            completed_units: 1,
            total_units: 3,
            unit_kind: UnitKind::Steps,
            current_item: Some(input_path.display().to_string()),
            log_line: None,
        },
        true,
    );
    if prog.poll_cancel() {
        return Err("Operation cancelled by user.".to_string());
    }

    let key = derive_aes_key(passphrase, salt);

    prog.update(
        &ProgressUpdate {
            stage_current: 3,
            stage_total: 3,
            stage_label: "Decrypting & verifying AES-GCM auth tag".to_string(),
            completed_units: 2,
            total_units: 3,
            unit_kind: UnitKind::Steps,
            current_item: Some(input_path.display().to_string()),
            log_line: None,
        },
        true,
    );

    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("Cipher init error: {e}"))?;
    let inner = cipher
        .decrypt(Nonce::from_slice(iv), ciphertext)
        .map_err(|_| "Decryption failed: Wrong passphrase or corrupted .myst file.".to_string())?;

    if inner.len() < 2 {
        return Err("Decrypted payload is malformed.".to_string());
    }
    let name_len = u16::from_be_bytes([inner[0], inner[1]]) as usize;
    if 2 + name_len > inner.len() {
        return Err("Decrypted filename header is malformed.".to_string());
    }
    let decoded_name = sanitize_filename(&String::from_utf8_lossy(&inner[2..2 + name_len]));
    let payload = &inner[2 + name_len..];

    fs::create_dir_all(output_dir)
        .map_err(|e| format!("Failed creating output folder {}: {e}", output_dir.display()))?;
    let mut dest = output_dir.join(&decoded_name);
    if dest.exists() {
        dest = output_dir.join(format!("restored_{decoded_name}"));
    }
    fs::write(&dest, payload)
        .map_err(|e| format!("Failed writing restored file {}: {e}", dest.display()))?;

    prog.update(
        &ProgressUpdate {
            stage_current: 3,
            stage_total: 3,
            stage_label: "Verified & decrypted".to_string(),
            completed_units: 3,
            total_units: 3,
            unit_kind: UnitKind::Steps,
            current_item: Some(dest.display().to_string()),
            log_line: Some(format!("Restored {}", dest.display())),
        },
        true,
    );

    Ok(format!(
        "AES-GCM Auth Tag Verified!\n\
         Original Name: {decoded_name}\n\
         Restored File: {} ({})",
        dest.display(),
        format_bytes_human(payload.len() as u64)
    ))
}

pub fn compute_file_checksums(
    path: &Path,
    expected_hash: Option<&str>,
    prog: &mut TerminalProgress,
) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("Failed to open {}: {e}", path.display()))?;
    let total_size = file.metadata().map(|m| m.len()).unwrap_or(0);
    let filename = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string());

    let mut h256 = Sha256::new();
    let mut h512 = Sha512::new();
    let mut h1 = Sha1::new();
    let mut hmd5 = Md5::new();

    let mut buf = vec![0u8; IO_CHUNK];
    let mut done: u64 = 0;

    prog.update(
        &ProgressUpdate {
            stage_current: 1,
            stage_total: 1,
            stage_label: "Streaming file & hashing SHA-256 / SHA-512 / SHA-1 / MD5".to_string(),
            completed_units: 0,
            total_units: total_size.max(1),
            unit_kind: UnitKind::Bytes,
            current_item: Some(filename.clone()),
            log_line: None,
        },
        true,
    );

    loop {
        if prog.poll_cancel() {
            return Err("Operation cancelled by user.".to_string());
        }
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Read error on {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];
        h256.update(slice);
        h512.update(slice);
        h1.update(slice);
        hmd5.update(slice);
        done += n as u64;

        prog.update(
            &ProgressUpdate {
                stage_current: 1,
                stage_total: 1,
                stage_label: "Streaming file & hashing SHA-256 / SHA-512 / SHA-1 / MD5".to_string(),
                completed_units: done,
                total_units: total_size.max(1),
                unit_kind: UnitKind::Bytes,
                current_item: Some(filename.clone()),
                log_line: None,
            },
            false,
        );
    }

    let sha256 = hex::encode(h256.finalize());
    let sha512 = hex::encode(h512.finalize());
    let sha1 = hex::encode(h1.finalize());
    let md5 = hex::encode(hmd5.finalize());

    let mut lines = vec![
        format!("File:    {}", path.display()),
        format!(
            "Size:    {total_size} bytes ({})",
            format_bytes_human(total_size)
        ),
        String::new(),
        format!("SHA-256: {sha256}"),
        format!("SHA-512: {sha512}"),
        format!("SHA-1:   {sha1}"),
        format!("MD5:     {md5}"),
    ];

    if let Some(raw_exp) = expected_hash {
        let mut norm = raw_exp.trim().to_lowercase();
        for prefix in ["sha-256:", "sha256:", "sha-256=", "sha256=", "sha-512:", "sha512:", "sha-1:", "sha1:", "md5:", "md5="] {
            if let Some(rest) = norm.strip_prefix(prefix) {
                norm = rest.trim().to_string();
                break;
            }
        }
        norm = norm
            .strip_prefix("0x")
            .unwrap_or(&norm)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();

        if !norm.is_empty() {
            let matched = if norm == sha256 {
                Some("SHA-256")
            } else if norm == sha512 {
                Some("SHA-512")
            } else if norm == sha1 {
                Some("SHA-1")
            } else if norm == md5 {
                Some("MD5")
            } else {
                None
            };
            lines.push(String::new());
            lines.push(format!("Expected: {norm}"));
            lines.push(match matched {
                Some(algo) => format!("Verdict:  MATCH ({algo})"),
                None => "Verdict:  MISMATCH (no digest matches expected hash)".to_string(),
            });
        }
    }

    Ok(lines.join("\n"))
}

// ---------- Encrypted Multi-File / Folder Vault (.mystvault) ----------

#[derive(Serialize, Deserialize)]
struct VaultManifestEntry {
    path: String,
    size: usize,
    sha256: String,
}

#[derive(Serialize, Deserialize)]
struct VaultManifest {
    #[serde(rename = "createdAt")]
    created_at: String,
    entries: Vec<VaultManifestEntry>,
}

pub struct VaultRawEntry {
    pub rel_path: String,
    pub bytes: Vec<u8>,
}

pub fn pack_encrypted_vault(
    entries: Vec<VaultRawEntry>,
    output_path: &Path,
    passphrase: &str,
    prog: &mut TerminalProgress,
) -> Result<String, String> {
    if passphrase.len() < 4 {
        return Err("Passphrase must be at least 4 characters.".to_string());
    }
    if entries.is_empty() {
        return Err("No entries provided for vault.".to_string());
    }

    let total_orig: u64 = entries.iter().map(|e| e.bytes.len() as u64).sum::<u64>().max(1);
    let mut hashed_bytes: u64 = 0;
    let mut manifest_entries = Vec::with_capacity(entries.len());
    let mut clean_entries = Vec::with_capacity(entries.len());

    for (i, e) in entries.into_iter().enumerate() {
        if prog.poll_cancel() {
            return Err("Operation cancelled by user.".to_string());
        }
        let clean_path = sanitize_rel_path(&e.rel_path)
            .to_string_lossy()
            .replace('\\', "/");
        let sha256 = hex::encode(Sha256::digest(&e.bytes));
        manifest_entries.push(VaultManifestEntry {
            path: clean_path.clone(),
            size: e.bytes.len(),
            sha256: sha256.clone(),
        });
        hashed_bytes += e.bytes.len() as u64;

        prog.update(
            &ProgressUpdate {
                stage_current: 1,
                stage_total: 3,
                stage_label: format!(
                    "Computing SHA-256 manifest ({}/{})",
                    i + 1,
                    manifest_entries.capacity()
                ),
                completed_units: hashed_bytes,
                total_units: total_orig,
                unit_kind: UnitKind::Bytes,
                current_item: Some(clean_path.clone()),
                log_line: Some(format!("{}  {clean_path}", &sha256[..12])),
            },
            i == 0,
        );
        clean_entries.push(e.bytes);
    }

    let manifest = VaultManifest {
        created_at: Utc::now().to_rfc3339(),
        entries: manifest_entries,
    };
    let manifest_json =
        serde_json::to_vec(&manifest).map_err(|e| format!("Manifest JSON error: {e}"))?;

    let mut raw_archive =
        Vec::with_capacity(4 + manifest_json.len() + total_orig as usize);
    raw_archive.extend_from_slice(&(manifest_json.len() as u32).to_be_bytes());
    raw_archive.extend_from_slice(&manifest_json);
    for b in &clean_entries {
        raw_archive.extend_from_slice(b);
    }

    prog.update(
        &ProgressUpdate {
            stage_current: 2,
            stage_total: 3,
            stage_label: "Compressing archive payload (DEFLATE)".to_string(),
            completed_units: 1,
            total_units: 2,
            unit_kind: UnitKind::Steps,
            current_item: Some(format_bytes_human(raw_archive.len() as u64)),
            log_line: None,
        },
        true,
    );

    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&raw_archive)
        .map_err(|e| format!("Compression error: {e}"))?;
    let compressed_payload = encoder
        .finish()
        .map_err(|e| format!("Compression finalize error: {e}"))?;

    prog.update(
        &ProgressUpdate {
            stage_current: 3,
            stage_total: 3,
            stage_label: "Deriving PBKDF2-SHA256 key & encrypting AES-256-GCM vault".to_string(),
            completed_units: 2,
            total_units: 3,
            unit_kind: UnitKind::Steps,
            current_item: Some(output_path.display().to_string()),
            log_line: Some(format!(
                "Compressed {} -> {}",
                format_bytes_human(raw_archive.len() as u64),
                format_bytes_human(compressed_payload.len() as u64)
            )),
        },
        true,
    );

    let mut salt = [0u8; 16];
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut iv);
    let key = derive_aes_key(passphrase, &salt);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("Cipher error: {e}"))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&iv), compressed_payload.as_slice())
        .map_err(|_| "Vault encryption failed.".to_string())?;

    let mut out = Vec::with_capacity(6 + 1 + 1 + 16 + 12 + ciphertext.len());
    out.extend_from_slice(MYST_VAULT_MAGIC);
    out.push(MYST_VAULT_VERSION);
    out.push(1); // DEFLATE compressed
    out.extend_from_slice(&salt);
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ciphertext);

    fs::write(output_path, &out)
        .map_err(|e| format!("Failed writing {}: {e}", output_path.display()))?;

    let mut preview = vec![
        format!("Vault File:     {}", output_path.display()),
        format!("Entries Packed: {}", manifest.entries.len()),
        format!("Original Size:  {}", format_bytes_human(total_orig)),
        format!(
            "Compressed:     {}",
            format_bytes_human(compressed_payload.len() as u64)
        ),
        format!(
            "Encrypted Size: {} (AES-256-GCM + PBKDF2-250k)",
            format_bytes_human(out.len() as u64)
        ),
        String::new(),
        "--- Manifest Preview ---".to_string(),
    ];
    for m in manifest.entries.iter().take(40) {
        preview.push(format!("  {}  {:>9} B  {}", &m.sha256[..12], m.size, m.path));
    }
    if manifest.entries.len() > 40 {
        preview.push(format!("  ... ({} more files)", manifest.entries.len() - 40));
    }
    Ok(preview.join("\n"))
}

pub fn unpack_encrypted_vault(
    vault_path: &Path,
    extract_dir: &Path,
    passphrase: &str,
    prog: &mut TerminalProgress,
) -> Result<String, String> {
    if passphrase.is_empty() {
        return Err("Passphrase is required.".to_string());
    }
    let raw = read_file_chunked_progress(vault_path, 1, 3, "Reading .mystvault container", prog)?;
    if raw.len() < 36 + 16 + 4 {
        return Err("Invalid or truncated .mystvault archive.".to_string());
    }
    if &raw[..6] != MYST_VAULT_MAGIC {
        return Err("Not a valid .mystvault archive (bad magic header).".to_string());
    }
    if raw[6] != MYST_VAULT_VERSION {
        return Err(format!("Unsupported .mystvault version ({}).", raw[6]));
    }
    let compressed = (raw[7] & 1) != 0;
    let salt = &raw[8..24];
    let iv = &raw[24..36];
    let ciphertext = &raw[36..];

    prog.update(
        &ProgressUpdate {
            stage_current: 2,
            stage_total: 3,
            stage_label: "Decrypting AES-256-GCM vault & verifying auth tag".to_string(),
            completed_units: 1,
            total_units: 3,
            unit_kind: UnitKind::Steps,
            current_item: Some(vault_path.display().to_string()),
            log_line: None,
        },
        true,
    );

    let key = derive_aes_key(passphrase, salt);
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| format!("Cipher error: {e}"))?;
    let decrypted = cipher
        .decrypt(Nonce::from_slice(iv), ciphertext)
        .map_err(|_| "Vault decryption failed: Wrong passphrase or tampered archive.".to_string())?;

    let archive_bytes = if compressed {
        let mut z = ZlibDecoder::new(decrypted.as_slice());
        let mut out = Vec::new();
        if z.read_to_end(&mut out).is_ok() {
            out
        } else {
            let mut d = DeflateDecoder::new(decrypted.as_slice());
            let mut raw_out = Vec::new();
            d.read_to_end(&mut raw_out)
                .map_err(|e| format!("Decompression failed: {e}"))?;
            raw_out
        }
    } else {
        decrypted
    };

    if archive_bytes.len() < 4 {
        return Err("Corrupted vault inner stream.".to_string());
    }
    let manifest_len =
        u32::from_be_bytes([archive_bytes[0], archive_bytes[1], archive_bytes[2], archive_bytes[3]])
            as usize;
    if 4 + manifest_len > archive_bytes.len() {
        return Err("Corrupted vault manifest header.".to_string());
    }
    let manifest: VaultManifest = serde_json::from_slice(&archive_bytes[4..4 + manifest_len])
        .map_err(|e| format!("Vault manifest parse error: {e}"))?;

    fs::create_dir_all(extract_dir)
        .map_err(|e| format!("Failed creating output dir {}: {e}", extract_dir.display()))?;

    let mut cursor = 4 + manifest_len;
    let mut verified_count = 0usize;
    let mut total_bytes = 0usize;
    let total_entries = manifest.entries.len().max(1);
    let mut report_entries = Vec::with_capacity(manifest.entries.len());

    for (i, meta) in manifest.entries.iter().enumerate() {
        if prog.poll_cancel() {
            return Err("Operation cancelled by user.".to_string());
        }
        if cursor + meta.size > archive_bytes.len() {
            return Err(format!("Vault truncated before entry: {}", meta.path));
        }
        let data = &archive_bytes[cursor..cursor + meta.size];
        cursor += meta.size;

        let actual_sha = hex::encode(Sha256::digest(data));
        let ok = actual_sha == meta.sha256;
        if ok {
            verified_count += 1;
        }
        total_bytes += data.len();

        let rel = sanitize_rel_path(&meta.path);
        // Ensure zero path traversal outside extract_dir
        let safe_rel: PathBuf = rel
            .components()
            .filter(|c| matches!(c, Component::Normal(_)))
            .collect();
        let target_path = extract_dir.join(&safe_rel);
        if let Some(parent) = target_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed creating dir {}: {e}", parent.display()))?;
        }
        fs::write(&target_path, data)
            .map_err(|e| format!("Failed writing restored file {}: {e}", target_path.display()))?;

        let rel_str = safe_rel.to_string_lossy().to_string();
        report_entries.push(format!(
            "  [{}] {:>9} B  {}  {rel_str}",
            if ok { "VERIFIED" } else { "MISMATCH" },
            data.len(),
            &actual_sha[..12]
        ));

        prog.update(
            &ProgressUpdate {
                stage_current: 3,
                stage_total: 3,
                stage_label: format!("Extracting & verifying ({}/{})", i + 1, total_entries),
                completed_units: (i + 1) as u64,
                total_units: total_entries as u64,
                unit_kind: UnitKind::Files,
                current_item: Some(rel_str.clone()),
                log_line: Some(format!("{} {rel_str}", if ok { "OK  " } else { "FAIL" })),
            },
            i + 1 == total_entries,
        );
    }

    let mut lines = vec![
        format!("Vault Archive:  {}", vault_path.display()),
        format!("Extracted To:   {}", extract_dir.display()),
        format!("Created At:     {}", manifest.created_at),
        format!("Files Verified: {verified_count} / {}", report_entries.len()),
        format!(
            "Total Restored: {} ({total_bytes} B)",
            format_bytes_human(total_bytes as u64)
        ),
        String::new(),
        "--- Restored Files ---".to_string(),
    ];
    lines.extend(report_entries);
    Ok(lines.join("\n"))
}

// ---------- Directory Integrity Snapshot & Tamper Verifier (.mystsnap) ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotFileEntry {
    pub path: String,
    pub size: u64,
    #[serde(rename = "lastModified")]
    pub last_modified: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntegritySnapshot {
    pub format: String,
    #[serde(rename = "createdAt")]
    pub created_at: String,
    #[serde(rename = "rootLabel")]
    pub root_label: String,
    #[serde(rename = "fileCount")]
    pub file_count: usize,
    #[serde(rename = "totalBytes")]
    pub total_bytes: u64,
    pub entries: Vec<SnapshotFileEntry>,
    #[serde(rename = "manifestSha256")]
    pub manifest_sha256: String,
}

fn sha256_file_stream(path: &Path) -> Result<(String, u64), String> {
    let mut file = File::open(path).map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    let mtime = file
        .metadata()
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; IO_CHUNK];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Read error on {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok((hex::encode(hasher.finalize()), mtime))
}

pub fn create_integrity_snapshot(
    files: &[DiscoveredFile],
    root_label: &str,
    output_path: &Path,
    prog: &mut TerminalProgress,
) -> Result<String, String> {
    let total_bytes: u64 = files.iter().map(|f| f.size).sum::<u64>().max(1);
    let mut done_bytes = 0u64;
    let mut entries = Vec::with_capacity(files.len());

    for (i, f) in files.iter().enumerate() {
        if prog.poll_cancel() {
            return Err("Operation cancelled by user.".to_string());
        }
        prog.update(
            &ProgressUpdate {
                stage_current: 1,
                stage_total: 2,
                stage_label: format!("Hashing baseline files ({}/{})", i + 1, files.len()),
                completed_units: done_bytes,
                total_units: total_bytes,
                unit_kind: UnitKind::Bytes,
                current_item: Some(f.rel_path.clone()),
                log_line: None,
            },
            i == 0,
        );
        let (sha256, mtime) = sha256_file_stream(&f.abs_path)?;
        done_bytes += f.size;
        entries.push(SnapshotFileEntry {
            path: f.rel_path.clone(),
            size: f.size,
            last_modified: mtime,
            sha256: sha256.clone(),
        });
        prog.update(
            &ProgressUpdate {
                stage_current: 1,
                stage_total: 2,
                stage_label: format!("Hashing baseline files ({}/{})", i + 1, files.len()),
                completed_units: done_bytes,
                total_units: total_bytes,
                unit_kind: UnitKind::Bytes,
                current_item: Some(f.rel_path.clone()),
                log_line: Some(format!("{}  {}", &sha256[..12], f.rel_path)),
            },
            i + 1 == files.len(),
        );
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let canonical = serde_json::to_string(&entries).map_err(|e| e.to_string())?;
    let manifest_sha256 = hex::encode(Sha256::digest(canonical.as_bytes()));

    let snap = IntegritySnapshot {
        format: "mystify-snapshot-v1".to_string(),
        created_at: Utc::now().to_rfc3339(),
        root_label: root_label.to_string(),
        file_count: entries.len(),
        total_bytes,
        entries,
        manifest_sha256: manifest_sha256.clone(),
    };
    let json = serde_json::to_string_pretty(&snap).map_err(|e| e.to_string())?;
    fs::write(output_path, &json)
        .map_err(|e| format!("Failed writing snapshot {}: {e}", output_path.display()))?;

    Ok(format!(
        "Created baseline snapshot: {}\n\
         Files Hashed: {}\n\
         Total Size:   {}\n\
         Manifest Seal: {manifest_sha256}",
        output_path.display(),
        snap.file_count,
        format_bytes_human(snap.total_bytes)
    ))
}

pub fn verify_integrity_snapshot(
    snapshot_path: &Path,
    current_files: &[DiscoveredFile],
    prog: &mut TerminalProgress,
) -> Result<String, String> {
    let json = fs::read_to_string(snapshot_path)
        .map_err(|e| format!("Failed reading {}: {e}", snapshot_path.display()))?;
    let parsed: IntegritySnapshot =
        serde_json::from_str(&json).map_err(|e| format!("Invalid .mystsnap JSON: {e}"))?;
    if parsed.format != "mystify-snapshot-v1" {
        return Err("Invalid .mystsnap format version.".to_string());
    }

    let canonical = serde_json::to_string(&parsed.entries).map_err(|e| e.to_string())?;
    let expected_seal = hex::encode(Sha256::digest(canonical.as_bytes()));
    let manifest_valid = expected_seal == parsed.manifest_sha256;

    let mut base_map: HashMap<&str, &SnapshotFileEntry> = HashMap::new();
    for e in &parsed.entries {
        base_map.insert(e.path.as_str(), e);
    }

    let total_bytes: u64 = current_files.iter().map(|f| f.size).sum::<u64>().max(1);
    let mut done_bytes = 0u64;
    let mut verified_count = 0usize;
    let mut modified = Vec::new();
    let mut added = Vec::new();
    let mut seen = HashMap::new();

    for (i, f) in current_files.iter().enumerate() {
        if prog.poll_cancel() {
            return Err("Operation cancelled by user.".to_string());
        }
        prog.update(
            &ProgressUpdate {
                stage_current: 1,
                stage_total: 1,
                stage_label: format!("Verifying against baseline ({}/{})", i + 1, current_files.len()),
                completed_units: done_bytes,
                total_units: total_bytes,
                unit_kind: UnitKind::Bytes,
                current_item: Some(f.rel_path.clone()),
                log_line: None,
            },
            i == 0,
        );
        let (sha, _) = sha256_file_stream(&f.abs_path)?;
        done_bytes += f.size;
        seen.insert(f.rel_path.as_str(), ());

        if let Some(base) = base_map.get(f.rel_path.as_str()) {
            if base.sha256 != sha || base.size != f.size {
                modified.push(format!(
                    "  [MODIFIED] {} ({} B -> {} B) {} -> {}",
                    f.rel_path,
                    base.size,
                    f.size,
                    &base.sha256[..10.min(base.sha256.len())],
                    &sha[..10]
                ));
            } else {
                verified_count += 1;
            }
        } else {
            added.push(format!("  [ADDED]    {} ({} B)", f.rel_path, f.size));
        }
    }

    let mut missing = Vec::new();
    for e in &parsed.entries {
        if !seen.contains_key(e.path.as_str()) {
            missing.push(format!("  [MISSING]  {} ({} B)", e.path, e.size));
        }
    }

    let mut lines = vec![
        format!("Baseline Created:    {}", parsed.created_at),
        format!(
            "Snapshot Seal:       {}",
            if manifest_valid {
                "VALID"
            } else {
                "WARNING — Snapshot JSON itself was edited"
            }
        ),
        format!("Verified Unchanged:  {verified_count}"),
        format!("Modified / Tampered: {}", modified.len()),
        format!("Added (Untracked):   {}", added.len()),
        format!("Missing / Deleted:   {}", missing.len()),
    ];
    if !modified.is_empty() {
        lines.push(String::new());
        lines.push("--- MODIFIED FILES ---".to_string());
        lines.extend(modified);
    }
    if !added.is_empty() {
        lines.push(String::new());
        lines.push("--- ADDED FILES ---".to_string());
        lines.extend(added);
    }
    if !missing.is_empty() {
        lines.push(String::new());
        lines.push("--- MISSING FILES ---".to_string());
        lines.extend(missing);
    }

    Ok(lines.join("\n"))
}

// ---------- Exact Folder Duplicate Finder ----------

pub struct DuplicateScanReport {
    pub report_text: String,
    pub duplicate_abs_paths: Vec<PathBuf>,
    pub total_wasted: u64,
}

pub fn find_folder_duplicates(
    files: &[DiscoveredFile],
    prog: &mut TerminalProgress,
) -> Result<DuplicateScanReport, String> {
    let total_bytes: u64 = files.iter().map(|f| f.size).sum();
    let mut by_size: HashMap<u64, Vec<&DiscoveredFile>> = HashMap::new();

    for (i, f) in files.iter().enumerate() {
        if prog.poll_cancel() {
            return Err("Operation cancelled by user.".to_string());
        }
        by_size.entry(f.size).or_default().push(f);
        if i % 100 == 0 || i + 1 == files.len() {
            prog.update(
                &ProgressUpdate {
                    stage_current: 1,
                    stage_total: 2,
                    stage_label: "Phase 1/2: Indexing file sizes".to_string(),
                    completed_units: (i + 1) as u64,
                    total_units: files.len().max(1) as u64,
                    unit_kind: UnitKind::Files,
                    current_item: Some(f.rel_path.clone()),
                    log_line: None,
                },
                false,
            );
        }
    }

    let mut candidates = Vec::new();
    for (_, bucket) in by_size {
        if bucket.len() > 1 {
            candidates.extend(bucket);
        }
    }

    let candidate_bytes: u64 = candidates.iter().map(|f| f.size).sum::<u64>().max(1);
    let mut hashed_bytes = 0u64;
    let mut by_hash: HashMap<String, (u64, Vec<&DiscoveredFile>)> = HashMap::new();

    for (i, f) in candidates.iter().enumerate() {
        if prog.poll_cancel() {
            return Err("Operation cancelled by user.".to_string());
        }
        prog.update(
            &ProgressUpdate {
                stage_current: 2,
                stage_total: 2,
                stage_label: format!("Phase 2/2: SHA-256 verifying {} candidates", candidates.len()),
                completed_units: hashed_bytes,
                total_units: candidate_bytes,
                unit_kind: UnitKind::Bytes,
                current_item: Some(f.rel_path.clone()),
                log_line: None,
            },
            i == 0,
        );
        let (sha, _) = sha256_file_stream(&f.abs_path)?;
        hashed_bytes += f.size;
        let entry = by_hash.entry(sha).or_insert_with(|| (f.size, Vec::new()));
        entry.1.push(f);
    }

    let mut groups: Vec<(String, u64, Vec<&DiscoveredFile>, u64)> = Vec::new();
    let mut total_wasted = 0u64;
    for (sha, (sz, mut list)) in by_hash {
        if list.len() > 1 {
            list.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
            let wasted = sz * (list.len() as u64 - 1);
            total_wasted += wasted;
            groups.push((sha, sz, list, wasted));
        }
    }
    groups.sort_by(|a, b| b.3.cmp(&a.3));

    let mut dup_paths = Vec::new();
    let mut lines = vec![
        format!(
            "Files Scanned:     {} ({})",
            files.len(),
            format_bytes_human(total_bytes)
        ),
        format!(
            "Hashed Candidates: {} (skipped {} unique sizes)",
            candidates.len(),
            files.len().saturating_sub(candidates.len())
        ),
        format!("Duplicate Groups:  {}", groups.len()),
        format!(
            "Reclaimable Space: {} ({total_wasted} B)",
            format_bytes_human(total_wasted)
        ),
    ];

    if groups.is_empty() {
        lines.push(String::new());
        lines.push("No exact duplicate files found.".to_string());
    } else {
        lines.push(String::new());
        lines.push("--- Exact Duplicate Groups ---".to_string());
        for (idx, (sha, sz, list, wasted)) in groups.iter().enumerate() {
            lines.push(format!(
                "[{}] {} copies x {} (waste: {})  sha256:{}",
                idx + 1,
                list.len(),
                format_bytes_human(*sz),
                format_bytes_human(*wasted),
                &sha[..16]
            ));
            for (p_idx, item) in list.iter().enumerate() {
                lines.push(format!(
                    "    {} {}",
                    if p_idx == 0 { "[KEEP]" } else { "[DUP ]" },
                    item.abs_path.display()
                ));
                if p_idx > 0 {
                    dup_paths.push(item.abs_path.clone());
                }
            }
        }
    }

    Ok(DuplicateScanReport {
        report_text: lines.join("\n"),
        duplicate_abs_paths: dup_paths,
        total_wasted,
    })
}

// ---------- Real Disk File / Folder Shredder ----------

fn shred_single_file(
    path: &Path,
    passes: u8,
    done_bytes: &mut u64,
    total_bytes: u64,
    prog: &mut TerminalProgress,
) -> Result<(), String> {
    let size = fs::metadata(path)
        .map_err(|e| format!("Cannot stat {}: {e}", path.display()))?
        .len();
    let display_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string());

    // Make writable if read-only flag was set on Windows/Unix
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }

    if size > 0 {
        let mut file = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| format!("Failed opening {} for overwrite: {e}", path.display()))?;

        let mut buf = vec![0u8; 65536];
        for pass in 1..=passes {
            if prog.poll_cancel() {
                return Err("Shredding cancelled by user.".to_string());
            }
            file.seek(SeekFrom::Start(0))
                .map_err(|e| format!("Seek error on {}: {e}", path.display()))?;

            let mut remaining = size;
            while remaining > 0 {
                let to_write = (remaining as usize).min(buf.len());
                match pass % 3 {
                    1 => OsRng.fill_bytes(&mut buf[..to_write]),
                    2 => buf[..to_write].fill(0x00),
                    _ => buf[..to_write].fill(0xff),
                }
                file.write_all(&buf[..to_write])
                    .map_err(|e| format!("Write error on {}: {e}", path.display()))?;
                remaining -= to_write as u64;
                *done_bytes += to_write as u64;

                prog.update(
                    &ProgressUpdate {
                        stage_current: pass as usize,
                        stage_total: passes as usize,
                        stage_label: format!("Shredding pass {pass}/{passes}"),
                        completed_units: *done_bytes,
                        total_units: total_bytes.max(1),
                        unit_kind: UnitKind::Bytes,
                        current_item: Some(display_name.clone()),
                        log_line: None,
                    },
                    false,
                );
            }
            file.sync_all()
                .map_err(|e| format!("Disk flush error on {}: {e}", path.display()))?;
        }
        let _ = file.set_len(0);
        let _ = file.sync_all();
    }

    // Rename file to scrub filename entry before unlinking
    let mut rand_name = [0u8; 8];
    OsRng.fill_bytes(&mut rand_name);
    let scrubbed = path.with_file_name(hex::encode(rand_name));
    let final_target = if fs::rename(path, &scrubbed).is_ok() {
        scrubbed
    } else {
        path.to_path_buf()
    };

    fs::remove_file(&final_target)
        .map_err(|e| format!("Failed deleting {}: {e}", final_target.display()))?;

    prog.update(
        &ProgressUpdate {
            stage_current: passes as usize,
            stage_total: passes as usize,
            stage_label: "Shredding files".to_string(),
            completed_units: *done_bytes,
            total_units: total_bytes.max(1),
            unit_kind: UnitKind::Bytes,
            current_item: Some(display_name.clone()),
            log_line: Some(format!("Shredded & unlinked {display_name} ({passes} passes)")),
        },
        false,
    );
    Ok(())
}

pub fn shred_target_path(
    target: &Path,
    passes: u8,
    prog: &mut TerminalProgress,
) -> Result<String, String> {
    if !target.exists() {
        return Err(format!("Path does not exist: {}", target.display()));
    }
    let files = crate::logic::collect_files_recursive(target)
        .unwrap_or_default();
    let total_file_bytes: u64 = files.iter().map(|f| f.size).sum();
    let total_pass_bytes = (total_file_bytes * passes as u64).max(1);
    let mut done_bytes = 0u64;

    if target.is_file() {
        shred_single_file(target, passes, &mut done_bytes, total_pass_bytes, prog)?;
        return Ok(format!(
            "Permanently shredded & deleted file:\n  {}\n  Passes: {passes}  |  Overwritten: {}",
            target.display(),
            format_bytes_human(total_file_bytes)
        ));
    }

    let file_count = files.len();
    for f in &files {
        shred_single_file(
            &f.abs_path,
            passes,
            &mut done_bytes,
            total_pass_bytes,
            prog,
        )?;
    }
    fs::remove_dir_all(target)
        .map_err(|e| format!("Failed removing directory {}: {e}", target.display()))?;

    Ok(format!(
        "Permanently shredded & removed directory:\n  {}\n  Files Destroyed: {file_count}\n  Passes Per File: {passes}\n  Data Overwritten: {}",
        target.display(),
        format_bytes_human(total_file_bytes * passes as u64)
    ))
}
