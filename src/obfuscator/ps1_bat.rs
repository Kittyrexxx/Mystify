use super::{
    compute_entropy_bytes, rand_inclusive, random_case, random_hex, shuffle_vec, ObfuscateResult,
    ObfuscateStats,
};
use aes::Aes256;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use regex::Regex;
use sha1::Sha1;
use sha2::Sha256;
use std::collections::{HashMap, HashSet};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

fn is_ps_auto_var(lower: &str) -> bool {
    matches!(
        lower,
        "_" | "args"
            | "consolefilename"
            | "env"
            | "error"
            | "errorview"
            | "event"
            | "eventargs"
            | "eventsubscriber"
            | "executioncontext"
            | "false"
            | "foreach"
            | "home"
            | "host"
            | "input"
            | "islinux"
            | "ismacos"
            | "iswindows"
            | "lastexitcode"
            | "matches"
            | "myinvocation"
            | "nestedpromptlevel"
            | "null"
            | "ofs"
            | "pid"
            | "profile"
            | "psboundparameters"
            | "pscmdlet"
            | "pscommandpath"
            | "psculture"
            | "psdebugcontext"
            | "psedition"
            | "pshome"
            | "psitem"
            | "psscriptroot"
            | "pssenderinfo"
            | "psuiculture"
            | "psversiontable"
            | "pwd"
            | "sender"
            | "shellid"
            | "stacktrace"
            | "switch"
            | "this"
            | "true"
    )
}

fn strip_powershell_comments(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;

    while i < chars.len() {
        let ch = chars[i];
        let next = chars.get(i + 1).copied().unwrap_or('\0');

        if in_single {
            out.push(ch);
            if ch == '\'' && next == '\'' {
                out.push(next);
                i += 2;
                continue;
            }
            if ch == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            out.push(ch);
            if ch == '`' && i + 1 < chars.len() {
                out.push(next);
                i += 2;
                continue;
            }
            if ch == '"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if ch == '\'' {
            in_single = true;
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == '"' {
            in_double = true;
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == '<' && next == '#' {
            i += 2;
            while i + 1 < chars.len() && !(chars[i] == '#' && chars[i + 1] == '>') {
                i += 1;
            }
            i = (i + 2).min(chars.len());
            continue;
        }
        if ch == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        out.push(ch);
        i += 1;
    }

    out.lines()
        .map(|l| l.trim_end())
        .filter(|l| !l.trim().is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

fn mangle_powershell_symbols(source: &str) -> (String, usize, usize) {
    let mut var_map: HashMap<String, String> = HashMap::new();
    let mut fn_map: HashMap<String, String> = HashMap::new();

    let fn_rx = Regex::new(r"(?i)\bfunction\s+([A-Za-z_][A-Za-z0-9_-]*)").unwrap();
    for caps in fn_rx.captures_iter(source) {
        let lower = caps[1].to_lowercase();
        fn_map
            .entry(lower)
            .or_insert_with(|| format!("fn_0x{}", random_hex(4)));
    }

    // Match $var without scope colon suffix ($env:, $script:, etc.)
    let var_rx = Regex::new(r"\$([A-Za-z_][A-Za-z0-9_]*)").unwrap();
    for m in var_rx.captures_iter(source) {
        let full = m.get(0).unwrap();
        let after = source[full.end()..].chars().next();
        if after == Some(':') {
            continue;
        }
        let lower = m[1].to_lowercase();
        if !is_ps_auto_var(&lower) {
            var_map
                .entry(lower)
                .or_insert_with(|| format!("_0x{}", random_hex(4)));
        }
    }

    let mut strings_encrypted = 0usize;
    let sq_rx = Regex::new(r"'((?:[^']|'')*)'").unwrap();
    let mut transformed = sq_rx
        .replace_all(source, |caps: &regex::Captures| {
            let inner = &caps[1];
            if inner.is_empty() {
                return "''".to_string();
            }
            let unescaped = inner.replace("''", "'");
            let k = rand_inclusive(17, 239) as u8;
            let exprs: Vec<String> = unescaped
                .as_bytes()
                .iter()
                .map(|&b| format!("({} -bxor {k})", b ^ k))
                .collect();
            strings_encrypted += 1;
            format!(
                "([System.Text.Encoding]::UTF8.GetString(([byte[]]({}))))",
                exprs.join(",")
            )
        })
        .into_owned();

    // Replace $var outside scope prefixes
    let mut var_replaced = String::with_capacity(transformed.len());
    let mut last = 0;
    for caps in var_rx.captures_iter(&transformed) {
        let m = caps.get(0).unwrap();
        let after = transformed[m.end()..].chars().next();
        var_replaced.push_str(&transformed[last..m.start()]);
        if after != Some(':') {
            if let Some(mapped) = var_map.get(&caps[1].to_lowercase()) {
                var_replaced.push('$');
                var_replaced.push_str(mapped);
            } else {
                var_replaced.push_str(m.as_str());
            }
        } else {
            var_replaced.push_str(m.as_str());
        }
        last = m.end();
    }
    var_replaced.push_str(&transformed[last..]);
    transformed = var_replaced;

    for (orig_lower, mangled) in &fn_map {
        let esc = regex::escape(orig_lower);
        let re = Regex::new(&format!(r"(?i)\b{esc}\b")).unwrap();
        transformed = re.replace_all(&transformed, mangled.as_str()).into_owned();
    }

    (transformed, var_map.len() + fn_map.len(), strings_encrypted)
}

pub fn obfuscate_powershell_hardened(source: &str) -> ObfuscateResult {
    let stripped = strip_powershell_comments(source);
    let (mangled_code, ids_mangled, strings_enc) = mangle_powershell_symbols(&stripped);
    let payload_bytes = mangled_code.as_bytes();

    let chunk_count = ((payload_bytes.len() + 27) / 28).clamp(4, 16);
    let chunk_size = ((payload_bytes.len() + chunk_count - 1) / chunk_count).max(1);

    struct Chunk {
        orig_idx: usize,
        key: u8,
        data: Vec<u8>,
    }

    let mut chunks = Vec::new();
    for (idx, slice) in payload_bytes.chunks(chunk_size).enumerate() {
        let key = rand_inclusive(31, 223) as u8;
        let enc: Vec<u8> = slice
            .iter()
            .enumerate()
            .map(|(j, &b)| b ^ key.wrapping_add((j * 7) as u8))
            .collect();
        chunks.push(Chunk {
            orig_idx: idx,
            key,
            data: enc,
        });
    }

    let shuffled = shuffle_vec(chunks);
    let mut order_map = vec![0usize; shuffled.len()];
    for (pos, c) in shuffled.iter().enumerate() {
        order_map[c.orig_idx] = pos;
    }

    let v_chunks = format!("$_0x{}", random_hex(3));
    let v_keys = format!("$_0x{}", random_hex(3));
    let v_order = format!("$_0x{}", random_hex(3));
    let v_acc = format!("$_0x{}", random_hex(3));
    let v_slot = format!("$_0x{}", random_hex(3));
    let v_idx = format!("$_0x{}", random_hex(3));
    let v_byte = format!("$_0x{}", random_hex(3));
    let v_src = format!("$_0x{}", random_hex(3));
    let v_fn = format!("$_0x{}", random_hex(3));

    let chunk_literals = shuffled
        .iter()
        .map(|c| {
            format!(
                "@({})",
                c.data
                    .iter()
                    .map(|b| b.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let key_literals = shuffled
        .iter()
        .map(|c| c.key.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let order_literals = order_map
        .iter()
        .map(|o| o.to_string())
        .collect::<Vec<_>>()
        .join(",");

    let sb_cmd = "ScriptBlock"
        .bytes()
        .map(|b| format!("[char]{b}"))
        .collect::<Vec<_>>()
        .join("+");

    let stub = [
        format!("{v_chunks}=@({chunk_literals})"),
        format!("{v_keys}=@({key_literals})"),
        format!("{v_order}=@({order_literals})"),
        format!(
            "{v_acc}=[{}]::{}()",
            random_case("System.Collections.Generic.List[byte]"),
            random_case("new")
        ),
        format!("foreach({v_slot} in {v_order}){{"),
        format!("  {v_src}={v_chunks}[{v_slot}]"),
        format!("  {v_idx}=0"),
        format!("  foreach({v_byte} in {v_src}){{"),
        format!(
            "    [void]{v_acc}.{}([byte]({v_byte} -bxor (({v_keys}[{v_slot}] + ({v_idx}*7)) -band 255)))",
            random_case("Add")
        ),
        format!("    {v_idx}++"),
        "  }".to_string(),
        "}".to_string(),
        format!(
            "{v_fn}=[{}]::UTF8.{}({v_acc}.{}())",
            random_case("System.Text.Encoding"),
            random_case("GetString"),
            random_case("ToArray")
        ),
        format!("& ([{sb_cmd}]::{}({v_fn}))", random_case("Create")),
    ]
    .join("\n");

    ObfuscateResult {
        stats: ObfuscateStats {
            original_bytes: source.len(),
            output_bytes: stub.len(),
            payload_bytes: None,
            payload_entropy_bits: None,
            entropy_bits: compute_entropy_bytes(stub.as_bytes()),
            identifiers_mangled: ids_mangled + 9,
            strings_encrypted: strings_enc + shuffled.len(),
            control_blocks: shuffled.len(),
            passes_applied: vec![
                "Comment & Whitespace Stripping".to_string(),
                "Irreversible Variable & Function Mangling".to_string(),
                "XOR-Keyed String Matrix Reconstruction".to_string(),
                "Out-of-Order Rotating-Key Chunk Dispatch".to_string(),
                "Dynamic ScriptBlock Execution Stub".to_string(),
            ],
        },
        obfuscated: stub,
        payload_bytes: None,
        payload_filename: None,
        payload_hex_preview: None,
    }
}

pub fn obfuscate_powershell_aes_locked(
    source: &str,
    passphrase: &str,
) -> Result<ObfuscateResult, String> {
    let hardened = obfuscate_powershell_hardened(source);
    let mut salt = [0u8; 16];
    let mut iv = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut iv);

    let mut derived = [0u8; 64];
    pbkdf2::pbkdf2_hmac::<Sha1>(passphrase.as_bytes(), &salt, 100_000, &mut derived);
    let aes_key = &derived[..32];
    let hmac_key = &derived[32..64];

    let ciphertext = Aes256CbcEnc::new_from_slices(aes_key, &iv)
        .map_err(|_| "AES-256-CBC init failed".to_string())?
        .encrypt_padded_vec_mut::<Pkcs7>(hardened.obfuscated.as_bytes());

    let mut mac = <HmacSha256 as Mac>::new_from_slice(hmac_key)
        .map_err(|_| "HMAC init failed".to_string())?;
    mac.update(&iv);
    mac.update(&ciphertext);
    let tag = mac.finalize().into_bytes();

    let to_ps_bytes = |b: &[u8]| -> String {
        format!(
            "@({})",
            b.iter()
                .map(|x| x.to_string())
                .collect::<Vec<_>>()
                .join(",")
        )
    };

    let v_salt = format!("$_0x{}", random_hex(3));
    let v_iv = format!("$_0x{}", random_hex(3));
    let v_ct = format!("$_0x{}", random_hex(3));
    let v_mac = format!("$_0x{}", random_hex(3));
    let v_pass = format!("$_0x{}", random_hex(3));
    let v_kdf = format!("$_0x{}", random_hex(3));
    let v_raw = format!("$_0x{}", random_hex(3));
    let v_aes = format!("$_0x{}", random_hex(3));
    let v_hm = format!("$_0x{}", random_hex(3));
    let v_calc = format!("$_0x{}", random_hex(3));
    let v_dec = format!("$_0x{}", random_hex(3));
    let v_plain = format!("$_0x{}", random_hex(3));

    let loader = [
        format!("{v_salt}=[byte[]]{}", to_ps_bytes(&salt)),
        format!("{v_iv}=[byte[]]{}", to_ps_bytes(&iv)),
        format!("{v_mac}=[byte[]]{}", to_ps_bytes(&tag)),
        format!("{v_ct}=[byte[]]{}", to_ps_bytes(&ciphertext)),
        format!("if($env:MYSTIFY_KEY){{{v_pass}=$env:MYSTIFY_KEY}}else{{"),
        "  $sec=Read-Host 'Enter decryption key' -AsSecureString".to_string(),
        format!("  {v_pass}=[Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))"),
        "}".to_string(),
        format!("{v_kdf}=[System.Security.Cryptography.Rfc2898DeriveBytes]::new({v_pass},{v_salt},100000)"),
        format!("{v_raw}={v_kdf}.GetBytes(64)"),
        format!("{v_hm}=[System.Security.Cryptography.HMACSHA256]::new([byte[]]{v_raw}[32..63])"),
        format!("{v_calc}={v_hm}.ComputeHash([byte[]]({v_iv}+{v_ct}))"),
        format!("for($i=0;$i -lt 32;$i++){{if({v_calc}[$i] -ne {v_mac}[$i]){{throw 'Invalid decryption key or tampered payload.'}}}}"),
        format!("{v_aes}=[System.Security.Cryptography.Aes]::Create()"),
        format!("{v_aes}.Key=[byte[]]{v_raw}[0..31]"),
        format!("{v_aes}.IV={v_iv}"),
        format!("{v_dec}={v_aes}.CreateDecryptor().TransformFinalBlock({v_ct},0,{v_ct}.Length)"),
        format!("{v_plain}=[System.Text.Encoding]::UTF8.GetString({v_dec})"),
        format!("& ([scriptblock]::Create({v_plain}))"),
    ]
    .join("\n");

    let mut passes = hardened.stats.passes_applied;
    passes.push("AES-256-CBC + HMAC-SHA256 Lock (Windows PS 5.1/7)".to_string());

    Ok(ObfuscateResult {
        stats: ObfuscateStats {
            original_bytes: source.len(),
            output_bytes: loader.len(),
            payload_bytes: None,
            payload_entropy_bits: None,
            entropy_bits: compute_entropy_bytes(loader.as_bytes()),
            identifiers_mangled: hardened.stats.identifiers_mangled + 12,
            strings_encrypted: hardened.stats.strings_encrypted,
            control_blocks: hardened.stats.control_blocks,
            passes_applied: passes,
        },
        obfuscated: loader,
        payload_bytes: None,
        payload_filename: None,
        payload_hex_preview: None,
    })
}

pub fn obfuscate_batch_hardened(source: &str) -> ObfuscateResult {
    let rem_rx = Regex::new(r"(?i)^rem(\s|$)").unwrap();
    let echo_rx = Regex::new(r"(?i)^@?echo\s+off$").unwrap();
    let struct_rx = Regex::new(r"(?i)^(setlocal|endlocal|goto)\b").unwrap();
    let flow_rx = Regex::new(r"(?i)\b(for|if|else)\b").unwrap();
    let custom_lbl_rx = Regex::new(r"(?i)(^:[A-Za-z0-9_]+|\bgoto\b)").unwrap();

    let raw_lines: Vec<String> = source
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty() && !l.starts_with("::") && !rem_rx.is_match(l))
        .collect();

    let alphabet =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .:/\\-_=&|><\"'@!?,;+*()[]{}";
    let shuffled_chars = shuffle_vec(alphabet.chars().collect::<Vec<_>>());
    let shuffled_alpha: String = shuffled_chars.iter().collect();
    let dict_var = format!("_m{}", random_hex(2));
    let mut dict_pos = HashMap::new();
    for (i, ch) in shuffled_chars.iter().enumerate() {
        dict_pos.insert(*ch, i);
    }

    let mut strings_encrypted = 0usize;
    let mut encode_cmd_line = |line: &str| -> String {
        if line.starts_with(':')
            || echo_rx.is_match(line)
            || struct_rx.is_match(line)
            || line.contains('%')
            || line.contains('!')
            || flow_rx.is_match(line)
            || line.contains('(')
            || line.contains(')')
        {
            return line.to_string();
        }
        let mut out = String::new();
        for ch in line.chars() {
            if let Some(&idx) = dict_pos.get(&ch) {
                out.push_str(&format!("%{dict_var}:~{idx},1%"));
                if rand_inclusive(0, 3) == 0 {
                    out.push_str(&format!("%__{}%", random_hex(2)));
                }
            } else {
                out.push(ch);
            }
        }
        strings_encrypted += 1;
        out
    };

    let has_parens = raw_lines.iter().any(|l| l.contains('(') || l.contains(')'));
    let has_labels = raw_lines.iter().any(|l| custom_lbl_rx.is_match(l));

    if has_parens || has_labels {
        let mut out_lines = vec![
            "@echo off".to_string(),
            format!("set \"{dict_var}={shuffled_alpha}\""),
        ];
        for l in &raw_lines {
            if !echo_rx.is_match(l) {
                out_lines.push(encode_cmd_line(l));
            }
        }
        let output = out_lines.join("\r\n");
        return ObfuscateResult {
            stats: ObfuscateStats {
                original_bytes: source.len(),
                output_bytes: output.len(),
                payload_bytes: None,
                payload_entropy_bits: None,
                entropy_bits: compute_entropy_bytes(output.as_bytes()),
                identifiers_mangled: 1,
                strings_encrypted,
                control_blocks: 1,
                passes_applied: vec![
                    "REM & :: Comment Stripping".to_string(),
                    "Shuffled Environment Slicing Cipher (%dict:~idx,1%)".to_string(),
                    "Dead Variable Noise Injection".to_string(),
                ],
            },
            obfuscated: output,
            payload_bytes: None,
            payload_filename: None,
            payload_hex_preview: None,
        };
    }

    let exec_lines: Vec<String> = raw_lines
        .iter()
        .filter(|l| !echo_rx.is_match(l))
        .map(|l| encode_cmd_line(l))
        .collect();

    let mut used = HashSet::new();
    let mut mk_lbl = || -> String {
        loop {
            let l = format!("_0x{}", random_hex(3));
            if used.insert(l.clone()) {
                return l;
            }
        }
    };

    let entry_label = mk_lbl();
    let exit_label = mk_lbl();
    let labels: Vec<String> = (0..exec_lines.len())
        .map(|i| if i == 0 { entry_label.clone() } else { mk_lbl() })
        .collect();

    let mut all_blocks = Vec::new();
    for (i, line) in exec_lines.iter().enumerate() {
        let next = if i + 1 < labels.len() {
            &labels[i + 1]
        } else {
            &exit_label
        };
        all_blocks.push(format!(":{}\r\n{line}\r\ngoto :{next}", labels[i]));
    }
    let decoy_count = (exec_lines.len() / 2).clamp(2, 4);
    for d in 0..decoy_count {
        let dl = mk_lbl();
        all_blocks.push(format!(":{dl}\r\nset \"_d{d}={}\"\r\ngoto :{exit_label}", random_hex(6)));
    }

    let shuffled_blocks = shuffle_vec(all_blocks);
    let mut final_lines = vec![
        "@echo off".to_string(),
        format!("set \"{dict_var}={shuffled_alpha}\""),
        if exec_lines.is_empty() {
            format!("goto :{exit_label}")
        } else {
            format!("goto :{entry_label}")
        },
    ];
    final_lines.extend(shuffled_blocks);
    final_lines.push(format!(":{exit_label}"));
    final_lines.push("exit /b".to_string());
    let output = final_lines.join("\r\n");

    ObfuscateResult {
        stats: ObfuscateStats {
            original_bytes: source.len(),
            output_bytes: output.len(),
            payload_bytes: None,
            payload_entropy_bits: None,
            entropy_bits: compute_entropy_bytes(output.as_bytes()),
            identifiers_mangled: exec_lines.len() + decoy_count + 1,
            strings_encrypted,
            control_blocks: exec_lines.len() + decoy_count,
            passes_applied: vec![
                "REM & :: Comment Stripping".to_string(),
                "Shuffled Environment Slicing Cipher (%dict:~idx,1%)".to_string(),
                "Dead Variable Noise Injection".to_string(),
                "Shuffled GOTO Control-Flow Spaghetti + Decoy Blocks".to_string(),
            ],
        },
        obfuscated: output,
        payload_bytes: None,
        payload_filename: None,
        payload_hex_preview: None,
    }
}

pub fn obfuscate_batch_aes_locked(
    source: &str,
    passphrase: &str,
) -> Result<ObfuscateResult, String> {
    let hardened_bat = obfuscate_batch_hardened(source);
    let mut salt = [0u8; 16];
    let mut iv = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut iv);

    let mut derived = [0u8; 64];
    pbkdf2::pbkdf2_hmac::<Sha1>(passphrase.as_bytes(), &salt, 100_000, &mut derived);
    let aes_key = &derived[..32];
    let hmac_key = &derived[32..64];

    let ciphertext = Aes256CbcEnc::new_from_slices(aes_key, &iv)
        .map_err(|_| "AES-256-CBC init failed".to_string())?
        .encrypt_padded_vec_mut::<Pkcs7>(hardened_bat.obfuscated.as_bytes());

    let mut mac = <HmacSha256 as Mac>::new_from_slice(hmac_key)
        .map_err(|_| "HMAC init failed".to_string())?;
    mac.update(&iv);
    mac.update(&ciphertext);
    let tag = mac.finalize().into_bytes();

    let b64_salt = STANDARD.encode(salt);
    let b64_iv = STANDARD.encode(iv);
    let b64_mac = STANDARD.encode(tag);
    let b64_ct = STANDARD.encode(ciphertext);

    let ps_inner = [
        format!("$s=[Convert]::FromBase64String('{b64_salt}')"),
        format!("$iv=[Convert]::FromBase64String('{b64_iv}')"),
        format!("$m=[Convert]::FromBase64String('{b64_mac}')"),
        format!("$c=[Convert]::FromBase64String('{b64_ct}')"),
        "$p=if($env:MYSTIFY_KEY){$env:MYSTIFY_KEY}else{$x=Read-Host 'Enter decryption key' -AsSecureString;[Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($x))}".to_string(),
        "$k=[Security.Cryptography.Rfc2898DeriveBytes]::new($p,$s,100000).GetBytes(64)".to_string(),
        "$h=[Security.Cryptography.HMACSHA256]::new([byte[]]$k[32..63]).ComputeHash([byte[]]($iv+$c))".to_string(),
        "for($i=0;$i -lt 32;$i++){if($h[$i] -ne $m[$i]){Write-Error 'Invalid key';exit 1}}".to_string(),
        "$a=[Security.Cryptography.Aes]::Create();$a.Key=[byte[]]$k[0..31];$a.IV=$iv".to_string(),
        "$d=[Text.Encoding]::UTF8.GetString($a.CreateDecryptor().TransformFinalBlock($c,0,$c.Length))".to_string(),
        "$t=[IO.Path]::Combine([IO.Path]::GetTempPath(),\"m_$([Guid]::NewGuid().ToString('N')).cmd\")".to_string(),
        "[IO.File]::WriteAllText($t,$d)".to_string(),
        "try{& cmd.exe /c $t}finally{Remove-Item $t -Force -ErrorAction SilentlyContinue}".to_string(),
    ]
    .join(";");

    let bat_wrapper = format!(
        "@echo off\r\npowershell -NoProfile -ExecutionPolicy Bypass -Command \"{}\"\r\n",
        ps_inner.replace('"', "\\\"")
    );

    let mut passes = hardened_bat.stats.passes_applied;
    passes.push("AES-256-CBC + HMAC-SHA256 Locked Windows Hybrid Wrapper".to_string());

    Ok(ObfuscateResult {
        stats: ObfuscateStats {
            original_bytes: source.len(),
            output_bytes: bat_wrapper.len(),
            payload_bytes: None,
            payload_entropy_bits: None,
            entropy_bits: compute_entropy_bytes(bat_wrapper.as_bytes()),
            identifiers_mangled: hardened_bat.stats.identifiers_mangled,
            strings_encrypted: hardened_bat.stats.strings_encrypted + 1,
            control_blocks: hardened_bat.stats.control_blocks,
            passes_applied: passes,
        },
        obfuscated: bat_wrapper,
        payload_bytes: None,
        payload_filename: None,
        payload_hex_preview: None,
    })
}
