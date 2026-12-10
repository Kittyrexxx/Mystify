# Mystify

100% free & open-source CLI utility.

## Features

- **Code Obfuscator** *(Early Stage)*:
  - **JavaScript (`.js`)**: Custom AST-compiled bytecode VM with randomized opcodes, Split (`mystify_vm.js` + `mystify_payload.bin`) or Single-file bundle modes, and optional AES-256-GCM passphrase lock.
  - **Lua (`.lua`)**: Lua 5.1–5.4 AST-compiled custom opcode VM with S-Box + LCG + Weyl cipher, decoy opcodes, and optional pure-Lua SHA-256 key lock.
  - **PowerShell (`.ps1`)**: Comment stripping, variable/function mangling, XOR string matrix, chunk shuffling, and optional AES-256-CBC + HMAC-SHA256 passphrase lock.
  - **Windows Batch (`.bat`)**: Environment-slicing cipher, shuffled GOTO spaghetti, and optional AES-256-CBC + HMAC-SHA256 hybrid lock.
- **Encoding & Decoding**: Combined tab with `Encode` and `Decode` (`SMART` auto-detect + 12 formats) for popup-window text, files, or folders.
- **Extractors**: Emails, URLs, IPv4/IPv6, Secrets & API Keys, JWTs, Hashes, Phone Numbers, Hex Colors, Discord Invites, and Custom Regex across popup-window text, files, or recursive folders.
- **Privacy & Security**:
  - **AES-256-GCM File Locker (`.myst`)** with PBKDF2-SHA256 key derivation (`250,000` rounds).
  - **Encrypted Vault (`.mystvault`)** compressed archives with per-file SHA-256 verification.
  - **Integrity Snapshots (`.mystsnap`)** baseline creation & tamper verification.
  - **Exact Folder Duplicate Finder** (size bucketing + streamed SHA-256 + cleanup script or direct deletion).
  - **Verify File Checksums** (streamed SHA-256, SHA-512, SHA-1, MD5).
  - **File / Folder Shredder** (1, 3, or 7 overwrite passes + `fsync` + filename scrub + unlink).
- **Network & Web Tools**: Ping Host (with TCP fallback), DNS Lookup, Local IP, TCP Port Scan, HTTP & TLS Certificate Inspector, Multi-Target Sweep, HTTP Latency Benchmark, and native OS DNS cache flush.
- **Native Explorer Pickers & Text Input Window**: Uses native OS Explorer dialogs (`rfd`) for files/folders/saving and a dedicated popup text window for pasting multi-line text or scripts, plus flicker-free rendering.

## Building from Source

Install the [Rust toolchain](https://rustup.rs/) (on Windows, MSVC build tools only — no OpenSSL or NASM required):

cargo build --release

The compiled executable will be at `target/release/mystify.exe`.

Donations (MONERO/XMR): ```88DUKhjd51UEvQpVhhPUgDQViPsaXV7ag934ksE6BmWbFMCLtAtv4qyDoB7Wb2b1n7Z8CSbhGjrRKGacBJsU9Sf1Fuw2emW```

Donations help support the developer with future updates & projects.
Developers website: https://kittyrex.is-my.app
