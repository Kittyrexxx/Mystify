use crate::progress::{ProgressUpdate, TerminalProgress, UnitKind};
use crate::settings::CURRENT_VERSION;
use regex::Regex;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use serde::Deserialize;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const GITHUB_RELEASES_API: &str =
    "https://api.github.com/repos/kittyrexxx/mystify/releases/latest";

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: Option<String>,
    browser_download_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: Option<String>,
    html_url: Option<String>,
    assets: Option<Vec<GithubAsset>>,
}

pub fn check_for_updates() -> Result<String, String> {
    let resp = ureq::get(GITHUB_RELEASES_API)
        .set("User-Agent", "mystify-updater")
        .set("Accept", "application/vnd.github+json")
        .timeout(Duration::from_secs(8))
        .call()
        .map_err(|e| format!("Could not reach GitHub Releases API: {e}"))?;

    let rel: GithubRelease = resp
        .into_json()
        .map_err(|e| format!("Failed parsing GitHub response: {e}"))?;

    let tag = rel
        .tag_name
        .unwrap_or_else(|| format!("v{CURRENT_VERSION}"));
    let clean_latest = tag.trim_start_matches('v');
    let is_latest = clean_latest == CURRENT_VERSION;
    let release_url = rel
        .html_url
        .unwrap_or_else(|| "https://github.com/kittyrexxx/mystify/releases/latest".to_string());

    let mut lines = vec![
        format!("Installed Version: v{CURRENT_VERSION}"),
        format!("Latest Release:    {tag}"),
        format!(
            "Status:            {}",
            if is_latest {
                "Up to date!"
            } else {
                "Update available!"
            }
        ),
        format!("Release Page:      {release_url}"),
    ];
    if let Some(assets) = rel.assets {
        if !assets.is_empty() {
            lines.push(String::new());
            lines.push("--- Release Assets ---".to_string());
            for a in assets.iter().take(6) {
                if let (Some(n), Some(url)) = (&a.name, &a.browser_download_url) {
                    lines.push(format!("  {n}: {url}"));
                }
            }
        }
    }
    Ok(lines.join("\n"))
}

pub fn is_valid_host(host: &str) -> bool {
    let h = host.trim();
    if h.is_empty() || h.len() > 253 {
        return false;
    }
    if h.parse::<IpAddr>().is_ok() {
        return true;
    }
    let rx = Regex::new(
        r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$",
    )
    .unwrap();
    rx.is_match(h)
}

fn resolve_host_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {host}: {e}"))?
        .collect();
    if addrs.is_empty() {
        Err(format!("No IP addresses resolved for {host}"))
    } else {
        Ok(addrs)
    }
}

pub fn dns_lookup(host: &str) -> Result<String, String> {
    if !is_valid_host(host) {
        return Err("Invalid domain or IP address.".to_string());
    }
    let addrs = resolve_host_addrs(host, 80)?;
    let unique: BTreeSet<String> = addrs.into_iter().map(|a| a.ip().to_string()).collect();
    let joined: Vec<String> = unique.into_iter().collect();
    Ok(format!("{host} -> {}", joined.join(", ")))
}

pub fn get_local_ip() -> Result<String, String> {
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("Socket error: {e}"))?;
    if sock.connect("1.1.1.1:80").is_ok() || sock.connect("8.8.8.8:80").is_ok() {
        if let Ok(addr) = sock.local_addr() {
            return Ok(format!("Local Outbound IP: {}", addr.ip()));
        }
    }
    Err("Could not determine local network interface IP.".to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortState {
    Open,
    Closed,
    Timeout,
}

fn probe_tcp(addr: SocketAddr, timeout: Duration) -> (PortState, u128) {
    let start = Instant::now();
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(_) => (PortState::Open, start.elapsed().as_millis()),
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
            (PortState::Timeout, start.elapsed().as_millis())
        }
        Err(_) => (PortState::Closed, start.elapsed().as_millis()),
    }
}

pub fn ping_host(host: &str, prog: &mut TerminalProgress) -> Result<String, String> {
    if !is_valid_host(host) {
        return Err("Invalid host or IP address.".to_string());
    }
    let addrs = resolve_host_addrs(host, 443)?;
    let target_ip = addrs[0].ip();
    let total_probes = 4usize;
    let mut rtts = Vec::new();
    let mut probe_lines = Vec::new();
    let mut method = "ICMP";

    for i in 1..=total_probes {
        if prog.poll_cancel() {
            return Err("Ping cancelled by user.".to_string());
        }
        prog.update(
            &ProgressUpdate {
                stage_current: 1,
                stage_total: 1,
                stage_label: format!("Probing {host} ({target_ip})"),
                completed_units: (i - 1) as u64,
                total_units: total_probes as u64,
                unit_kind: UnitKind::Probes,
                current_item: Some(format!("Attempt {i}/{total_probes}")),
                log_line: None,
            },
            i == 1,
        );

        let started = Instant::now();
        #[cfg(target_os = "windows")]
        let cmd_out = Command::new("ping")
            .args(["-n", "1", "-w", "2000", &target_ip.to_string()])
            .output();
        #[cfg(not(target_os = "windows"))]
        let cmd_out = Command::new("ping")
            .args(["-c", "1", "-W", "2", &target_ip.to_string()])
            .output();

        let time_rx = Regex::new(r"(?i)time[=<]\s*([0-9.]+)\s*ms").unwrap();
        let line: String;
        match cmd_out {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let ms = time_rx
                    .captures(&stdout)
                    .and_then(|c| c.get(1))
                    .and_then(|m| m.as_str().parse::<f64>().ok())
                    .unwrap_or_else(|| started.elapsed().as_secs_f64() * 1000.0);
                rtts.push(ms);
                line = format!("  Probe #{i}: ICMP reply from {target_ip} time={ms:.1} ms");
            }
            Ok(out) => {
                let combined = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                )
                .to_lowercase();
                if combined.contains("operation not permitted") || combined.contains("permission denied") {
                    method = "TCP Fallback (ICMP restricted)";
                    let (st443, ms443) = probe_tcp(SocketAddr::new(target_ip, 443), Duration::from_secs(2));
                    if st443 == PortState::Open {
                        rtts.push(ms443 as f64);
                        line = format!("  Probe #{i}: TCP/443 connected to {target_ip} time={ms443} ms");
                    } else {
                        let (st80, ms80) = probe_tcp(SocketAddr::new(target_ip, 80), Duration::from_secs(2));
                        if st80 == PortState::Open {
                            rtts.push(ms80 as f64);
                            line = format!("  Probe #{i}: TCP/80 connected to {target_ip} time={ms80} ms");
                        } else {
                            line = format!("  Probe #{i}: Timeout / Refused on {target_ip}");
                        }
                    }
                } else {
                    line = format!("  Probe #{i}: No ICMP reply from {target_ip}");
                }
            }
            Err(_) => {
                method = "TCP Fallback (ping binary unavailable)";
                let (st, ms) = probe_tcp(SocketAddr::new(target_ip, 443), Duration::from_secs(2));
                if st == PortState::Open {
                    rtts.push(ms as f64);
                    line = format!("  Probe #{i}: TCP/443 connected to {target_ip} time={ms} ms");
                } else {
                    line = format!("  Probe #{i}: Unreachable on {target_ip}");
                }
            }
        }

        prog.update(
            &ProgressUpdate {
                stage_current: 1,
                stage_total: 1,
                stage_label: format!("Probing {host} ({target_ip})"),
                completed_units: i as u64,
                total_units: total_probes as u64,
                unit_kind: UnitKind::Probes,
                current_item: Some(format!("Attempt {i}/{total_probes}")),
                log_line: Some(line.trim().to_string()),
            },
            i == total_probes,
        );
        probe_lines.push(line);
    }

    let mut summary = vec![
        format!("Host:     {host} ({target_ip})"),
        format!("Method:   {method}"),
        format!("Success:  {} / {total_probes}", rtts.len()),
    ];
    if !rtts.is_empty() {
        let min = rtts.iter().copied().fold(f64::INFINITY, f64::min);
        let max = rtts.iter().copied().fold(0.0f64, f64::max);
        let avg = rtts.iter().sum::<f64>() / rtts.len() as f64;
        summary.push(format!("RTT (ms): min={min:.1}  avg={avg:.1}  max={max:.1}"));
    }
    summary.push(String::new());
    summary.push("--- Probe Results ---".to_string());
    summary.extend(probe_lines);
    Ok(summary.join("\n"))
}

pub fn tcp_port_check(
    host: &str,
    ports_raw: &str,
    default_ports: &str,
    prog: &mut TerminalProgress,
) -> Result<String, String> {
    if !is_valid_host(host) {
        return Err("Invalid host or IP address.".to_string());
    }
    let source_str = if ports_raw.trim().is_empty() {
        default_ports
    } else {
        ports_raw
    };
    let mut ports = Vec::new();
    let mut seen = BTreeSet::new();
    for tok in source_str.split(|c: char| c.is_whitespace() || c == ',') {
        if let Ok(p) = tok.trim().parse::<u16>() {
            if p >= 1 && seen.insert(p) {
                ports.push(p);
                if ports.len() >= 32 {
                    break;
                }
            }
        }
    }
    if ports.is_empty() {
        return Err("Provide valid port numbers (1-65535).".to_string());
    }

    let addrs = resolve_host_addrs(host, 80)?;
    let target_ip = addrs[0].ip();
    let mut open_count = 0usize;
    let mut rows = Vec::new();

    for (i, &port) in ports.iter().enumerate() {
        if prog.poll_cancel() {
            return Err("Port scan cancelled by user.".to_string());
        }
        prog.update(
            &ProgressUpdate {
                stage_current: 1,
                stage_total: 1,
                stage_label: format!("Scanning {} TCP ports on {host}", ports.len()),
                completed_units: i as u64,
                total_units: ports.len() as u64,
                unit_kind: UnitKind::Probes,
                current_item: Some(format!("{target_ip}:{port}")),
                log_line: None,
            },
            i == 0,
        );

        let (state, ms) = probe_tcp(SocketAddr::new(target_ip, port), Duration::from_secs(2));
        let label = match state {
            PortState::Open => {
                open_count += 1;
                format!("OPEN ({ms} ms)")
            }
            PortState::Closed => "CLOSED".to_string(),
            PortState::Timeout => "TIMEOUT".to_string(),
        };
        let row = format!("  Port {:<6} : {label}", port);
        rows.push(row.clone());

        prog.update(
            &ProgressUpdate {
                stage_current: 1,
                stage_total: 1,
                stage_label: format!("Scanning {} TCP ports on {host}", ports.len()),
                completed_units: (i + 1) as u64,
                total_units: ports.len() as u64,
                unit_kind: UnitKind::Probes,
                current_item: Some(format!("{target_ip}:{port}")),
                log_line: Some(row.trim().to_string()),
            },
            i + 1 == ports.len(),
        );
    }

    let mut out = vec![
        format!("Target:     {host} ({target_ip})"),
        format!("Open Ports: {open_count} / {}", ports.len()),
        String::new(),
    ];
    out.extend(rows);
    Ok(out.join("\n"))
}

fn inspect_tls_cert(host: &str, addr: SocketAddr) -> Result<Vec<String>, String> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("TLS config error: {e}"))?
    .with_root_certificates(root_store)
    .with_no_client_auth();

    let server_name =
        ServerName::try_from(host.to_string()).map_err(|_| "Invalid TLS server name".to_string())?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(4))
        .map_err(|e| format!("TLS TCP connect failed: {e}"))?;
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(4)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(4)));

    let conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("TLS client init failed: {e}"))?;
    let mut stream = StreamOwned::new(conn, tcp);
    while stream.conn.is_handshaking() {
        stream
            .conn
            .complete_io(&mut stream.sock)
            .map_err(|e| format!("TLS handshake failed: {e}"))?;
    }

    let proto = stream
        .conn
        .protocol_version()
        .map(|p| format!("{p:?}"))
        .unwrap_or_else(|| "unknown".to_string());
    let cipher = stream
        .conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()))
        .unwrap_or_else(|| "unknown".to_string());

    let mut lines = vec![
        String::new(),
        "--- TLS Certificate ---".to_string(),
        format!("Protocol: {proto} ({cipher})"),
    ];

    if let Some(certs) = stream.conn.peer_certificates() {
        if let Some(leaf) = certs.first() {
            if let Ok((_, parsed)) = x509_parser::parse_x509_certificate(leaf.as_ref()) {
                let subject = parsed.subject().to_string();
                let issuer = parsed.issuer().to_string();
                let not_after = parsed.validity().not_after;
                let now_secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let days_left = (not_after.timestamp() - now_secs) / 86400;
                let valid_str = chrono::DateTime::from_timestamp(not_after.timestamp(), 0)
                    .map(|dt| dt.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                    .unwrap_or_else(|| format!("unix:{}", not_after.timestamp()));
                lines.push(format!("Subject:  {subject}"));
                lines.push(format!("Issuer:   {issuer}"));
                lines.push(format!("Valid To: {valid_str} ({days_left} days left)"));
            }
        }
    }
    Ok(lines)
}

pub fn http_inspect(raw_url: &str) -> Result<String, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("Enter a valid HTTP/HTTPS URL.".to_string());
    }
    let normalized = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };

    let without_scheme = normalized
        .strip_prefix("https://")
        .or_else(|| normalized.strip_prefix("http://"))
        .unwrap_or(&normalized);
    let authority = without_scheme.split('/').next().unwrap_or("");
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        (h, p.parse::<u16>().unwrap_or(if normalized.starts_with("https://") { 443 } else { 80 }))
    } else {
        (authority, if normalized.starts_with("https://") { 443 } else { 80 })
    };

    if !is_valid_host(host) {
        return Err("Invalid hostname in URL.".to_string());
    }
    let addrs = resolve_host_addrs(host, port)?;
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(6))
        .build();

    let started = Instant::now();
    let resp = match agent.get(&normalized).call() {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => return Err(format!("HTTP request failed: {e}")),
    };
    let ms = started.elapsed().as_millis();

    let mut lines = vec![
        format!("URL:      {normalized}"),
        format!("Resolved: {}", addrs[0].ip()),
        format!("Status:   {} {} ({ms} ms)", resp.status(), resp.status_text()),
        String::new(),
        "--- Response Headers ---".to_string(),
    ];
    for name in resp.headers_names() {
        if let Some(val) = resp.header(&name) {
            lines.push(format!("{name}: {val}"));
        }
    }

    if normalized.starts_with("https://") {
        match inspect_tls_cert(host, addrs[0]) {
            Ok(tls_lines) => lines.extend(tls_lines),
            Err(e) => {
                lines.push(String::new());
                lines.push("--- TLS Certificate ---".to_string());
                lines.push(format!("Inspection note: {e}"));
            }
        }
    }
    Ok(lines.join("\n"))
}

pub fn multi_target_sweep(targets_text: &str, prog: &mut TerminalProgress) -> Result<String, String> {
    let mut seen = BTreeSet::new();
    let mut targets = Vec::new();
    for tok in targets_text.split(|c| c == '\r' || c == '\n' || c == ',') {
        let t = tok.trim();
        if !t.is_empty() && seen.insert(t.to_string()) {
            targets.push(t.to_string());
            if targets.len() >= 50 {
                break;
            }
        }
    }
    if targets.is_empty() {
        return Err("Provide at least 1 target (host, host:port, or URL).".to_string());
    }

    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(4))
        .build();
    let mut up_count = 0usize;
    let mut lines = Vec::new();

    for (i, target) in targets.iter().enumerate() {
        if prog.poll_cancel() {
            return Err("Sweep cancelled by user.".to_string());
        }
        prog.update(
            &ProgressUpdate {
                stage_current: 1,
                stage_total: 1,
                stage_label: format!("Sweeping {} targets", targets.len()),
                completed_units: i as u64,
                total_units: targets.len() as u64,
                unit_kind: UnitKind::Probes,
                current_item: Some(target.clone()),
                log_line: None,
            },
            i == 0,
        );

        let line = if target.starts_with("http://") || target.starts_with("https://") {
            let started = Instant::now();
            match agent.head(target).call() {
                Ok(r) => {
                    up_count += 1;
                    format!(
                        "[UP     ] {:<36} HTTP {} ({} ms)",
                        target,
                        r.status(),
                        started.elapsed().as_millis()
                    )
                }
                Err(ureq::Error::Status(code, _)) => {
                    up_count += 1;
                    format!(
                        "[UP     ] {:<36} HTTP {code} ({} ms)",
                        target,
                        started.elapsed().as_millis()
                    )
                }
                Err(e) => format!("[ERROR  ] {:<36} {e}", target),
            }
        } else {
            let (host, opt_port) = if let Some((h, p)) = target.rsplit_once(':') {
                if let Ok(pn) = p.parse::<u16>() {
                    (h, Some(pn))
                } else {
                    (target.as_str(), None)
                }
            } else {
                (target.as_str(), None)
            };

            if !is_valid_host(host) {
                format!("[INVALID] {:<36} Malformed host", target)
            } else {
                match resolve_host_addrs(host, opt_port.unwrap_or(443)) {
                    Err(e) => format!("[ERROR  ] {:<36} {e}", target),
                    Ok(addrs) => {
                        let ip = addrs[0].ip();
                        if let Some(port) = opt_port {
                            let (st, ms) = probe_tcp(SocketAddr::new(ip, port), Duration::from_secs(2));
                            if st == PortState::Open {
                                up_count += 1;
                            }
                            format!(
                                "[{:<7}] {:<36} TCP:{port} ({ms} ms) -> {ip}",
                                if st == PortState::Open {
                                    "UP"
                                } else if st == PortState::Timeout {
                                    "TIMEOUT"
                                } else {
                                    "CLOSED"
                                },
                                target
                            )
                        } else {
                            let (st443, ms443) = probe_tcp(SocketAddr::new(ip, 443), Duration::from_secs(2));
                            if st443 == PortState::Open {
                                up_count += 1;
                                format!("[UP     ] {:<36} TCP:443 OPEN ({ms443} ms) -> {ip}", target)
                            } else {
                                let (st80, ms80) = probe_tcp(SocketAddr::new(ip, 80), Duration::from_secs(2));
                                if st80 == PortState::Open {
                                    up_count += 1;
                                    format!("[UP     ] {:<36} TCP:80 OPEN ({ms80} ms) -> {ip}", target)
                                } else {
                                    format!("[DOWN   ] {:<36} Resolved {ip} (80/443 unreachable)", target)
                                }
                            }
                        }
                    }
                }
            }
        };

        lines.push(line.clone());
        prog.update(
            &ProgressUpdate {
                stage_current: 1,
                stage_total: 1,
                stage_label: format!("Sweeping {} targets", targets.len()),
                completed_units: (i + 1) as u64,
                total_units: targets.len() as u64,
                unit_kind: UnitKind::Probes,
                current_item: Some(target.clone()),
                log_line: Some(line),
            },
            i + 1 == targets.len(),
        );
    }

    let mut out = vec![
        format!("Multi-Target Sweep Complete: {up_count} / {} reachable", targets.len()),
        "=========================================================================".to_string(),
    ];
    out.extend(lines);
    Ok(out.join("\n"))
}

pub fn http_benchmark(
    raw_url: &str,
    count: usize,
    prog: &mut TerminalProgress,
) -> Result<String, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("Provide a valid HTTP/HTTPS URL.".to_string());
    }
    let normalized = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let count = count.clamp(1, 25);
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(6))
        .build();

    let mut ok_times = Vec::new();
    let mut ok_bytes = Vec::new();
    let mut status_counts: HashMap<String, usize> = HashMap::new();
    let mut sample_lines = Vec::new();

    for i in 1..=count {
        if prog.poll_cancel() {
            return Err("Benchmark cancelled by user.".to_string());
        }
        prog.update(
            &ProgressUpdate {
                stage_current: 1,
                stage_total: 1,
                stage_label: format!("Benchmarking {normalized} ({count} sequential requests)"),
                completed_units: (i - 1) as u64,
                total_units: count as u64,
                unit_kind: UnitKind::Probes,
                current_item: Some(format!("Request {i}/{count}")),
                log_line: None,
            },
            i == 1,
        );

        let started = Instant::now();
        let (status_label, bytes_len, ok) = match agent.get(&normalized).call() {
            Ok(resp) => {
                let code = resp.status();
                let mut buf = Vec::new();
                let _ = resp.into_reader().read_to_end(&mut buf);
                (code.to_string(), buf.len(), true)
            }
            Err(ureq::Error::Status(code, resp)) => {
                let mut buf = Vec::new();
                let _ = resp.into_reader().read_to_end(&mut buf);
                (code.to_string(), buf.len(), true)
            }
            Err(_) => ("FAIL".to_string(), 0, false),
        };
        let ms = started.elapsed().as_millis();
        *status_counts.entry(status_label.clone()).or_insert(0) += 1;
        if ok {
            ok_times.push(ms);
            ok_bytes.push(bytes_len);
        }

        let log = format!("#{i:02}  HTTP {status_label:<4}  {ms:>5} ms  {bytes_len} B");
        sample_lines.push(format!("  {log}"));

        prog.update(
            &ProgressUpdate {
                stage_current: 1,
                stage_total: 1,
                stage_label: format!("Benchmarking {normalized} ({count} sequential requests)"),
                completed_units: i as u64,
                total_units: count as u64,
                unit_kind: UnitKind::Probes,
                current_item: Some(format!("Request {i}/{count}")),
                log_line: Some(log),
            },
            i == count,
        );
    }

    let mut sorted = ok_times.clone();
    sorted.sort_unstable();
    let min = sorted.first().copied().unwrap_or(0);
    let max = sorted.last().copied().unwrap_or(0);
    let avg = if ok_times.is_empty() {
        0.0
    } else {
        ok_times.iter().sum::<u128>() as f64 / ok_times.len() as f64
    };
    let p95 = if sorted.is_empty() {
        0
    } else {
        let idx = ((sorted.len() as f64 * 0.95).floor() as usize).min(sorted.len() - 1);
        sorted[idx]
    };
    let avg_b = if ok_bytes.is_empty() {
        0
    } else {
        ok_bytes.iter().sum::<usize>() / ok_bytes.len()
    };

    let status_summary = status_counts
        .into_iter()
        .map(|(k, v)| format!("{k} x{v}"))
        .collect::<Vec<_>>()
        .join(", ");

    let mut out = vec![
        format!("Target URL:   {normalized}"),
        format!("Requests:     {} / {count} succeeded", ok_times.len()),
        format!("Statuses:     {status_summary}"),
        format!("Avg Payload:  {avg_b} bytes"),
        format!("Latency (ms): min={min}  avg={avg:.1}  p95={p95}  max={max}"),
        String::new(),
        "--- Per-Request Samples ---".to_string(),
    ];
    out.extend(sample_lines);
    Ok(out.join("\n"))
}

pub fn flush_dns_cache() -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        let out = Command::new("ipconfig")
            .arg("/flushdns")
            .output()
            .map_err(|e| format!("Failed executing ipconfig /flushdns: {e}"))?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if out.status.success() {
            Ok(text.trim().to_string())
        } else {
            Err(text.trim().to_string())
        }
    }

    #[cfg(target_os = "macos")]
    {
        let out = Command::new("dscacheutil")
            .arg("-flushcache")
            .output()
            .map_err(|e| format!("Failed running dscacheutil: {e}"))?;
        let _ = Command::new("killall").args(["-HUP", "mDNSResponder"]).output();
        if out.status.success() {
            Ok("Successfully flushed macOS DNS resolver cache.".to_string())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(out) = Command::new("resolvectl").arg("flush-caches").output() {
            if out.status.success() {
                return Ok("Successfully flushed the systemd-resolved DNS cache.".to_string());
            }
        }
        if let Ok(out) = Command::new("systemd-resolve").arg("--flush-caches").output() {
            if out.status.success() {
                return Ok("Successfully flushed the systemd-resolved DNS cache.".to_string());
            }
        }
        Err("No systemd-resolved DNS cache service detected on this Linux host.".to_string())
    }
}
