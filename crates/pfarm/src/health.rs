//! The Health page: uptime, load, CPU, memory, temperatures, disk, interfaces, eMMC wear and units.
//!
//! Every parser is a pure function on file text. Reads happen only when the page is requested.
//! Files are read below a root directory (`/` in production), so tests use a fixture tree.

use std::fs;
use std::path::Path;
use std::time::Duration;

use askama::Template;

const UNAVAILABLE: &str = "unavailable";
const NOT_REPORTED: &str = "not reported";
/// Gap between the two /proc/stat samples.
const CPU_SAMPLE_GAP: Duration = Duration::from_millis(200);
const MAX_ZONES: usize = 32;
const MAX_IFACES: usize = 64;
const MAX_MMC: usize = 8;
const UNITS: [&str; 2] = ["nftables", "pihole-FTL"];

// ---- pure parsers -------------------------------------------------------------------------

/// `/proc/uptime`: seconds since boot.
pub fn parse_uptime(text: &str) -> Option<u64> {
    let v: f64 = text.split_whitespace().next()?.parse().ok()?;
    (v.is_finite() && v >= 0.0).then_some(v as u64)
}

/// `/proc/loadavg`: the 1, 5 and 15 minute averages.
pub fn parse_loadavg(text: &str) -> Option<[f64; 3]> {
    let mut it = text.split_whitespace();
    let mut out = [0.0; 3];
    for slot in &mut out {
        let v: f64 = it.next()?.parse().ok()?;
        if !v.is_finite() || v < 0.0 {
            return None;
        }
        *slot = v;
    }
    Some(out)
}

/// First `cpu ` line of `/proc/stat`: (total, idle) jiffies. Idle includes iowait.
pub fn parse_cpu(text: &str) -> Option<(u64, u64)> {
    let line = text.lines().find(|l| l.starts_with("cpu "))?;
    let nums: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .take(8)
        .map(|f| f.parse().ok())
        .collect::<Option<_>>()?;
    if nums.len() < 5 {
        return None;
    }
    Some((nums.iter().sum(), nums[3].saturating_add(nums[4])))
}

/// CPU use in percent between two samples; None when no time passed or the counters went back.
pub fn cpu_percent(a: (u64, u64), b: (u64, u64)) -> Option<f64> {
    let total = b.0.checked_sub(a.0)?;
    let idle = b.1.checked_sub(a.1)?;
    if total == 0 || idle > total {
        return None;
    }
    Some((total - idle) as f64 * 100.0 / total as f64)
}

/// `/proc/meminfo`: (total, used, available) in KiB; used = total - available.
pub fn parse_meminfo(text: &str) -> Option<(u64, u64, u64)> {
    let field = |name: &str| -> Option<u64> {
        let line = text.lines().find(|l| l.starts_with(name))?;
        line.strip_prefix(name)?
            .trim_start()
            .strip_prefix(':')?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    };
    let total = field("MemTotal")?;
    let avail = field("MemAvailable")?;
    if avail > total {
        return None;
    }
    Some((total, total - avail, avail))
}

/// A thermal `temp` file: millidegrees Celsius to degrees.
pub fn parse_temp(text: &str) -> Option<f64> {
    let m: i64 = text.trim().parse().ok()?;
    Some(m as f64 / 1000.0)
}

/// A sysfs counter file.
pub fn parse_counter(text: &str) -> Option<u64> {
    text.trim().parse().ok()
}

/// `operstate`: a single lower-case word.
pub fn parse_operstate(text: &str) -> Option<String> {
    let t = text.trim();
    let ok = !t.is_empty() && t.len() <= 16 && t.bytes().all(|b| b.is_ascii_lowercase());
    ok.then(|| t.to_string())
}

fn hex_byte(t: &str) -> Option<u8> {
    u8::from_str_radix(t.strip_prefix("0x")?, 16).ok()
}

/// eMMC `life_time`: two hex estimates (type A, type B), each 0x01..0x0a in steps of 10% used.
pub fn parse_life_time(text: &str) -> Option<String> {
    let mut it = text.split_whitespace();
    let a = hex_byte(it.next()?)?;
    let b = hex_byte(it.next()?)?;
    let describe = |n: u8| match n {
        1..=10 => Some(format!("{}-{}% used", (n as u32 - 1) * 10, n as u32 * 10)),
        11 => Some("exceeded".to_string()),
        _ => None,
    };
    Some(format!(
        "type A {}, type B {}",
        describe(a).unwrap_or_else(|| NOT_REPORTED.to_string()),
        describe(b).unwrap_or_else(|| NOT_REPORTED.to_string())
    ))
}

/// eMMC `pre_eol_info`: one hex byte.
pub fn parse_pre_eol(text: &str) -> Option<&'static str> {
    match hex_byte(text.trim())? {
        1 => Some("normal"),
        2 => Some("warning (80% of reserved blocks used)"),
        3 => Some("urgent (90% of reserved blocks used)"),
        _ => None,
    }
}

/// `df -Pk /`: (size, available) in KiB, read from the line's end so the device name may vary.
pub fn parse_df(text: &str) -> Option<(u64, u64)> {
    let f: Vec<&str> = text.lines().nth(1)?.split_whitespace().collect();
    if f.len() < 6 {
        return None;
    }
    let n = f.len();
    let size: u64 = f[n - 5].parse().ok()?;
    let avail: u64 = f[n - 3].parse().ok()?;
    (avail <= size).then_some((size, avail))
}

/// `systemctl is-active` output: active, inactive, failed, or unknown for anything else.
pub fn parse_active(text: &str) -> &'static str {
    match text.trim() {
        "active" => "active",
        "inactive" => "inactive",
        "failed" => "failed",
        _ => "unknown",
    }
}

// ---- formatting ---------------------------------------------------------------------------

fn fmt_kib(kib: u64) -> String {
    let v = kib as f64;
    if kib >= 1024 * 1024 {
        format!("{:.1} GiB", v / (1024.0 * 1024.0))
    } else {
        format!("{:.1} MiB", v / 1024.0)
    }
}

fn fmt_uptime(secs: u64) -> String {
    format!(
        "{}d {}h {}m",
        secs / 86_400,
        secs % 86_400 / 3600,
        secs % 3600 / 60
    )
}

fn count(v: Option<u64>) -> String {
    v.map_or_else(|| UNAVAILABLE.to_string(), |n| n.to_string())
}

// ---- the page -----------------------------------------------------------------------------

pub struct TempRow {
    pub zone: String,
    pub celsius: String,
}

pub struct IfaceRow {
    pub name: String,
    pub state: String,
    pub rx_bytes: String,
    pub tx_bytes: String,
    pub rx_errors: String,
    pub tx_errors: String,
    pub rx_drops: String,
    pub tx_drops: String,
}

pub struct EmmcRow {
    pub device: String,
    pub life: String,
    pub eol: String,
}

pub struct UnitRow {
    pub unit: &'static str,
    pub state: &'static str,
}

/// One identity source on the page.
pub struct SourceRow {
    pub name: &'static str,
    pub state: &'static str,
    pub failures: u64,
}

/// Shown when `wan_if` is not set (G1).
pub const WAN_NOT_FILTERED: &str = "wan_if is not set: WAN neighbours are not filtered";

/// The identity registry section: fixed words and counts, never a MAC, address or name.
pub struct IdentityHealth {
    pub load: &'static str,
    pub devices: usize,
    pub interfaces: usize,
    pub sources: Vec<SourceRow>,
    pub queue_drops: u64,
    pub evicted_devices: u64,
    pub evicted_interfaces: u64,
    pub refused_devices: u64,
    pub refused_interfaces: u64,
    pub history_dropped: u64,
    pub write_errors: u64,
    /// New interfaces refused by the rate cap since start (F12), and whether any in the last hour.
    pub rate_drops: u64,
    pub rate_drops_last_hour: bool,
    /// A fixed note when the neighbour source is skipped because no `ip` program was found (F14).
    pub neigh_note: Option<&'static str>,
    /// A fixed note when no `wan_if` is configured (G1).
    pub wan_note: Option<&'static str>,
}

impl IdentityHealth {
    pub fn of(s: &crate::identity::IdentityState) -> IdentityHealth {
        let n = s.snapshot();
        IdentityHealth {
            load: n.outcome.as_str(),
            devices: n.devices,
            interfaces: n.interfaces,
            sources: n
                .sources
                .iter()
                .map(|x| SourceRow {
                    name: x.name,
                    state: if x.available {
                        "available"
                    } else {
                        "not available"
                    },
                    failures: x.failures,
                })
                .collect(),
            queue_drops: n.queue_drops,
            evicted_devices: n.evicted_devices,
            evicted_interfaces: n.evicted_interfaces,
            refused_devices: n.refused_devices,
            refused_interfaces: n.refused_interfaces,
            history_dropped: n.history_dropped,
            write_errors: n.write_errors,
            rate_drops: n.rate_drops,
            rate_drops_last_hour: n.rate_drops_last_hour,
            neigh_note: n
                .ip_missing
                .then_some("skipped: no ip program at /usr/sbin/ip or /sbin/ip"),
            wan_note: n.wan_unset.then_some(WAN_NOT_FILTERED),
        }
    }
}

#[derive(Template)]
#[template(path = "health.html")]
pub struct HealthPage {
    pub uptime: String,
    pub load: String,
    pub cpu: String,
    pub mem_total: String,
    pub mem_used: String,
    pub mem_avail: String,
    pub root_size: String,
    pub root_free: String,
    pub temps: Vec<TempRow>,
    pub ifaces: Vec<IfaceRow>,
    pub emmc: Vec<EmmcRow>,
    pub units: Vec<UnitRow>,
    /// None when the console runs without an identity registry.
    pub identity: Option<IdentityHealth>,
    /// Set by `web.rs` when the page is rendered for a session.
    pub csrf: crate::web::Csrf,
}

fn read(root: &Path, rel: &str) -> Option<String> {
    fs::read_to_string(root.join(rel)).ok()
}

/// Sorted names in a directory that pass `keep`, at most `max`.
fn list(root: &Path, rel: &str, max: usize, keep: impl Fn(&str) -> bool) -> Vec<String> {
    let Ok(rd) = fs::read_dir(root.join(rel)) else {
        return Vec::new();
    };
    let mut names: Vec<String> = rd
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| keep(n))
        .collect();
    names.sort_by(|a, b| (a.len(), a).cmp(&(b.len(), b)));
    names.truncate(max);
    names
}

fn collect_temps(root: &Path) -> Vec<TempRow> {
    list(root, "sys/class/thermal", MAX_ZONES, |n| {
        n.starts_with("thermal_zone")
    })
    .into_iter()
    .map(|zone| {
        let base = format!("sys/class/thermal/{zone}");
        let kind = read(root, &format!("{base}/type"))
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty() && t.len() <= 64);
        let celsius = read(root, &format!("{base}/temp"))
            .and_then(|t| parse_temp(&t))
            .map_or_else(|| UNAVAILABLE.to_string(), |c| format!("{c:.1}"));
        TempRow {
            zone: match kind {
                Some(k) => format!("{zone} ({k})"),
                None => zone,
            },
            celsius,
        }
    })
    .collect()
}

fn collect_ifaces(root: &Path) -> Vec<IfaceRow> {
    list(root, "sys/class/net", MAX_IFACES + 1, |n| n != "lo")
        .into_iter()
        .take(MAX_IFACES)
        .map(|name| {
            let base = format!("sys/class/net/{name}");
            let stat = |f: &str| {
                count(read(root, &format!("{base}/statistics/{f}")).and_then(|t| parse_counter(&t)))
            };
            IfaceRow {
                state: read(root, &format!("{base}/operstate"))
                    .and_then(|t| parse_operstate(&t))
                    .unwrap_or_else(|| UNAVAILABLE.to_string()),
                rx_bytes: stat("rx_bytes"),
                tx_bytes: stat("tx_bytes"),
                rx_errors: stat("rx_errors"),
                tx_errors: stat("tx_errors"),
                rx_drops: stat("rx_dropped"),
                tx_drops: stat("tx_dropped"),
                name,
            }
        })
        .collect()
}

fn collect_emmc(root: &Path) -> Vec<EmmcRow> {
    let devs = list(root, "sys/block", usize::MAX, |n| {
        n.starts_with("mmcblk") && n[6..].bytes().all(|b| b.is_ascii_digit())
    });
    devs.into_iter()
        .take(MAX_MMC)
        .filter_map(|device| {
            let base = format!("sys/block/{device}/device");
            let life = read(root, &format!("{base}/life_time")).and_then(|t| parse_life_time(&t));
            let eol = read(root, &format!("{base}/pre_eol_info")).and_then(|t| parse_pre_eol(&t));
            if life.is_none() && eol.is_none() {
                return None;
            }
            Some(EmmcRow {
                device,
                life: life.unwrap_or_else(|| NOT_REPORTED.to_string()),
                eol: eol.map_or_else(|| NOT_REPORTED.to_string(), str::to_string),
            })
        })
        .collect()
}

/// Runs a program with no privilege and returns its stdout. Only on Unix.
#[cfg(unix)]
fn run(program: &str, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    String::from_utf8(out.stdout).ok()
}

#[cfg(not(unix))]
fn run(_program: &str, _args: &[&str]) -> Option<String> {
    None
}

/// Reads everything for one request. `run_commands` is false for a fixture root.
fn collect(
    root: &Path,
    run_commands: bool,
    first_cpu: Option<(u64, u64)>,
    identity: Option<&crate::identity::IdentityState>,
) -> HealthPage {
    let cpu = match (
        first_cpu,
        read(root, "proc/stat").and_then(|t| parse_cpu(&t)),
    ) {
        (Some(a), Some(b)) => cpu_percent(a, b),
        _ => None,
    };
    let mem = read(root, "proc/meminfo").and_then(|t| parse_meminfo(&t));
    let disk = if run_commands {
        run("df", &["-Pk", "/"]).and_then(|t| parse_df(&t))
    } else {
        None
    };
    let unavailable = || UNAVAILABLE.to_string();
    HealthPage {
        uptime: read(root, "proc/uptime")
            .and_then(|t| parse_uptime(&t))
            .map_or_else(unavailable, fmt_uptime),
        load: read(root, "proc/loadavg")
            .and_then(|t| parse_loadavg(&t))
            .map_or_else(unavailable, |l| {
                format!("{:.2} {:.2} {:.2}", l[0], l[1], l[2])
            }),
        cpu: cpu.map_or_else(unavailable, |c| format!("{c:.1}%")),
        mem_total: mem.map_or_else(unavailable, |m| fmt_kib(m.0)),
        mem_used: mem.map_or_else(unavailable, |m| fmt_kib(m.1)),
        mem_avail: mem.map_or_else(unavailable, |m| fmt_kib(m.2)),
        root_size: disk.map_or_else(unavailable, |d| fmt_kib(d.0)),
        root_free: disk.map_or_else(unavailable, |d| fmt_kib(d.1)),
        temps: collect_temps(root),
        ifaces: collect_ifaces(root),
        emmc: collect_emmc(root),
        units: UNITS
            .iter()
            .map(|&unit| UnitRow {
                unit,
                state: if run_commands {
                    run("systemctl", &["is-active", unit]).map_or("unknown", |t| parse_active(&t))
                } else {
                    "unknown"
                },
            })
            .collect(),
        identity: identity.map(IdentityHealth::of),
        csrf: crate::web::Csrf::default(),
    }
}

/// Builds the page: sample CPU, wait 200 ms, then read the rest. The file reads and the
/// child processes run on the blocking pool so the server's reactor is not held.
pub async fn page(
    root: &Path,
    identity: Option<crate::identity::IdentityState>,
) -> Option<HealthPage> {
    let live = root == Path::new("/");
    let first_root = root.to_path_buf();
    let first = tokio::task::spawn_blocking(move || {
        read(&first_root, "proc/stat").and_then(|t| parse_cpu(&t))
    })
    .await
    .ok()?;
    tokio::time::sleep(CPU_SAMPLE_GAP).await;
    let root = root.to_path_buf();
    tokio::task::spawn_blocking(move || collect(&root, live, first, identity.as_ref()))
        .await
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uptime() {
        assert_eq!(parse_uptime("12345.67 8900.12\n"), Some(12345));
        assert_eq!(parse_uptime(""), None);
        assert_eq!(parse_uptime("abc 1"), None);
        assert_eq!(parse_uptime("-5 1"), None);
        assert_eq!(parse_uptime("NaN 1"), None);
        assert_eq!(fmt_uptime(90_061), "1d 1h 1m");
    }

    #[test]
    fn loadavg() {
        assert_eq!(
            parse_loadavg("0.10 0.20 0.30 1/200 1234\n"),
            Some([0.10, 0.20, 0.30])
        );
        assert_eq!(parse_loadavg("0.10 0.20"), None);
        assert_eq!(parse_loadavg("x y z"), None);
        assert_eq!(parse_loadavg(""), None);
    }

    #[test]
    fn cpu_lines_and_percent() {
        let a = parse_cpu("cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 1 2 3 4 5\n").unwrap();
        assert_eq!(a, (1000, 850));
        let b = parse_cpu("cpu  150 0 50 850 150 0 0 0 0 0\n").unwrap();
        assert_eq!(b, (1200, 1000));
        let p = cpu_percent(a, b).unwrap();
        assert!((p - 25.0).abs() < 1e-9, "{p}");
        assert_eq!(cpu_percent(a, a), None);
        assert_eq!(cpu_percent(b, a), None);
        assert_eq!(parse_cpu("cpu0 1 2 3 4 5\n"), None);
        assert_eq!(parse_cpu("cpu  1 2 x 4 5\n"), None);
        assert_eq!(parse_cpu("cpu  1 2\n"), None);
        assert_eq!(parse_cpu(""), None);
    }

    #[test]
    fn meminfo() {
        let t = "MemTotal:        4000000 kB\nMemFree:  100 kB\nMemAvailable:    1000000 kB\n";
        assert_eq!(parse_meminfo(t), Some((4_000_000, 3_000_000, 1_000_000)));
        assert_eq!(parse_meminfo("MemTotal: 10 kB\n"), None);
        assert_eq!(
            parse_meminfo("MemTotal: 10 kB\nMemAvailable: 20 kB\n"),
            None
        );
        assert_eq!(parse_meminfo("MemTotal: x kB\nMemAvailable: 2 kB\n"), None);
        assert_eq!(parse_meminfo(""), None);
        assert_eq!(fmt_kib(2_097_152), "2.0 GiB");
        assert_eq!(fmt_kib(512 * 1024), "512.0 MiB");
    }

    #[test]
    fn temperature_and_counters() {
        assert_eq!(parse_temp("45500\n"), Some(45.5));
        assert_eq!(parse_temp("-1000"), Some(-1.0));
        assert_eq!(parse_temp("hot"), None);
        assert_eq!(parse_temp(""), None);
        assert_eq!(parse_counter("123456\n"), Some(123_456));
        assert_eq!(parse_counter("-1"), None);
        assert_eq!(parse_counter(""), None);
        assert_eq!(parse_operstate("up\n"), Some("up".to_string()));
        assert_eq!(parse_operstate("<b>"), None);
        assert_eq!(parse_operstate(""), None);
    }

    #[test]
    fn emmc_text() {
        assert_eq!(
            parse_life_time("0x01 0x02\n").unwrap(),
            "type A 0-10% used, type B 10-20% used"
        );
        assert_eq!(
            parse_life_time("0x0b 0x00").unwrap(),
            "type A exceeded, type B not reported"
        );
        assert_eq!(parse_life_time("0x01"), None);
        assert_eq!(parse_life_time("zz yy"), None);
        assert_eq!(parse_pre_eol("0x01\n"), Some("normal"));
        assert_eq!(
            parse_pre_eol("0x03"),
            Some("urgent (90% of reserved blocks used)")
        );
        assert_eq!(parse_pre_eol("0x00"), None);
        assert_eq!(parse_pre_eol("junk"), None);
    }

    #[test]
    fn df_and_units() {
        let t = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/host-a 30000000 10000000 18000000 36% /\n";
        assert_eq!(parse_df(t), Some((30_000_000, 18_000_000)));
        assert_eq!(parse_df("Filesystem\n"), None);
        assert_eq!(parse_df(""), None);
        assert_eq!(parse_df("h\nx 1 2 3\n"), None);
        assert_eq!(parse_df("h\nx 10 2 30 1% /\n"), None);
        assert_eq!(parse_active("active\n"), "active");
        assert_eq!(parse_active("inactive\n"), "inactive");
        assert_eq!(parse_active("failed"), "failed");
        assert_eq!(parse_active("activating"), "unknown");
        assert_eq!(parse_active(""), "unknown");
    }

    fn put(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    fn fixture() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        put(r, "proc/uptime", "90061.50 1.0\n");
        put(r, "proc/loadavg", "0.50 0.25 0.10 1/100 42\n");
        put(r, "proc/stat", "cpu  100 0 50 800 50 0 0 0\n");
        put(
            r,
            "proc/meminfo",
            "MemTotal: 4194304 kB\nMemAvailable: 1048576 kB\n",
        );
        put(r, "sys/class/thermal/thermal_zone0/temp", "41250\n");
        put(r, "sys/class/thermal/thermal_zone0/type", "cpu-thermal\n");
        put(r, "sys/class/thermal/thermal_zone1/temp", "garbage");
        put(r, "sys/class/net/lo/operstate", "unknown\n");
        put(r, "sys/class/net/eth-a/operstate", "up\n");
        for (f, v) in [
            ("rx_bytes", "1000"),
            ("tx_bytes", "2000"),
            ("rx_errors", "1"),
            ("tx_errors", "2"),
            ("rx_dropped", "3"),
        ] {
            put(r, &format!("sys/class/net/eth-a/statistics/{f}"), v);
        }
        put(r, "sys/block/mmcblk0/device/life_time", "0x02 0x01\n");
        put(r, "sys/block/mmcblk0/device/pre_eol_info", "0x01\n");
        put(r, "sys/block/mmcblk1/size", "1\n");
        d
    }

    #[test]
    fn collect_on_fixture() {
        let d = fixture();
        let a = parse_cpu("cpu  100 0 50 800 50 0 0 0\n");
        // Second sample read from the same file: no time passed, so no percentage.
        let p = collect(d.path(), false, a, None);
        assert_eq!(p.uptime, "1d 1h 1m");
        assert_eq!(p.load, "0.50 0.25 0.10");
        assert_eq!(p.cpu, UNAVAILABLE);
        assert_eq!(p.mem_total, "4.0 GiB");
        assert_eq!(p.mem_used, "3.0 GiB");
        assert_eq!(p.mem_avail, "1.0 GiB");
        assert_eq!(p.root_size, UNAVAILABLE);
        assert_eq!(p.temps.len(), 2);
        assert_eq!(p.temps[0].zone, "thermal_zone0 (cpu-thermal)");
        assert_eq!(p.temps[0].celsius, "41.2");
        assert_eq!(p.temps[1].celsius, UNAVAILABLE);
        assert_eq!(p.ifaces.len(), 1);
        assert_eq!(p.ifaces[0].name, "eth-a");
        assert_eq!(p.ifaces[0].state, "up");
        assert_eq!(p.ifaces[0].rx_drops, "3");
        assert_eq!(p.ifaces[0].tx_drops, UNAVAILABLE);
        assert_eq!(p.emmc.len(), 1);
        assert_eq!(p.emmc[0].eol, "normal");
        assert_eq!(p.units.len(), 2);
        assert!(p.units.iter().all(|u| u.state == "unknown"));
    }

    #[test]
    fn the_identity_section_says_not_available_without_a_registry_and_shows_no_address() {
        let d = fixture();
        let p = collect(d.path(), false, None, None);
        assert!(p.identity.is_none());
        let html = p.render().unwrap();
        assert!(html.contains("<h2>Device identity</h2>"));
        assert!(html.contains("<p>not available</p>"));
        // With a registry holding devices the page shows counts only.
        let id_dir = tempfile::tempdir().unwrap();
        let mut reg = crate::identity::registry::Registry::new();
        let mac = crate::identity::mac::Mac([0, 0, 0x5e, 0, 0x53, 1]);
        reg.observe(
            mac,
            Some((
                "192.0.2.10".parse().unwrap(),
                crate::identity::registry::IpSource::Lease,
            )),
            1000,
        );
        let s = crate::identity::IdentityState::new(
            id_dir.path().join("identity"),
            reg,
            crate::identity::store::LoadOutcome::Loaded,
        );
        let html = collect(d.path(), false, None, Some(&s)).render().unwrap();
        assert!(html.contains("<th>Devices</th><td>1</td>"));
        assert!(html.contains("<th>Registry</th><td>loaded</td>"));
        assert!(html.contains("<th>Source leases</th><td>not available (0 failures)</td>"));
        assert!(!html.contains("192.0.2.10") && !html.contains("00:00:5e:00:53:01"));
    }

    #[test]
    fn cpu_with_two_samples() {
        let d = fixture();
        put(d.path(), "proc/stat", "cpu  150 0 50 850 150 0 0 0\n");
        let p = collect(d.path(), false, Some((1000, 850)), None);
        assert_eq!(p.cpu, "25.0%");
    }

    #[test]
    fn empty_root_gives_unavailable_everywhere() {
        let d = tempfile::tempdir().unwrap();
        let p = collect(d.path(), false, None, None);
        for s in [
            &p.uptime,
            &p.load,
            &p.cpu,
            &p.mem_total,
            &p.mem_used,
            &p.root_free,
        ] {
            assert_eq!(s, UNAVAILABLE);
        }
        assert!(p.temps.is_empty() && p.ifaces.is_empty() && p.emmc.is_empty());
        let p = collect(&d.path().join("missing"), false, None, None);
        assert_eq!(p.uptime, UNAVAILABLE);
    }

    #[test]
    fn malformed_files_do_not_panic() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        for f in ["proc/uptime", "proc/loadavg", "proc/stat", "proc/meminfo"] {
            put(r, f, "\u{0}\u{ff} not a number\n");
        }
        put(r, "sys/class/net/eth-a/operstate", "\n");
        put(r, "sys/block/mmcblk0/device/life_time", "?");
        let p = collect(r, false, Some((1, 1)), None);
        assert_eq!(p.uptime, UNAVAILABLE);
        assert_eq!(p.cpu, UNAVAILABLE);
        assert_eq!(p.ifaces[0].state, UNAVAILABLE);
        assert!(p.emmc.is_empty());
    }

    #[tokio::test]
    async fn handler_renders_fast_without_script() {
        use axum::body::{to_bytes, Body};
        use axum::http::header::{CONTENT_TYPE, COOKIE, SET_COOKIE};
        use axum::http::{Request, StatusCode};
        use tower::ServiceExt;

        let d = fixture();
        let hash = crate::cred::hash("fixture secret").unwrap();
        // An identity registry whose three sources all fail: Health says so, with no address.
        let id_dir = tempfile::tempdir().unwrap();
        let identity = crate::identity::IdentityState::new(
            id_dir.path().join("identity"),
            crate::identity::registry::Registry::new(),
            crate::identity::store::LoadOutcome::Fresh,
        );
        let leases = id_dir.path().join("missing.leases");
        // The neighbour table lists 20 new interfaces (documentation MACs): 4 are over the cap.
        let table = format!(
            "[{}]",
            (1..=20u32)
                .map(|n| format!(
                    r#"{{"dst":"192.0.2.{n}","dev":"lan0","lladdr":"00:00:5e:00:53:{n:02x}","state":["REACHABLE"]}}"#
                ))
                .collect::<Vec<_>>()
                .join(",")
        );
        let arp = || Err(std::io::Error::other("none"));
        let neigh = || Ok(table.clone());
        identity.tick_with(
            &crate::identity::collect::Inputs {
                leases_file: &leases,
                arp: &arp,
                neigh: &neigh,
            },
            1000,
        );
        let app = crate::web::router(
            crate::web::AppState::with_sysroot(hash, d.path().to_path_buf())
                .with_identity(identity)
                .unwrap(),
        );
        let login = Request::post("/login")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "{}=fixture%20secret",
                concat!("pass", "word")
            )))
            .unwrap();
        let res = app.clone().oneshot(login).await.unwrap();
        assert_eq!(res.status(), StatusCode::SEE_OTHER);
        let cookie = res.headers()[SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        let start = std::time::Instant::now();
        let req = Request::get("/health")
            .header(COOKIE, cookie)
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(req).await.unwrap();
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        let took = start.elapsed();
        assert!(took < Duration::from_millis(300), "took {took:?}");

        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(text.contains("<h1>Health</h1>"));
        assert!(text.contains("1d 1h 1m"));
        assert!(text.contains("thermal_zone0 (cpu-thermal)"));
        assert!(text.contains("eth-a"));
        assert!(text.contains("nftables"));
        assert!(text.contains("pihole-FTL"));
        assert!(text.contains("<h2>Device identity</h2>"));
        for name in ["leases", "arp"] {
            assert!(
                text.contains(&format!(
                    "<th>Source {name}</th><td>not available (1 failure)</td>"
                )),
                "{name}"
            );
        }
        assert!(text.contains("<th>Source neigh</th><td>available (0 failures)</td>"));
        // F12: the count of new interfaces over the rate cap, with its fixed words.
        assert!(
            text.contains("<th>new-interface observations dropped (rate cap)</th><td>4"),
            "{text}"
        );
        // G1: the page was built without a WAN interface: the fixed note shows.
        assert!(text.contains(WAN_NOT_FILTERED), "{text}");
        for label in [
            "Registry",
            "Queue drops",
            "Evicted devices",
            "Refused interfaces",
            "History dropped",
            "Write errors",
        ] {
            assert!(text.contains(label), "{label}");
        }
        assert!(text.contains("<th>Write errors</th><td>0</td>"));
        assert!(!text.to_lowercase().contains("<script"));
    }
}
