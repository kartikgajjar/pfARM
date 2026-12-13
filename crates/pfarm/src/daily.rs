//! Daily totals of the last 30 days, read back from the hourly history files
//! (`<state_dir>/history/YYYY-MM-DD.jsonl`, written by `HistoryFile`).
//!
//! The files are the console's own, but they are read as untrusted input:
//! - only the 30 names `YYYY-MM-DD.jsonl` of the last 30 UTC days are built and opened; the
//!   directory is never listed;
//! - a file is opened only when its metadata, taken without following a symbolic link, says it
//!   is a regular file of at most `MAX_FILE_BYTES`; on Unix the opened file must be the same
//!   one (device and inode), and no more than the cap is ever read;
//! - each line is parsed into small typed structs; a line that is not valid JSON or lacks
//!   `wan` {in, out} or `devices` [{ip, down, up}] is skipped and counted, as are lines beyond
//!   `MAX_LINES` a file; at most `MAX_LINE_DEVICES` devices are taken from a line;
//! - numbers that do not fit in a u64 make the line invalid; sums saturate.
//!
//! The result is kept in memory with the hour it was read in (`Cache`): at most `DAYS` days,
//! each with at most `MAX_DEVICES` devices (devices beyond that on one day are left out) and
//! names of at most `MAX_NAME` characters. Nothing here writes or deletes.

use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;

use serde::de::{Deserializer, IgnoredAny, SeqAccess, Visitor};
use serde::Deserialize;

use crate::history::{self, DAY, HOUR, MAX_DEVICES, OTHER};

/// Days shown, today included.
pub const DAYS: i64 = 30;
/// Days kept in the cache at most (`KEEP_DAYS` plus today); `DAYS` is within it.
pub const MAX_CACHED_DAYS: usize = history::KEEP_DAYS as usize + 1;
const _: () = assert!(DAYS > 0 && DAYS as usize <= MAX_CACHED_DAYS);
/// A history file larger than this is skipped (a full day is a few hundred kB).
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Lines taken from one file (one per hour is written); the rest are skipped.
pub const MAX_LINES: usize = 96;
/// Devices taken from one line (`hour_record` writes at most `MAX_DEVICES` and "other").
pub const MAX_LINE_DEVICES: usize = MAX_DEVICES + 1;
/// Characters kept of a device name.
pub const MAX_NAME: usize = 64;

/// One device on one day.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceDay {
    /// [download, upload].
    pub t: [u64; 2],
    /// The last name the file gave.
    pub name: Option<String>,
}

/// One UTC day that had a readable file.
#[derive(Debug, Clone, Default)]
pub struct Day {
    /// Days since the epoch.
    pub day: i64,
    /// [in, out].
    pub wan: [u64; 2],
    pub devices: HashMap<IpAddr, DeviceDay>,
    /// Devices the console counted together as "other" (not in `devices`).
    pub other: [u64; 2],
}

/// What one read of the directory found.
#[derive(Debug, Clone, Default)]
pub struct Daily {
    /// The hour (epoch hours) of the read.
    pub hour: u64,
    /// Time of the read (seconds).
    pub read_at: u64,
    /// Today (days since the epoch) at the read.
    pub today: i64,
    /// Days with a readable file, oldest first.
    pub days: Vec<Day>,
    /// Files read.
    pub files: usize,
    /// Files present but not read: not a regular file, or too large.
    pub skipped_files: usize,
    /// Lines skipped: not valid JSON, fields missing or of the wrong type, or beyond `MAX_LINES`.
    pub skipped_lines: usize,
    /// The history directory is not a directory (a symbolic link, say), so it was not read.
    pub dir_refused: bool,
}

impl Daily {
    /// True when every bound holds (tests check it after hostile input).
    #[cfg(test)]
    pub fn within_bounds(&self) -> bool {
        self.days.len() <= MAX_CACHED_DAYS
            && self.days.iter().all(|d| {
                d.devices.len() <= MAX_DEVICES
                    && d.devices.values().all(|v| {
                        v.name
                            .as_ref()
                            .is_none_or(|n| n.chars().count() <= MAX_NAME)
                    })
            })
    }
}

/// The last read, kept until the hour changes.
#[derive(Debug, Default)]
pub struct Cache {
    current: Option<Daily>,
    /// Reads of the directory since start.
    reads: u64,
}

impl Cache {
    /// Forgets the totals in memory (the reset): the next `get` reads the directory again.
    pub fn clear(&mut self) {
        self.current = None;
    }

    /// The daily totals for `now`: from memory when they were read in the same hour, else read
    /// again (blocking).
    pub fn get(&mut self, dir: &Path, now: u64) -> &Daily {
        let hour = now / HOUR;
        if !self.current.as_ref().is_some_and(|d| d.hour == hour) {
            self.current = None;
        }
        let reads = &mut self.reads;
        self.current.get_or_insert_with(|| {
            *reads += 1;
            read(dir, now)
        })
    }

    #[cfg(test)]
    pub fn reads(&self) -> u64 {
        self.reads
    }
}

#[derive(Deserialize)]
struct Line {
    wan: Pair,
    devices: Devices,
}

#[derive(Deserialize)]
struct Pair {
    #[serde(rename = "in")]
    down: u64,
    out: u64,
}

#[derive(Deserialize)]
struct Device {
    ip: String,
    #[serde(default)]
    name: Option<String>,
    down: u64,
    up: u64,
}

/// The first `MAX_LINE_DEVICES` devices of a line; the rest are parsed and dropped.
struct Devices(Vec<Device>);

impl<'de> Deserialize<'de> for Devices {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Devices, D::Error> {
        struct Capped;
        impl<'de> Visitor<'de> for Capped {
            type Value = Devices;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a list of devices")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Devices, A::Error> {
                let mut out = Vec::new();
                while out.len() < MAX_LINE_DEVICES {
                    match seq.next_element::<Device>()? {
                        Some(d) => out.push(d),
                        None => return Ok(Devices(out)),
                    }
                }
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Devices(out))
            }
        }
        d.deserialize_seq(Capped)
    }
}

/// Saturating sum of two [down, up] pairs.
pub fn add(a: [u64; 2], b: [u64; 2]) -> [u64; 2] {
    [a[0].saturating_add(b[0]), a[1].saturating_add(b[1])]
}

fn add_line(day: &mut Day, line: Line) {
    day.wan = add(day.wan, [line.wan.down, line.wan.out]);
    for d in line.devices.0 {
        if d.ip == OTHER {
            day.other = add(day.other, [d.down, d.up]);
            continue;
        }
        let Ok(ip) = d.ip.parse::<IpAddr>() else {
            continue;
        };
        if day.devices.len() >= MAX_DEVICES && !day.devices.contains_key(&ip) {
            continue;
        }
        let e = day.devices.entry(ip).or_default();
        e.t = add(e.t, [d.down, d.up]);
        if let Some(n) = d.name.filter(|n| !n.is_empty()) {
            e.name = Some(n.chars().take(MAX_NAME).collect());
        }
    }
}

/// The totals of one file's content, and the number of lines skipped.
fn parse_day(day: i64, bytes: &[u8]) -> (Day, usize) {
    let mut out = Day {
        day,
        ..Day::default()
    };
    let mut taken = 0;
    let mut skipped = 0;
    for line in bytes.split(|b| *b == b'\n') {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if taken >= MAX_LINES {
            skipped += 1;
            continue;
        }
        taken += 1;
        match serde_json::from_slice::<Line>(line) {
            Ok(l) => add_line(&mut out, l),
            Err(_) => skipped += 1,
        }
    }
    (out, skipped)
}

enum Opened {
    Missing,
    Skipped,
    Read(Vec<u8>),
}

#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(_a: &std::fs::Metadata, _b: &std::fs::Metadata) -> bool {
    true
}

/// Reads `path` if it is a regular file (not a symbolic link) of at most `MAX_FILE_BYTES`.
fn open(path: &Path) -> Opened {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Opened::Missing,
        Err(_) => return Opened::Skipped,
    };
    if !meta.file_type().is_file() || meta.len() > MAX_FILE_BYTES {
        return Opened::Skipped;
    }
    let Ok(file) = File::open(path) else {
        return Opened::Skipped;
    };
    // The name could have been replaced between the check and the open.
    match file.metadata() {
        Ok(m) if m.is_file() && same_file(&m, &meta) => {}
        _ => return Opened::Skipped,
    }
    let mut bytes = Vec::new();
    match file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes) {
        Ok(n) if n as u64 <= MAX_FILE_BYTES => Opened::Read(bytes),
        _ => Opened::Skipped,
    }
}

/// Reads the files of the last `DAYS` UTC days (today included) from `dir` (blocking).
pub fn read(dir: &Path, now: u64) -> Daily {
    let today = (now / DAY) as i64;
    let mut out = Daily {
        hour: now / HOUR,
        read_at: now,
        today,
        ..Daily::default()
    };
    match std::fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_dir() => {}
        Ok(_) => {
            out.dir_refused = true;
            return out;
        }
        Err(_) => return out,
    }
    for day in (today - DAYS + 1)..=today {
        let Ok(d) = u64::try_from(day) else {
            continue;
        };
        let path = dir.join(format!("{}.jsonl", history::date_of(d * DAY)));
        match open(&path) {
            Opened::Missing => {}
            Opened::Skipped => out.skipped_files += 1,
            Opened::Read(bytes) => {
                out.files += 1;
                let (totals, skipped) = parse_day(day, &bytes);
                out.skipped_lines += skipped;
                out.days.push(totals);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::{date_of, Stats};
    use std::path::PathBuf;

    /// 2026-12-11 10:00:00 UTC.
    const T0: u64 = 1_796_983_200;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn line(wan: [u64; 2], devices: &[(&str, Option<&str>, u64, u64)]) -> String {
        let devices: Vec<serde_json::Value> = devices
            .iter()
            .map(|(ip, name, down, up)| {
                serde_json::json!({"ip": ip, "name": name, "down": down, "up": up})
            })
            .collect();
        serde_json::json!({
            "hour": "2026-12-11T09:00Z",
            "wan": {"in": wan[0], "out": wan[1]},
            "lan": {"in": 0, "out": 0},
            "devices": devices,
            "apps": [],
            "categories": [],
        })
        .to_string()
    }

    fn hist() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let hist = dir.path().join("history");
        std::fs::create_dir_all(&hist).unwrap();
        (dir, hist)
    }

    /// The file of the day `back` days before T0.
    fn file(hist: &Path, back: u64) -> PathBuf {
        hist.join(format!("{}.jsonl", date_of(T0 - back * DAY)))
    }

    fn today(d: &Daily) -> &Day {
        d.days.iter().find(|x| x.day == d.today).unwrap()
    }

    #[test]
    fn reads_what_hour_record_writes() {
        let (_d, hist) = hist();
        let mut s = Stats::default();
        let start = T0 - HOUR;
        s.wan.add(start + 60, 5000, 700);
        s.devices.add(&ip("192.0.2.10"), start + 60, 900, 100);
        s.set_name(ip("192.0.2.10"), Some("host-a".into()));
        let text = format!("{}\n{}\n", s.hour_record(start), s.hour_record(start));
        std::fs::write(file(&hist, 0), text).unwrap();
        let d = read(&hist, T0);
        assert_eq!((d.files, d.skipped_files, d.skipped_lines), (1, 0, 0));
        let t = today(&d);
        assert_eq!(t.wan, [10_000, 1400]);
        assert_eq!(
            t.devices[&ip("192.0.2.10")],
            DeviceDay {
                t: [1800, 200],
                name: Some("host-a".into())
            }
        );
        assert!(d.within_bounds());
    }

    #[test]
    fn only_the_last_30_days_by_exact_name_are_opened() {
        let (_d, hist) = hist();
        let good = line([1, 1], &[]);
        for back in [0, 29, 30, 40] {
            std::fs::write(file(&hist, back), format!("{good}\n")).unwrap();
        }
        for name in ["notes.jsonl", "2026-12-11.jsonl.bak", "2026-12-11.json"] {
            std::fs::write(hist.join(name), format!("{good}\n")).unwrap();
        }
        let d = read(&hist, T0);
        assert_eq!(d.files, 2);
        let days: Vec<i64> = d.days.iter().map(|x| x.day).collect();
        assert_eq!(days, vec![d.today - 29, d.today]);
        assert_eq!(d.skipped_files, 0);
    }

    #[test]
    fn a_truncated_last_line_is_skipped() {
        let (_d, hist) = hist();
        let good = line([10, 1], &[("192.0.2.10", None, 5, 5)]);
        let cut = &good[..good.len() / 2];
        std::fs::write(file(&hist, 0), format!("{good}\n{good}\n{cut}")).unwrap();
        let d = read(&hist, T0);
        assert_eq!(d.skipped_lines, 1);
        assert_eq!(today(&d).wan, [20, 2]);
        assert_eq!(today(&d).devices[&ip("192.0.2.10")].t, [10, 10]);
    }

    #[test]
    fn huge_numbers_are_skipped_or_saturate() {
        let (_d, hist) = hist();
        let max = line([u64::MAX, 1], &[("192.0.2.10", None, u64::MAX, 0)]);
        let text = [
            max.clone(),
            max,
            // Beyond u64, negative and fractional numbers are not byte counts.
            r#"{"wan":{"in":99999999999999999999999,"out":0},"devices":[]}"#.to_string(),
            r#"{"wan":{"in":-1,"out":0},"devices":[]}"#.to_string(),
            r#"{"wan":{"in":1e30,"out":0},"devices":[]}"#.to_string(),
            r#"{"wan":{"in":0,"out":0},"devices":[{"ip":"192.0.2.10","down":1e400,"up":0}]}"#
                .to_string(),
        ]
        .join("\n");
        std::fs::write(file(&hist, 0), text).unwrap();
        let d = read(&hist, T0);
        assert_eq!(d.skipped_lines, 4);
        assert_eq!(today(&d).wan, [u64::MAX, 2]);
        assert_eq!(today(&d).devices[&ip("192.0.2.10")].t, [u64::MAX, 0]);
    }

    #[test]
    fn wrong_types_and_missing_fields_are_skipped() {
        let (_d, hist) = hist();
        let bad = [
            r#"{"wan":"x","devices":[]}"#,
            r#"{"wan":{"in":"5","out":0},"devices":[]}"#,
            r#"{"wan":{"in":5,"out":0},"devices":{}}"#,
            r#"{"wan":{"in":5,"out":0},"devices":[{"ip":"192.0.2.10","down":"1","up":0}]}"#,
            r#"{"wan":{"in":5,"out":0},"devices":[{"ip":"192.0.2.10","name":7,"down":1,"up":0}]}"#,
            r#"{"wan":{"in":5,"out":0},"devices":[{"ip":10,"down":1,"up":0}]}"#,
            r#"{"wan":{"in":5,"out":0}}"#,
            r#"{"devices":[]}"#,
            r#"{"wan":{"in":5},"devices":[]}"#,
            "[]",
            "null",
            "\"text\"",
            "42",
            "not json at all",
            r#"{"wan":{"in":5,"out":0},"devices":[]} trailing"#,
        ];
        let mut text = bad.join("\n").into_bytes();
        text.extend_from_slice(b"\n\xff\xfe{\"wan\"\n");
        // Unknown fields are allowed; an unparseable address and "other" are left out.
        let ok = r#"{"wan":{"in":3,"out":4},"devices":[{"ip":"not-an-ip","down":1,"up":1},{"ip":"other","down":9,"up":9},{"ip":"192.0.2.10","name":null,"down":2,"up":1,"x":[1]}],"extra":{"a":[1,2]}}"#;
        text.extend_from_slice(format!("\n{ok}\n\n   \n").as_bytes());
        std::fs::write(file(&hist, 0), text).unwrap();
        let d = read(&hist, T0);
        assert_eq!(d.skipped_lines, bad.len() + 1);
        let t = today(&d);
        assert_eq!(t.wan, [3, 4]);
        assert_eq!(t.devices.len(), 1);
        assert_eq!(t.devices[&ip("192.0.2.10")].t, [2, 1]);
        assert_eq!(t.other, [9, 9]);
    }

    #[test]
    fn deep_nesting_does_not_overflow_the_stack() {
        let (_d, hist) = hist();
        let open = "[".repeat(100_000);
        let close = "]".repeat(100_000);
        // In a field that is not read: skipped over without recursion, the line counts.
        let ignored = format!(r#"{{"wan":{{"in":1,"out":1}},"devices":[],"apps":{open}{close}}}"#);
        // Unclosed, and where a device is expected: the line is skipped.
        let unclosed = format!(r#"{{"wan":{{"in":1,"out":1}},"devices":[],"apps":{open}}}"#);
        let typed = format!(r#"{{"wan":{{"in":1,"out":1}},"devices":{open}{close}}}"#);
        std::fs::write(file(&hist, 0), [ignored, unclosed, typed].join("\n")).unwrap();
        let d = read(&hist, T0);
        assert_eq!(d.skipped_lines, 2);
        assert_eq!(today(&d).wan, [1, 1]);
    }

    #[test]
    fn an_oversized_file_is_skipped_unread() {
        let (_d, hist) = hist();
        let good = format!("{}\n", line([1, 1], &[]));
        let mut text = String::new();
        while (text.len() as u64) <= MAX_FILE_BYTES {
            text.push_str(&good);
        }
        std::fs::write(file(&hist, 0), &text).unwrap();
        std::fs::write(file(&hist, 1), &good).unwrap();
        let d = read(&hist, T0);
        assert_eq!((d.files, d.skipped_files), (1, 1));
        assert!(d.days.iter().all(|x| x.day != d.today));
    }

    #[test]
    fn a_directory_in_place_of_a_file_is_skipped() {
        let (_d, hist) = hist();
        std::fs::create_dir(file(&hist, 0)).unwrap();
        let d = read(&hist, T0);
        assert_eq!((d.files, d.skipped_files), (0, 1));
        assert!(d.days.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_in_place_of_a_file_is_not_followed() {
        let (dir, hist) = hist();
        let target = dir.path().join("elsewhere.jsonl");
        std::fs::write(&target, format!("{}\n", line([7, 7], &[]))).unwrap();
        std::os::unix::fs::symlink(&target, file(&hist, 0)).unwrap();
        // A dangling link too.
        std::os::unix::fs::symlink(dir.path().join("none"), file(&hist, 1)).unwrap();
        let d = read(&hist, T0);
        assert_eq!((d.files, d.skipped_files), (0, 2));
        assert!(d.days.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_in_place_of_the_directory_is_not_followed() {
        let (dir, hist) = hist();
        std::fs::write(file(&hist, 0), format!("{}\n", line([7, 7], &[]))).unwrap();
        let link = dir.path().join("linked");
        std::os::unix::fs::symlink(&hist, &link).unwrap();
        let d = read(&link, T0);
        assert!(d.dir_refused);
        assert_eq!(d.files, 0);
        assert!(read(&hist, T0).files == 1);
    }

    #[test]
    fn a_missing_directory_reads_as_empty() {
        let dir = tempfile::tempdir().unwrap();
        let d = read(&dir.path().join("none"), T0);
        assert_eq!((d.files, d.skipped_files, d.skipped_lines), (0, 0, 0));
        assert!(!d.dir_refused);
        // A clock near the epoch has fewer than 30 days before it.
        assert!(read(&dir.path().join("none"), 5 * DAY).days.is_empty());
    }

    #[test]
    fn bounds_hold_with_many_days_devices_and_long_names() {
        let (_d, hist) = hist();
        let long = "n".repeat(1000);
        for back in 0..35u64 {
            let mut text = String::new();
            for l in 0..3u64 {
                let addrs: Vec<String> = (0..70u64)
                    .map(|i| format!("2001:db8::{:x}", back * 1000 + l * 100 + i + 1))
                    .collect();
                let devs: Vec<(&str, Option<&str>, u64, u64)> = addrs
                    .iter()
                    .map(|a| (a.as_str(), Some(long.as_str()), 1, 1))
                    .collect();
                text.push_str(&line([1, 1], &devs));
                text.push('\n');
            }
            std::fs::write(file(&hist, back), text).unwrap();
        }
        let d = read(&hist, T0);
        assert_eq!(d.days.len(), DAYS as usize);
        assert!(d.days.len() <= MAX_CACHED_DAYS);
        assert!(d.days.iter().all(|x| x.devices.len() == MAX_DEVICES));
        assert!(d.days.iter().flat_map(|x| x.devices.values()).all(|v| v
            .name
            .as_ref()
            .unwrap()
            .len()
            == MAX_NAME));
        assert!(d.within_bounds());
    }

    #[test]
    fn lines_beyond_the_cap_are_skipped_and_counted() {
        let (_d, hist) = hist();
        let good = format!("{}\n", line([1, 1], &[]));
        std::fs::write(file(&hist, 0), good.repeat(MAX_LINES + 20)).unwrap();
        let d = read(&hist, T0);
        assert_eq!(d.skipped_lines, 20);
        assert_eq!(today(&d).wan, [MAX_LINES as u64; 2]);
    }

    #[test]
    fn devices_beyond_the_line_cap_are_dropped() {
        let (_d, hist) = hist();
        let addrs: Vec<String> = (0..300).map(|i| format!("2001:db8::{:x}", i + 1)).collect();
        let devs: Vec<(&str, Option<&str>, u64, u64)> =
            addrs.iter().map(|a| (a.as_str(), None, 1, 1)).collect();
        std::fs::write(file(&hist, 0), line([1, 1], &devs)).unwrap();
        let d = read(&hist, T0);
        assert_eq!(d.skipped_lines, 0);
        assert_eq!(today(&d).devices.len(), MAX_DEVICES);
        assert!(d.within_bounds());
    }

    #[test]
    fn the_cache_reads_once_an_hour() {
        let (_d, hist) = hist();
        std::fs::write(file(&hist, 0), format!("{}\n", line([1, 1], &[]))).unwrap();
        let mut c = Cache::default();
        assert_eq!(c.get(&hist, T0 + 5).wan_today(), [1, 1]);
        std::fs::write(file(&hist, 0), format!("{}\n", line([9, 9], &[]))).unwrap();
        assert_eq!(c.get(&hist, T0 + HOUR - 1).wan_today(), [1, 1]);
        assert_eq!(c.reads(), 1);
        assert_eq!(c.get(&hist, T0 + HOUR).wan_today(), [9, 9]);
        assert_eq!(c.reads(), 2);
        // A clock that steps back reads again too.
        c.get(&hist, T0);
        assert_eq!(c.reads(), 3);
    }

    impl Daily {
        fn wan_today(&self) -> [u64; 2] {
            today(self).wan
        }
    }
}
