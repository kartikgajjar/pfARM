//! Hourly sums of the last 30 days, read back from the hourly history files
//! (`<state_dir>/history/YYYY-MM-DD.jsonl`, written by `HistoryFile`).
//!
//! The files are the console's own, but they are read as untrusted input:
//! - only the 31 names `YYYY-MM-DD.jsonl` of the last 31 UTC days (30 shown, one more for a display
//!   zone ahead of UTC) are built and opened; the
//!   directory is never listed;
//! - a file is opened only when its metadata, taken without following a symbolic link, says it
//!   is a regular file of at most `MAX_FILE_BYTES`; on Unix the opened file must be the same
//!   one (device and inode), and no more than the cap is ever read;
//! - each line is parsed into small typed structs; a line that is not valid JSON or lacks
//!   `hour`, `wan` {in, out} or `devices` [{ip, down, up}] is skipped and counted, as are lines
//!   beyond `MAX_LINES` a file; at most `MAX_LINE_DEVICES` devices are taken from a line;
//! - the `hour` of a line is parsed strictly as `YYYY-MM-DDTHH:00Z` and must lie in the UTC day
//!   the file is named for; a line whose hour is missing, malformed or elsewhere is skipped and
//!   counted;
//! - numbers that do not fit in a u64 make the line invalid; sums saturate.
//!
//! The result is kept in memory with the hour it was read in (`Cache`), one `Hour` per hour that
//! has at least one valid line (two lines of one hour are added). A missing hour is missing,
//! not zero: `Daily::hour` gives `None` for it.
//!
//! Worst case in memory (`WORST_CASE_BYTES`, about 2.3 MB): at most `MAX_CACHED_HOURS` = 31
//! days x 24 hours = 744 hours, each with at most `MAX_DEVICES` = 64 devices of 40 bytes
//! (devices beyond that in one hour are left out) and a 64-byte header, plus at most
//! `MAX_NAMES` = 1024 device names of at most `MAX_NAME` characters, kept once per read and not
//! per hour. Nothing here writes or deletes.

use std::collections::{BTreeMap, HashMap};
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
const _: () = assert!(DAYS > 0 && (DAYS as usize) < MAX_CACHED_DAYS);
/// Hours kept in the cache at most.
pub const MAX_CACHED_HOURS: usize = MAX_CACHED_DAYS * 24;
/// A history file larger than this is skipped (a full day is a few hundred kB).
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Lines taken from one file (one per hour is written); the rest are skipped.
pub const MAX_LINES: usize = 96;
/// Devices taken from one line (`hour_record` writes at most `MAX_DEVICES` and "other").
pub const MAX_LINE_DEVICES: usize = MAX_DEVICES + 1;
/// Characters kept of a device name.
pub const MAX_NAME: usize = 64;
/// Device names kept at most in one read (one per address, the last the files gave).
pub const MAX_NAMES: usize = 1024;
/// The most memory one read holds (bytes, as the sizes of the parts: no allocator overhead).
pub const WORST_CASE_BYTES: usize = MAX_CACHED_HOURS
    * (std::mem::size_of::<Hour>() + MAX_DEVICES * std::mem::size_of::<(IpAddr, [u64; 2])>())
    + MAX_NAMES * (MAX_NAME * 4 + std::mem::size_of::<(IpAddr, String)>());
const _: () = assert!(WORST_CASE_BYTES < 3 * 1024 * 1024);

/// One UTC hour that had at least one valid line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hour {
    /// Hours since the epoch (UTC).
    pub hour: u64,
    /// [in, out].
    pub wan: [u64; 2],
    /// [down, up] per device, at most `MAX_DEVICES`.
    pub devices: Vec<(IpAddr, [u64; 2])>,
    /// Devices the console counted together as "other" (not in `devices`).
    pub other: [u64; 2],
}

impl Hour {
    /// The [down, up] of one device in this hour (zero when it moved nothing in it).
    pub fn device(&self, ip: &IpAddr) -> [u64; 2] {
        self.devices
            .iter()
            .find(|(a, _)| a == ip)
            .map_or([0, 0], |(_, t)| *t)
    }
}

/// What one read of the directory found.
#[derive(Debug, Clone, Default)]
pub struct Daily {
    /// The hour (epoch hours) of the read.
    pub hour: u64,
    /// Time of the read (seconds).
    pub read_at: u64,
    /// Today (days since the epoch) at the read (read by the bound checks of the tests).
    #[allow(dead_code)]
    pub today: i64,
    /// Hours with a valid line, oldest first, each hour once.
    pub hours: Vec<Hour>,
    /// The last name the files gave to an address.
    pub names: HashMap<IpAddr, String>,
    /// Files read.
    pub files: usize,
    /// Files present but not read: not a regular file, or too large.
    pub skipped_files: usize,
    /// Lines skipped: not valid JSON, fields (hour included) missing, malformed or of the wrong
    /// type, an hour outside the file's day, or beyond `MAX_LINES`.
    pub skipped_lines: usize,
    /// The history directory is not a directory (a symbolic link, say), so it was not read.
    pub dir_refused: bool,
}

impl Daily {
    /// The line sums of an epoch hour, or `None` when the files have none for it.
    pub fn hour(&self, hour: u64) -> Option<&Hour> {
        self.hours
            .binary_search_by_key(&hour, |h| h.hour)
            .ok()
            .map(|i| &self.hours[i])
    }

    /// True when every bound holds (tests check it after hostile input).
    #[cfg(test)]
    pub fn within_bounds(&self) -> bool {
        let first = (self.today - DAYS) * 24;
        let last = (self.today + 1) * 24;
        self.hours.len() <= MAX_CACHED_HOURS
            && self.hours.windows(2).all(|w| w[0].hour < w[1].hour)
            && self
                .hours
                .iter()
                .all(|h| (first..last).contains(&(h.hour as i64)) && h.devices.len() <= MAX_DEVICES)
            && self.names.len() <= MAX_NAMES
            && self.names.values().all(|n| n.chars().count() <= MAX_NAME)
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

    /// The hourly sums for `now`: from memory when they were read in the same hour, else read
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
    #[serde(default)]
    hour: Option<String>,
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

/// Epoch hours of `YYYY-MM-DDTHH:00Z`, parsed strictly: exactly 17 ASCII characters, a real
/// calendar date, hour 00 to 23, minutes 00. Nothing else (no offset, seconds, space or sign).
pub fn parse_hour(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() != 17 {
        return None;
    }
    let shape = b.iter().enumerate().all(|(i, c)| match i {
        4 | 7 => *c == b'-',
        10 => *c == b'T',
        13 => *c == b':',
        16 => *c == b'Z',
        _ => c.is_ascii_digit(),
    });
    if !shape || &s[14..16] != "00" {
        return None;
    }
    let num = |a: usize, z: usize| s[a..z].parse::<u32>().ok();
    let (y, m, d, h) = (num(0, 4)?, num(5, 7)?, num(8, 10)?, num(11, 13)?);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) || h > 23 {
        return None;
    }
    let days = history::days_from_civil(i64::from(y), m, d);
    let days = u64::try_from(days).ok()?;
    // A date that does not exist (31 February) comes back as another one.
    if history::date_of(days * DAY) != s[..10] {
        return None;
    }
    Some(days * 24 + u64::from(h))
}

fn add_line(
    hours: &mut BTreeMap<u64, Hour>,
    names: &mut HashMap<IpAddr, String>,
    hour: u64,
    line: Line,
) {
    let out = hours.entry(hour).or_insert_with(|| Hour {
        hour,
        ..Hour::default()
    });
    out.wan = add(out.wan, [line.wan.down, line.wan.out]);
    for d in line.devices.0 {
        if d.ip == OTHER {
            out.other = add(out.other, [d.down, d.up]);
            continue;
        }
        let Ok(ip) = d.ip.parse::<IpAddr>() else {
            continue;
        };
        match out.devices.iter().position(|(a, _)| *a == ip) {
            Some(i) => out.devices[i].1 = add(out.devices[i].1, [d.down, d.up]),
            None if out.devices.len() < MAX_DEVICES => out.devices.push((ip, [d.down, d.up])),
            None => continue,
        }
        if let Some(n) = d.name.filter(|n| !n.is_empty()) {
            if names.len() < MAX_NAMES || names.contains_key(&ip) {
                names.insert(ip, n.chars().take(MAX_NAME).collect());
            }
        }
    }
}

/// The hours of one file's content (UTC day `day`), and the number of lines skipped.
fn parse_day(
    day: i64,
    bytes: &[u8],
    names: &mut HashMap<IpAddr, String>,
) -> (BTreeMap<u64, Hour>, usize) {
    let mut out = BTreeMap::new();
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
        let Ok(l) = serde_json::from_slice::<Line>(line) else {
            skipped += 1;
            continue;
        };
        match l.hour.as_deref().and_then(parse_hour) {
            Some(h) if i64::try_from(h / 24).is_ok_and(|d| d == day) => {
                add_line(&mut out, names, h, l);
            }
            _ => skipped += 1,
        }
    }
    for h in out.values_mut() {
        h.devices.shrink_to_fit();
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

/// Reads the files of the `DAYS` + 1 last UTC days (today included) from `dir` (blocking): one day
/// more than is shown, so a display zone ahead of UTC finds the hours at the start of its first day.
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
    for day in (today - DAYS)..=today {
        let Ok(d) = u64::try_from(day) else {
            continue;
        };
        let path = dir.join(format!("{}.jsonl", history::date_of(d * DAY)));
        match open(&path) {
            Opened::Missing => {}
            Opened::Skipped => out.skipped_files += 1,
            Opened::Read(bytes) => {
                out.files += 1;
                let (hours, skipped) = parse_day(day, &bytes, &mut out.names);
                out.skipped_lines += skipped;
                out.hours.extend(hours.into_values());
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
    /// An hour inside the day of `T0`.
    const H: &str = "2026-12-11T09:00Z";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    type Dev<'a> = (&'a str, Option<&'a str>, u64, u64);

    fn line_h(hour: &str, wan: [u64; 2], devices: &[Dev]) -> String {
        let devices: Vec<serde_json::Value> = devices
            .iter()
            .map(|(ip, name, down, up)| {
                serde_json::json!({"ip": ip, "name": name, "down": down, "up": up})
            })
            .collect();
        serde_json::json!({
            "hour": hour,
            "wan": {"in": wan[0], "out": wan[1]},
            "lan": {"in": 0, "out": 0},
            "devices": devices,
            "apps": [],
            "categories": [],
        })
        .to_string()
    }

    /// A line of the day of `T0`, at 09:00.
    fn line(wan: [u64; 2], devices: &[Dev]) -> String {
        line_h(H, wan, devices)
    }

    /// A line of the day `back` days before `T0`, at hour `h`.
    fn line_back(back: u64, h: u64, wan: [u64; 2], devices: &[Dev]) -> String {
        let hour = format!("{}T{h:02}:00Z", date_of(T0 - back * DAY));
        line_h(&hour, wan, devices)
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

    /// `hour` (epoch hours) of 09:00 on the day `back` days before T0.
    fn nine(back: u64) -> u64 {
        (T0 / DAY - back) * 24 + 9
    }

    fn wan_of_day(d: &Daily, day: i64) -> [u64; 2] {
        d.hours
            .iter()
            .filter(|h| h.hour / 24 == day as u64)
            .fold([0, 0], |a, h| add(a, h.wan))
    }

    fn put(hist: &Path, back: u64, text: &str) {
        std::fs::write(file(hist, back), text).unwrap();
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
        put(&hist, 0, &text);
        let d = read(&hist, T0);
        assert_eq!((d.files, d.skipped_files, d.skipped_lines), (1, 0, 0));
        assert_eq!(d.hours.len(), 1);
        let h = d.hour(start / HOUR).unwrap();
        assert_eq!(h.wan, [10_000, 1400]);
        assert_eq!(h.devices, vec![(ip("192.0.2.10"), [1800, 200])]);
        assert_eq!(d.names[&ip("192.0.2.10")], "host-a");
        assert!(d.hour(start / HOUR - 1).is_none());
        assert!(d.within_bounds());
    }

    #[test]
    fn only_the_last_30_days_by_exact_name_are_opened() {
        let (_d, hist) = hist();
        for back in [0, 30, 31, 40] {
            put(
                &hist,
                back,
                &format!("{}\n", line_back(back, 9, [1, 1], &[])),
            );
        }
        let good = format!("{}\n", line([1, 1], &[]));
        for name in ["notes.jsonl", "2026-12-11.jsonl.bak", "2026-12-11.json"] {
            std::fs::write(hist.join(name), &good).unwrap();
        }
        let d = read(&hist, T0);
        assert_eq!(d.files, 2);
        let hours: Vec<u64> = d.hours.iter().map(|x| x.hour).collect();
        assert_eq!(hours, vec![nine(30), nine(0)]);
        assert_eq!(d.skipped_files, 0);
    }

    #[test]
    fn a_truncated_last_line_is_skipped() {
        let (_d, hist) = hist();
        let good = line([10, 1], &[("192.0.2.10", None, 5, 5)]);
        let cut = &good[..good.len() / 2];
        put(&hist, 0, &format!("{good}\n{good}\n{cut}"));
        let d = read(&hist, T0);
        assert_eq!(d.skipped_lines, 1);
        assert_eq!(d.hours.len(), 1);
        assert_eq!(d.hours[0].wan, [20, 2]);
        assert_eq!(d.hours[0].devices, vec![(ip("192.0.2.10"), [10, 10])]);
    }

    #[test]
    fn huge_numbers_are_skipped_or_saturate() {
        let (_d, hist) = hist();
        let max = line([u64::MAX, 1], &[("192.0.2.10", None, u64::MAX, 0)]);
        let text = [
            max.clone(),
            max,
            // Beyond u64, negative and fractional numbers are not byte counts.
            format!(r#"{{"hour":"{H}","wan":{{"in":99999999999999999999999,"out":0}},"devices":[]}}"#),
            format!(r#"{{"hour":"{H}","wan":{{"in":-1,"out":0}},"devices":[]}}"#),
            format!(r#"{{"hour":"{H}","wan":{{"in":1e30,"out":0}},"devices":[]}}"#),
            format!(
                r#"{{"hour":"{H}","wan":{{"in":0,"out":0}},"devices":[{{"ip":"192.0.2.10","down":1e400,"up":0}}]}}"#
            ),
        ]
        .join("\n");
        put(&hist, 0, &text);
        let d = read(&hist, T0);
        assert_eq!(d.skipped_lines, 4);
        assert_eq!(d.hours[0].wan, [u64::MAX, 2]);
        assert_eq!(d.hours[0].devices, vec![(ip("192.0.2.10"), [u64::MAX, 0])]);
    }

    #[test]
    fn two_lines_of_one_hour_are_added_with_saturation() {
        let (_d, hist) = hist();
        let a = line(
            [5, 6],
            &[("192.0.2.10", Some("old"), 1, 2), ("other", None, 3, 4)],
        );
        let b = line(
            [7, 8],
            &[("192.0.2.10", Some("new"), 10, 20), ("other", None, 30, 40)],
        );
        let big = line([u64::MAX, u64::MAX], &[("192.0.2.10", None, u64::MAX, 1)]);
        put(&hist, 0, &format!("{a}\n{b}\n"));
        let d = read(&hist, T0);
        assert_eq!((d.hours.len(), d.skipped_lines), (1, 0));
        let h = &d.hours[0];
        assert_eq!(h.hour, nine(0));
        assert_eq!(h.wan, [12, 14]);
        assert_eq!(h.devices, vec![(ip("192.0.2.10"), [11, 22])]);
        assert_eq!(h.other, [33, 44]);
        // The last name wins, kept once for the read.
        assert_eq!(d.names[&ip("192.0.2.10")], "new");
        put(&hist, 0, &format!("{a}\n{b}\n{big}\n"));
        let d = read(&hist, T0);
        assert_eq!(d.hours[0].wan, [u64::MAX, u64::MAX]);
        assert_eq!(d.hours[0].devices[0].1, [u64::MAX, 23]);
    }

    #[test]
    fn different_hours_are_kept_apart_and_sorted() {
        let (_d, hist) = hist();
        let text = [
            line_back(0, 9, [3, 3], &[]),
            line_back(0, 2, [1, 1], &[]),
            line_back(0, 23, [4, 4], &[]),
            line_back(0, 0, [2, 2], &[]),
        ]
        .join("\n");
        put(&hist, 0, &text);
        put(&hist, 1, &line_back(1, 23, [9, 9], &[]));
        let d = read(&hist, T0);
        let got: Vec<(u64, [u64; 2])> = d.hours.iter().map(|h| (h.hour, h.wan)).collect();
        let day = T0 / DAY * 24;
        assert_eq!(
            got,
            vec![
                (day - 1, [9, 9]),
                (day, [2, 2]),
                (day + 2, [1, 1]),
                (day + 9, [3, 3]),
                (day + 23, [4, 4]),
            ]
        );
        assert_eq!(d.hour(day + 2).unwrap().wan, [1, 1]);
        assert!(d.hour(day + 3).is_none());
        assert!(d.within_bounds());
    }

    #[test]
    fn a_line_without_a_good_hour_is_skipped_and_counted() {
        let (_d, hist) = hist();
        let wan = r#""wan":{"in":1,"out":1},"devices":[]"#;
        let prev = format!("{}T23:00Z", date_of(T0 - DAY));
        let next = format!("{}T00:00Z", date_of(T0 + DAY));
        let bad_hours = [
            // Outside the file's day.
            prev.as_str(),
            next.as_str(),
            "2026-12-10T09:00Z",
            "2026-11-11T09:00Z",
            "2025-12-11T09:00Z",
            // Malformed.
            "",
            "2026-12-11",
            "2026-12-11T09:00",
            "2026-12-11T09:00:00Z",
            "2026-12-11T09:30Z",
            "2026-12-11T24:00Z",
            "2026-12-11T9:00Z",
            "2026-12-11 09:00Z",
            "2026-12-11t09:00z",
            "2026-12-11T09:00+01:00",
            "2026-13-11T09:00Z",
            "2026-00-11T09:00Z",
            "2026-02-31T09:00Z",
            "+026-12-11T09:00Z",
            " 026-12-11T09:00Z",
            "2026-12-11T09:00Z ",
            "２０２６-12-11T09:00Z",
        ];
        let mut lines: Vec<String> = bad_hours
            .iter()
            .map(|h| {
                serde_json::json!({"hour": h, "wan": {"in": 1, "out": 1}, "devices": []})
                    .to_string()
            })
            .collect();
        // No hour, a null hour, a number, a list.
        lines.push(format!("{{{wan}}}"));
        lines.push(format!(r#"{{"hour":null,{wan}}}"#));
        lines.push(format!(r#"{{"hour":900,{wan}}}"#));
        lines.push(format!(r#"{{"hour":["{H}"],{wan}}}"#));
        let total = lines.len();
        lines.push(line([5, 5], &[]));
        put(&hist, 0, &lines.join("\n"));
        let d = read(&hist, T0);
        assert_eq!(d.skipped_lines, total);
        assert_eq!(d.hours.len(), 1);
        assert_eq!(d.hours[0].wan, [5, 5]);
        assert_eq!(wan_of_day(&d, d.today), [5, 5]);
        assert!(d.within_bounds());
    }

    #[test]
    fn a_line_of_another_day_is_skipped_even_when_that_day_has_a_file() {
        let (_d, hist) = hist();
        // Yesterday's hour in today's file, and today's hour in yesterday's.
        put(&hist, 0, &format!("{}\n", line_back(1, 9, [1, 1], &[])));
        put(&hist, 1, &format!("{}\n", line_back(0, 9, [2, 2], &[])));
        let d = read(&hist, T0);
        assert_eq!((d.files, d.skipped_lines, d.hours.len()), (2, 2, 0));
    }

    #[test]
    fn parse_hour_is_strict() {
        assert_eq!(parse_hour("1970-01-01T00:00Z"), Some(0));
        assert_eq!(parse_hour("1970-01-02T05:00Z"), Some(29));
        assert_eq!(parse_hour("2024-02-29T23:00Z"), Some(19_782 * 24 + 23));
        assert_eq!(parse_hour("2026-12-11T09:00Z"), Some(nine(0)));
        assert_eq!(parse_hour("2025-02-29T09:00Z"), None);
        assert_eq!(parse_hour("1969-12-31T23:00Z"), None);
        assert_eq!(parse_hour("2026-12-11T09:00Z\n"), None);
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
        // Each object gets a good hour, so it is the other field that is wrong.
        let with_hour = |l: &str| match l.strip_prefix('{') {
            Some(rest) => format!("{{\"hour\":\"{H}\",{rest}"),
            None => l.to_string(),
        };
        let mut text = bad.map(with_hour).join("\n").into_bytes();
        text.extend_from_slice(b"\n\xff\xfe{\"wan\"\n");
        // Unknown fields are allowed; an unparseable address and "other" are left out.
        let ok = with_hour(
            r#"{"wan":{"in":3,"out":4},"devices":[{"ip":"not-an-ip","down":1,"up":1},{"ip":"other","down":9,"up":9},{"ip":"192.0.2.10","name":null,"down":2,"up":1,"x":[1]}],"extra":{"a":[1,2]}}"#,
        );
        text.extend_from_slice(format!("\n{ok}\n\n   \n").as_bytes());
        std::fs::write(file(&hist, 0), text).unwrap();
        let d = read(&hist, T0);
        assert_eq!(d.skipped_lines, bad.len() + 1);
        let h = &d.hours[0];
        assert_eq!(h.wan, [3, 4]);
        assert_eq!(h.devices, vec![(ip("192.0.2.10"), [2, 1])]);
        assert_eq!(h.other, [9, 9]);
        assert!(d.names.is_empty());
    }

    #[test]
    fn deep_nesting_does_not_overflow_the_stack() {
        let (_d, hist) = hist();
        let open = "[".repeat(100_000);
        let close = "]".repeat(100_000);
        // In a field that is not read: skipped over without recursion, the line counts.
        let ignored = format!(
            r#"{{"hour":"{H}","wan":{{"in":1,"out":1}},"devices":[],"apps":{open}{close}}}"#
        );
        // Unclosed, and where a device is expected: the line is skipped.
        let unclosed =
            format!(r#"{{"hour":"{H}","wan":{{"in":1,"out":1}},"devices":[],"apps":{open}}}"#);
        let typed = format!(r#"{{"hour":"{H}","wan":{{"in":1,"out":1}},"devices":{open}{close}}}"#);
        put(&hist, 0, &[ignored, unclosed, typed].join("\n"));
        let d = read(&hist, T0);
        assert_eq!(d.skipped_lines, 2);
        assert_eq!(d.hours[0].wan, [1, 1]);
    }

    #[test]
    fn an_oversized_file_is_skipped_unread() {
        let (_d, hist) = hist();
        let good = format!("{}\n", line([1, 1], &[]));
        let mut text = String::new();
        while (text.len() as u64) <= MAX_FILE_BYTES {
            text.push_str(&good);
        }
        put(&hist, 0, &text);
        put(&hist, 1, &format!("{}\n", line_back(1, 9, [1, 1], &[])));
        let d = read(&hist, T0);
        assert_eq!((d.files, d.skipped_files), (1, 1));
        assert!(d.hours.iter().all(|x| x.hour / 24 != d.today as u64));
    }

    #[test]
    fn a_directory_in_place_of_a_file_is_skipped() {
        let (_d, hist) = hist();
        std::fs::create_dir(file(&hist, 0)).unwrap();
        let d = read(&hist, T0);
        assert_eq!((d.files, d.skipped_files), (0, 1));
        assert!(d.hours.is_empty());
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
        assert!(d.hours.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_in_place_of_the_directory_is_not_followed() {
        let (dir, hist) = hist();
        put(&hist, 0, &format!("{}\n", line([7, 7], &[])));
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
        assert!(read(&dir.path().join("none"), 5 * DAY).hours.is_empty());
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
                let devs: Vec<Dev> = addrs
                    .iter()
                    .map(|a| (a.as_str(), Some(long.as_str()), 1, 1))
                    .collect();
                // Three lines, three hours; each hour has 70 devices on its own line.
                text.push_str(&line_back(back, 8 + l, [1, 1], &devs));
                text.push('\n');
            }
            put(&hist, back, &text);
        }
        let d = read(&hist, T0);
        assert_eq!(d.hours.len(), (DAYS as usize + 1) * 3);
        assert!(d.hours.len() <= MAX_CACHED_HOURS);
        assert!(d.hours.iter().all(|x| x.devices.len() == MAX_DEVICES));
        // 30 x 3 x 64 distinct addresses: the names stop at the cap, each at most MAX_NAME.
        assert_eq!(d.names.len(), MAX_NAMES);
        assert!(d.names.values().all(|n| n.len() == MAX_NAME));
        assert!(d.within_bounds());
    }

    #[test]
    fn a_full_day_of_hours_with_the_most_devices_stays_within_the_memory_bound() {
        let (_d, hist) = hist();
        for back in 0..31u64 {
            let mut text = String::new();
            for h in 0..24u64 {
                let addrs: Vec<String> = (0..70u64)
                    .map(|i| format!("2001:db8::{:x}", back * 100_000 + h * 100 + i + 1))
                    .collect();
                let devs: Vec<Dev> = addrs.iter().map(|a| (a.as_str(), None, 1, 1)).collect();
                text.push_str(&line_back(back, h, [1, 1], &devs));
                text.push('\n');
            }
            put(&hist, back, &text);
        }
        let d = read(&hist, T0);
        assert_eq!(d.hours.len(), 31 * 24);
        assert!(d.within_bounds());
        let held: usize = d
            .hours
            .iter()
            .map(|h| {
                std::mem::size_of::<Hour>()
                    + h.devices.capacity() * std::mem::size_of::<(IpAddr, [u64; 2])>()
            })
            .sum();
        assert!(held <= WORST_CASE_BYTES, "{held} > {WORST_CASE_BYTES}");
    }

    #[test]
    fn lines_beyond_the_cap_are_skipped_and_counted() {
        let (_d, hist) = hist();
        let good = format!("{}\n", line([1, 1], &[]));
        put(&hist, 0, &good.repeat(MAX_LINES + 20));
        let d = read(&hist, T0);
        assert_eq!(d.skipped_lines, 20);
        assert_eq!(wan_of_day(&d, d.today), [MAX_LINES as u64; 2]);
    }

    #[test]
    fn devices_beyond_the_line_cap_are_dropped() {
        let (_d, hist) = hist();
        let addrs: Vec<String> = (0..300).map(|i| format!("2001:db8::{:x}", i + 1)).collect();
        let devs: Vec<Dev> = addrs.iter().map(|a| (a.as_str(), None, 1, 1)).collect();
        put(&hist, 0, &line([1, 1], &devs));
        let d = read(&hist, T0);
        assert_eq!(d.skipped_lines, 0);
        assert_eq!(d.hours[0].devices.len(), MAX_DEVICES);
        assert!(d.within_bounds());
    }

    #[test]
    fn the_cache_reads_once_an_hour() {
        let (_d, hist) = hist();
        put(&hist, 0, &format!("{}\n", line([1, 1], &[])));
        let mut c = Cache::default();
        assert_eq!(c.get(&hist, T0 + 5).hours[0].wan, [1, 1]);
        put(&hist, 0, &format!("{}\n", line([9, 9], &[])));
        assert_eq!(c.get(&hist, T0 + HOUR - 1).hours[0].wan, [1, 1]);
        assert_eq!(c.reads(), 1);
        assert_eq!(c.get(&hist, T0 + HOUR).hours[0].wan, [9, 9]);
        assert_eq!(c.reads(), 2);
        // A clock that steps back reads again too.
        c.get(&hist, T0);
        assert_eq!(c.reads(), 3);
    }
}
