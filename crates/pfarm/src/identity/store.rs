//! The identity files under `<state_dir>/identity/`: registry.json (+ .prev, .bad),
//! decisions.jsonl and identity.key. Nothing here logs an address or a key.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use super::keyed::Key;
use super::registry::{Decision, Registry, VERSION};

pub const REGISTRY: &str = "registry.json";
pub const PREV: &str = "registry.json.prev";
pub const BAD: &str = "registry.json.bad";
pub const TMP: &str = "registry.json.tmp";
pub const DECISIONS: &str = "decisions.jsonl";
pub const DECISIONS_TMP: &str = "decisions.jsonl.tmp";
pub const DECISIONS_BAD: &str = "decisions.jsonl.bad";
pub const KEY: &str = "identity.key";

/// A registry.json over this is refused without being read whole.
pub const MAX_FILE: u64 = 1024 * 1024;
/// Decisions kept in decisions.jsonl.
pub const MAX_DECISIONS: usize = 4096;
/// The longest decisions.jsonl that is read (4096 lines of at most about 700 bytes).
const MAX_DECISIONS_FILE: u64 = 8 * 1024 * 1024;
/// `trim_decisions` keeps the newest lines within this many bytes (half the read limit).
const KEEP_DECISIONS_BYTES: u64 = MAX_DECISIONS_FILE / 2;
/// The registry is written at most this often (seconds).
pub const SAVE_INTERVAL: u64 = 60;

/// How the registry came up; Health reads it later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadOutcome {
    /// No files: first start.
    Fresh,
    Loaded,
    /// registry.json was unusable (renamed .bad, or missing); registry.json.prev was used.
    RecoveredFromPrev,
    /// Neither file was usable: started empty.
    Reset,
}

impl LoadOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            LoadOutcome::Fresh => "new",
            LoadOutcome::Loaded => "loaded",
            LoadOutcome::RecoveredFromPrev => "recovered from the previous file",
            LoadOutcome::Reset => "reset, no usable file",
        }
    }
}

/// What `clear` did, counted like `history::Deleted`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Cleared {
    pub files: usize,
    pub failed: usize,
    /// The identity directory is a link or not a directory: nothing in it was looked at.
    pub dir_refused: bool,
}

fn not_found(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound
}

/// Creates the directory (mode 0700 on unix); a link or a file in its place is refused.
pub fn ensure_dir(dir: &Path) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() => return tighten_dir(dir, &m),
        Ok(_) => {
            return Err(format!(
                "identity: {} is not a directory (a link?)",
                dir.display()
            ))
        }
        Err(e) if not_found(&e) => {}
        Err(e) => return Err(format!("identity: cannot look at {}: {e}", dir.display())),
    }
    fs::create_dir_all(dir)
        .map_err(|e| format!("identity: cannot create {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("identity: cannot set mode of {}: {e}", dir.display()))?;
    }
    Ok(())
}

/// An existing directory is brought to mode 0700 (unix).
fn tighten_dir(dir: &Path, meta: &fs::Metadata) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o777 != 0o700 {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("identity: cannot set mode of {}: {e}", dir.display()))?;
        }
    }
    #[cfg(not(unix))]
    let _ = (dir, meta);
    Ok(())
}

fn create_opts() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o
}

/// Removes a stale file of that name, then creates it new, writes and syncs it.
fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if not_found(&e) => {}
        Err(e) => return Err(e),
    }
    let mut f = create_opts().open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// A failed directory sync only puts the rename across a power cut at risk: reported, not returned.
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Err(e) = File::open(dir).and_then(|d| d.sync_all()) {
        eprintln!("pfarm: identity files written; syncing the directory failed: {e}");
    }
    #[cfg(not(unix))]
    let _ = dir;
}

enum Raw {
    Missing,
    Bad,
    Data(Vec<u8>),
}

/// Opens for reading without following a link in the last path part (F3, unix).
fn open_read(path: &Path) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW);
    }
    o.open(path)
}

/// A regular file of at most `max` bytes, read without going past `max`.
fn read_limited(path: &Path, max: u64) -> Raw {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if not_found(&e) => return Raw::Missing,
        Err(_) => return Raw::Bad,
    };
    if !meta.is_file() || meta.len() > max {
        return Raw::Bad;
    }
    let Ok(f) = open_read(path) else {
        return Raw::Bad;
    };
    let mut buf = Vec::new();
    if f.take(max + 1).read_to_end(&mut buf).is_err() || buf.len() as u64 > max {
        return Raw::Bad;
    }
    Raw::Data(buf)
}

/// The registry in `bytes`: version 1 only, then made safe (`Registry::sanitize`).
fn parse(bytes: &[u8]) -> Option<Registry> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    if value.get("v").and_then(serde_json::Value::as_u64) != Some(u64::from(VERSION)) {
        return None;
    }
    let mut r: Registry = serde_json::from_value(value).ok()?;
    r.sanitize();
    Some(r)
}

/// Renames the unusable registry.json to registry.json.bad (replacing an older one). When the
/// rename fails the file stays where it is (it is evidence, never deleted) and the error is
/// returned, and the caller reports it and goes on with registry.json.prev.
fn set_aside(dir: &Path) -> Result<(), String> {
    fs::rename(dir.join(REGISTRY), dir.join(BAD))
        .map_err(|e| format!("identity: cannot set {REGISTRY} aside as {BAD}: {e}"))
}

fn set_aside_or_say(dir: &Path) {
    if let Err(e) = set_aside(dir) {
        eprintln!("{e}");
    }
}

/// Loads registry.json; when it is missing-with-a-previous, corrupt, over 1 MiB or of another
/// version it is set aside as .bad and registry.json.prev is tried. No registry is returned for
/// `Fresh` and `Reset`; the caller starts a new one.
pub fn load(dir: &Path) -> (Option<Registry>, LoadOutcome) {
    // A link in place of the directory is never read through (F4).
    if matches!(fs::symlink_metadata(dir), Ok(m) if !m.is_dir()) {
        return (None, LoadOutcome::Reset);
    }
    let mut trouble = false;
    match read_limited(&dir.join(REGISTRY), MAX_FILE) {
        Raw::Data(b) => {
            if let Some(r) = parse(&b) {
                return (Some(r), LoadOutcome::Loaded);
            }
            trouble = true;
            set_aside_or_say(dir);
        }
        Raw::Bad => {
            trouble = true;
            set_aside_or_say(dir);
        }
        Raw::Missing => {}
    }
    match read_limited(&dir.join(PREV), MAX_FILE) {
        Raw::Data(b) => {
            if let Some(r) = parse(&b) {
                return (Some(r), LoadOutcome::RecoveredFromPrev);
            }
            (None, LoadOutcome::Reset)
        }
        Raw::Bad => (None, LoadOutcome::Reset),
        Raw::Missing if trouble => (None, LoadOutcome::Reset),
        Raw::Missing => (None, LoadOutcome::Fresh),
    }
}

/// Writes registry.json: a full tmp file (synced), the old file renamed to .prev, the tmp file
/// renamed into place, the directory synced. A failure leaves the previous registry.json whole
/// (the caller keeps the registry in memory and tries again at the next due save). The
/// decisions file is trimmed on the way (`trim_decisions`: 4096 lines and half the read limit).
pub fn save(dir: &Path, reg: &Registry) -> Result<(), String> {
    ensure_dir(dir)?;
    let json = serde_json::to_vec(reg).map_err(|e| format!("identity: cannot encode: {e}"))?;
    if json.len() as u64 > MAX_FILE {
        return Err("identity: the registry is too large to write".to_string());
    }
    let (main, prev, tmp) = (dir.join(REGISTRY), dir.join(PREV), dir.join(TMP));
    if let Err(e) = write_new(&tmp, &json) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("identity: cannot write {TMP}: {e}"));
    }
    let had = fs::symlink_metadata(&main).is_ok();
    if had {
        if let Err(e) = fs::rename(&main, &prev) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("identity: cannot keep {PREV}: {e}"));
        }
    }
    if let Err(e) = fs::rename(&tmp, &main) {
        if had {
            let _ = fs::rename(&prev, &main);
        }
        let _ = fs::remove_file(&tmp);
        return Err(format!("identity: cannot replace {REGISTRY}: {e}"));
    }
    sync_dir(dir);
    // The registry is safe on disk; a failed trim is tried again at the next save.
    let _ = trim_decisions(dir);
    Ok(())
}

/// Lets the registry be written at most once a minute. A failed save is not marked, so the next
/// call is due again at once.
#[derive(Debug, Default)]
pub struct SaveThrottle {
    last_ok: Option<u64>,
}

impl SaveThrottle {
    /// Due when never saved, 60 s after the last save, or when the clock stepped back.
    pub fn save_due(&self, now: u64) -> bool {
        match self.last_ok {
            None => true,
            Some(last) => now < last || now - last >= SAVE_INTERVAL,
        }
    }

    pub fn saved(&mut self, now: u64) {
        self.last_ok = Some(now);
    }

    /// Saves when due: Ok(true) written, Ok(false) not due, Err the failed save.
    pub fn save_if_due(&mut self, dir: &Path, reg: &Registry, now: u64) -> Result<bool, String> {
        if !self.save_due(now) {
            return Ok(false);
        }
        save(dir, reg)?;
        self.saved(now);
        Ok(true)
    }
}

/// True when the file is not empty and its last byte is not a newline (a torn line).
fn ends_torn(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let Ok(len) = f.metadata().map(|m| m.len()) else {
        return false;
    };
    if len == 0 || f.seek(SeekFrom::Start(len - 1)).is_err() {
        return false;
    }
    let mut b = [0u8; 1];
    f.read_exact(&mut b).is_ok() && b[0] != b'\n'
}

/// Appends one decision line (texts cut to their limits) with O_APPEND and syncs it. A torn last
/// line of an earlier run is ended first, so it cannot swallow this line.
pub fn append_decision(dir: &Path, d: &Decision) -> Result<(), String> {
    ensure_dir(dir)?;
    let path = dir.join(DECISIONS);
    match fs::symlink_metadata(&path) {
        Ok(m) if !m.is_file() => {
            return Err(format!("identity: {DECISIONS} is not a regular file"));
        }
        Ok(_) => {}
        Err(e) if not_found(&e) => {}
        Err(e) => return Err(format!("identity: cannot look at {DECISIONS}: {e}")),
    }
    let mut data = Vec::new();
    if ends_torn(&path) {
        data.push(b'\n');
    }
    let line =
        serde_json::to_vec(&d.cleaned()).map_err(|e| format!("identity: cannot encode: {e}"))?;
    data.extend_from_slice(&line);
    data.push(b'\n');
    let mut opts = OpenOptions::new();
    opts.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts
        .open(&path)
        .map_err(|e| format!("identity: cannot open {DECISIONS}: {e}"))?;
    // F5: a file made earlier with a wider mode is brought to 0600 when it is written.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if f.metadata()
            .is_ok_and(|m| m.permissions().mode() & 0o777 != 0o600)
        {
            f.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("identity: cannot set mode of {DECISIONS}: {e}"))?;
        }
    }
    f.write_all(&data)
        .and_then(|()| f.sync_data())
        .map_err(|e| format!("identity: cannot append to {DECISIONS}: {e}"))
}

fn decision_lines(bytes: &[u8]) -> Vec<(&[u8], Decision)> {
    bytes
        .split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .filter_map(|l| serde_json::from_slice::<Decision>(l).ok().map(|d| (l, d)))
        .collect()
}

/// The newest decisions (at most 4096); a torn or unreadable line is ignored.
pub fn load_decisions(dir: &Path) -> Vec<Decision> {
    let Raw::Data(bytes) = read_limited(&dir.join(DECISIONS), MAX_DECISIONS_FILE) else {
        return Vec::new();
    };
    let mut all: Vec<Decision> = decision_lines(&bytes).into_iter().map(|(_, d)| d).collect();
    let extra = all.len().saturating_sub(MAX_DECISIONS);
    all.drain(..extra);
    all
}

/// Sets `reverted_by` on decision `id` (through a tmp file and a rename, so the file is never
/// half written). Ok(false) when no line has that id.
pub fn mark_reverted(dir: &Path, id: u64, by: u64) -> Result<bool, String> {
    update_decision(dir, id, |d| {
        let open = d.reverted_by.is_none();
        if open {
            d.reverted_by = Some(by);
        }
        open
    })
}

/// Sets `failed` on decision `id`: the change was logged but the registry could not be saved.
/// Ok(false) when no line has that id.
pub fn mark_failed(dir: &Path, id: u64) -> Result<bool, String> {
    update_decision(dir, id, |d| {
        let open = !d.failed;
        d.failed = true;
        open
    })
}

/// The highest decision id in decisions.jsonl, 0 when there is none.
pub fn max_decision_id(dir: &Path) -> u64 {
    load_decisions(dir).iter().map(|d| d.id).max().unwrap_or(0)
}

/// Rewrites the lines of decision `id` that `change` accepts (it returns true after changing).
fn update_decision(
    dir: &Path,
    id: u64,
    change: impl Fn(&mut Decision) -> bool,
) -> Result<bool, String> {
    let path = dir.join(DECISIONS);
    let bytes = match read_limited(&path, MAX_DECISIONS_FILE) {
        Raw::Data(b) => b,
        Raw::Missing => return Ok(false),
        Raw::Bad => return Err(format!("identity: cannot read {DECISIONS}")),
    };
    let mut found = false;
    let mut out = Vec::new();
    for (line, mut d) in decision_lines(&bytes) {
        if d.id == id && change(&mut d) {
            found = true;
            out.extend_from_slice(
                &serde_json::to_vec(&d.cleaned())
                    .map_err(|e| format!("identity: cannot encode: {e}"))?,
            );
        } else {
            out.extend_from_slice(line);
        }
        out.push(b'\n');
    }
    if !found {
        return Ok(false);
    }
    let tmp = dir.join(DECISIONS_TMP);
    if let Err(e) = write_new(&tmp, &out) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("identity: cannot write {DECISIONS_TMP}: {e}"));
    }
    fs::rename(&tmp, &path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("identity: cannot replace {DECISIONS}: {e}")
    })?;
    sync_dir(dir);
    Ok(true)
}

/// Rewrites decisions.jsonl (through a tmp file and a rename) to its newest lines that fit both
/// 4096 lines and KEEP_DECISIONS_BYTES (half the read limit), when it holds more. It runs from
/// `save` only, after the registry is written: decisions appended between two saves (engine
/// decisions, admin actions) grow the file until the next save trims it. The collector's rate
/// cap keeps that growth far below MAX_DECISIONS_FILE; a file over the read limit is set aside.
pub fn trim_decisions(dir: &Path) -> Result<(), String> {
    let path = dir.join(DECISIONS);
    let bytes = match read_limited(&path, MAX_DECISIONS_FILE) {
        Raw::Data(b) => b,
        Raw::Missing => return Ok(()),
        Raw::Bad => return set_aside_oversize_decisions(dir, &path),
    };
    let lines = decision_lines(&bytes);
    if lines.len() <= MAX_DECISIONS && bytes.len() as u64 <= KEEP_DECISIONS_BYTES {
        return Ok(());
    }
    // H4: the newest lines that fit both the count and the byte budget, so the file stays far
    // below the read limit and is never set aside for its size in normal use.
    let mut kept = 0usize;
    let mut size = 0u64;
    for (l, _) in lines.iter().rev().take(MAX_DECISIONS) {
        size += l.len() as u64 + 1;
        if size > KEEP_DECISIONS_BYTES {
            break;
        }
        kept += 1;
    }
    let mut out = Vec::new();
    for (l, _) in &lines[lines.len() - kept..] {
        out.extend_from_slice(l);
        out.push(b'\n');
    }
    let tmp = dir.join(DECISIONS_TMP);
    if let Err(e) = write_new(&tmp, &out) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("identity: cannot write {DECISIONS_TMP}: {e}"));
    }
    fs::rename(&tmp, &path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("identity: cannot replace {DECISIONS}: {e}")
    })?;
    sync_dir(dir);
    Ok(())
}

/// F1: a decisions.jsonl over the read limit is set aside as decisions.jsonl.bad (replacing an
/// older one) so the file cannot grow without end; any other unreadable state is left alone.
fn set_aside_oversize_decisions(dir: &Path, path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() && m.len() > MAX_DECISIONS_FILE => {
            fs::rename(path, dir.join(DECISIONS_BAD))
                .map_err(|e| format!("identity: cannot set {DECISIONS} aside: {e}"))
        }
        _ => Ok(()),
    }
}

fn read_key(path: &Path) -> Result<Key, String> {
    let wrong =
        || format!("identity: {KEY} is not a 16-byte regular file; move it away to make a new key");
    // G8: on unix the file is opened without following a link, and every check runs on the open
    // file, so nothing can be swapped in between the check and the read.
    #[cfg(unix)]
    let mut f = {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    wrong()
                } else {
                    format!("identity: cannot read {KEY}: {e}")
                }
            })?;
        let m = f
            .metadata()
            .map_err(|e| format!("identity: cannot read {KEY}: {e}"))?;
        if !m.is_file() || m.len() != 16 {
            return Err(wrong());
        }
        // F5: a key that group or other can read is refused, never used and never changed.
        let mode = m.mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "identity: {KEY} has mode {mode:04o}, which lets group or other read it; \
                 set it to 0600 or move it away to make a new key"
            ));
        }
        // SAFETY: geteuid has no arguments and cannot fail.
        if m.uid() != unsafe { libc::geteuid() } {
            return Err(format!(
                "identity: {KEY} is not owned by the user running pfarm; \
                 move it away to make a new key"
            ));
        }
        f
    };
    #[cfg(not(unix))]
    let mut f = {
        let m =
            fs::symlink_metadata(path).map_err(|e| format!("identity: cannot read {KEY}: {e}"))?;
        if !m.is_file() || m.len() != 16 {
            return Err(wrong());
        }
        File::open(path).map_err(|e| format!("identity: cannot read {KEY}: {e}"))?
    };
    let mut b = [0u8; 16];
    f.read_exact(&mut b)
        .map_err(|e| format!("identity: cannot read {KEY}: {e}"))?;
    Ok(Key::from_bytes(b))
}

/// The per-install key for keyed hashes: 16 random bytes in identity.key (mode 0600), made once.
/// A file of the wrong length, or one that group or other can read (unix), is an error, never
/// replaced.
pub fn load_or_create_key(dir: &Path) -> Result<Key, String> {
    ensure_dir(dir)?;
    let path = dir.join(KEY);
    match fs::symlink_metadata(&path) {
        Ok(_) => return read_key(&path),
        Err(e) if not_found(&e) => {}
        Err(e) => return Err(format!("identity: cannot look at {KEY}: {e}")),
    }
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| "identity: no random source for the key".to_string())?;
    match create_opts().open(&path) {
        Ok(mut f) => {
            f.write_all(&b)
                .and_then(|()| f.sync_all())
                .map_err(|e| format!("identity: cannot write {KEY}: {e}"))?;
            sync_dir(dir);
            Ok(Key::from_bytes(b))
        }
        // Made by someone else in between: use theirs.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => read_key(&path),
        Err(e) => Err(format!("identity: cannot create {KEY}: {e}")),
    }
}

/// Deletes the registry files (registry.json, .prev, .bad, .tmp, decisions.jsonl and its tmp).
/// identity.key stays: it is not data. Only regular files are removed; a link is counted as
/// failed and left alone.
pub fn clear(dir: &Path) -> Cleared {
    let mut out = Cleared::default();
    match fs::symlink_metadata(dir) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => {
            out.dir_refused = true;
            return out;
        }
        Err(_) => return out,
    }
    for name in [
        REGISTRY,
        PREV,
        BAD,
        TMP,
        DECISIONS,
        DECISIONS_TMP,
        DECISIONS_BAD,
    ] {
        let path = dir.join(name);
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_file() => match fs::remove_file(&path) {
                Ok(()) => out.files += 1,
                Err(_) => out.failed += 1,
            },
            Ok(_) => out.failed += 1,
            Err(_) => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::mac::Mac;
    use crate::identity::registry::{Actor, Approval};

    fn doc(last: u8) -> Mac {
        Mac([0x00, 0x00, 0x5e, 0x00, 0x53, last])
    }

    fn reg(n: u8) -> Registry {
        let mut r = Registry::new();
        for i in 0..n {
            r.observe(doc(i), None, 1000 + u64::from(i));
        }
        r
    }

    fn dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    fn decision(id: u64) -> Decision {
        Decision {
            id,
            at: 1000 + id,
            actor: Actor::Engine,
            action: "link".to_string(),
            before: String::new(),
            after: format!("n{id}"),
            reverted_by: None,
            failed: false,
            undo: None,
        }
    }

    #[test]
    fn no_files_is_fresh_and_a_saved_registry_loads_back() {
        let t = dir();
        let d = t.path().join("identity");
        assert_eq!(load(&d).1, LoadOutcome::Fresh);
        let r = reg(3);
        save(&d, &r).unwrap();
        let text = fs::read_to_string(d.join(REGISTRY)).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["v"], 1);
        let (back, outcome) = load(&d);
        assert_eq!(outcome, LoadOutcome::Loaded);
        assert_eq!(back.unwrap(), r);
        assert!(!d.join(TMP).exists());
        assert!(
            !d.join(PREV).exists(),
            "no previous file after the first save"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&d), 0o700);
            assert_eq!(mode(&d.join(REGISTRY)), 0o600);
        }
    }

    #[test]
    fn the_previous_file_is_kept_on_the_next_save() {
        let t = dir();
        save(t.path(), &reg(1)).unwrap();
        save(t.path(), &reg(2)).unwrap();
        let prev: Registry =
            serde_json::from_slice(&fs::read(t.path().join(PREV)).unwrap()).unwrap();
        assert_eq!(prev.devices.len(), 1);
        assert_eq!(load(t.path()).0.unwrap().devices.len(), 2);
    }

    #[test]
    fn a_corrupt_file_is_set_aside_and_prev_is_used() {
        let t = dir();
        save(t.path(), &reg(1)).unwrap();
        save(t.path(), &reg(2)).unwrap();
        fs::write(t.path().join(REGISTRY), b"{ not json").unwrap();
        let (r, outcome) = load(t.path());
        assert_eq!(outcome, LoadOutcome::RecoveredFromPrev);
        assert_eq!(r.unwrap().devices.len(), 1);
        assert_eq!(fs::read(t.path().join(BAD)).unwrap(), b"{ not json");
        assert!(!t.path().join(REGISTRY).exists());
        // The next save goes on from the recovered state, and the aside file stays.
        save(t.path(), &reg(4)).unwrap();
        assert_eq!(load(t.path()).1, LoadOutcome::Loaded);
        assert!(t.path().join(BAD).exists());
    }

    #[test]
    fn an_unknown_version_is_set_aside_like_a_corrupt_file() {
        let t = dir();
        save(t.path(), &reg(1)).unwrap();
        save(t.path(), &reg(2)).unwrap();
        fs::write(t.path().join(REGISTRY), br#"{"v":2,"devices":[]}"#).unwrap();
        let (r, outcome) = load(t.path());
        assert_eq!(outcome, LoadOutcome::RecoveredFromPrev);
        assert_eq!(r.unwrap().devices.len(), 1);
        assert!(t.path().join(BAD).exists());
        // No "v" at all is no version 1 either.
        fs::write(t.path().join(REGISTRY), br#"{"devices":[]}"#).unwrap();
        assert_eq!(load(t.path()).1, LoadOutcome::RecoveredFromPrev);
    }

    #[test]
    fn both_files_bad_starts_empty_and_says_so() {
        let t = dir();
        fs::write(t.path().join(REGISTRY), b"garbage").unwrap();
        fs::write(t.path().join(PREV), br#"{"v":9}"#).unwrap();
        let (r, outcome) = load(t.path());
        assert!(r.is_none());
        assert_eq!(outcome, LoadOutcome::Reset);
        assert!(t.path().join(BAD).exists());
        // A bad main and no previous at all is a reset too, not a fresh start.
        let t = dir();
        fs::write(t.path().join(REGISTRY), b"garbage").unwrap();
        assert_eq!(load(t.path()).1, LoadOutcome::Reset);
    }

    #[test]
    fn a_missing_file_with_a_previous_one_recovers() {
        let t = dir();
        save(t.path(), &reg(1)).unwrap();
        fs::rename(t.path().join(REGISTRY), t.path().join(PREV)).unwrap();
        assert_eq!(load(t.path()).1, LoadOutcome::RecoveredFromPrev);
    }

    #[test]
    fn a_file_over_one_mebibyte_is_refused_unread() {
        let t = dir();
        let big = vec![b' '; MAX_FILE as usize + 1];
        fs::write(t.path().join(REGISTRY), &big).unwrap();
        let (r, outcome) = load(t.path());
        assert!(r.is_none());
        assert_eq!(outcome, LoadOutcome::Reset);
        assert_eq!(
            fs::metadata(t.path().join(BAD)).unwrap().len(),
            MAX_FILE + 1
        );
        // A file that is not a regular file is bad too.
        let t = dir();
        fs::create_dir(t.path().join(REGISTRY)).unwrap();
        assert_eq!(load(t.path()).1, LoadOutcome::Reset);
    }

    #[test]
    fn hostile_content_is_made_safe_on_load() {
        let t = dir();
        let mut r = reg(2);
        r.devices[0].label = Some("x".repeat(500));
        fs::write(t.path().join(REGISTRY), serde_json::to_vec(&r).unwrap()).unwrap();
        let back = load(t.path()).0.unwrap();
        assert_eq!(back.devices[0].label.as_ref().unwrap().len(), 64);
    }

    #[test]
    fn writes_are_throttled_to_one_a_minute() {
        let mut th = SaveThrottle::default();
        assert!(th.save_due(1000));
        th.saved(1000);
        assert!(!th.save_due(1000));
        assert!(!th.save_due(1059));
        assert!(th.save_due(1060));
        assert!(th.save_due(500), "the clock stepped back");
        let t = dir();
        let mut th = SaveThrottle::default();
        assert_eq!(th.save_if_due(t.path(), &reg(1), 5000), Ok(true));
        assert_eq!(th.save_if_due(t.path(), &reg(2), 5030), Ok(false));
        assert_eq!(load(t.path()).0.unwrap().devices.len(), 1);
        assert_eq!(th.save_if_due(t.path(), &reg(2), 5060), Ok(true));
        assert_eq!(load(t.path()).0.unwrap().devices.len(), 2);
    }

    #[test]
    fn a_failed_save_leaves_the_old_file_whole_and_is_tried_again() {
        let t = dir();
        let mut th = SaveThrottle::default();
        th.save_if_due(t.path(), &reg(1), 100).unwrap();
        let before = fs::read(t.path().join(REGISTRY)).unwrap();
        // The tmp name is taken by a directory: the write fails.
        fs::create_dir(t.path().join(TMP)).unwrap();
        let e = th.save_if_due(t.path(), &reg(2), 200).unwrap_err();
        assert!(e.contains("cannot write"), "{e}");
        assert_eq!(fs::read(t.path().join(REGISTRY)).unwrap(), before);
        assert!(th.save_due(201), "not marked: due again at once");
        fs::remove_dir(t.path().join(TMP)).unwrap();
        assert_eq!(th.save_if_due(t.path(), &reg(2), 201), Ok(true));
        assert_eq!(load(t.path()).0.unwrap().devices.len(), 2);
    }

    #[test]
    fn mark_reverted_sets_the_field_once_and_keeps_the_other_lines() {
        let t = dir();
        let d = t.path();
        assert_eq!(mark_reverted(d, 1, 9), Ok(false), "no file");
        append_decision(d, &decision(1)).unwrap();
        append_decision(d, &decision(2)).unwrap();
        assert_eq!(mark_reverted(d, 2, 7), Ok(true));
        assert_eq!(mark_reverted(d, 2, 8), Ok(false), "already marked");
        assert_eq!(mark_reverted(d, 5, 8), Ok(false), "no such id");
        let all = load_decisions(d);
        assert_eq!(all[0].reverted_by, None);
        assert_eq!(all[1].reverted_by, Some(7));
        assert!(!d.join(DECISIONS_TMP).exists());
    }

    #[cfg(unix)]
    #[test]
    fn an_existing_decisions_file_is_tightened_to_0600_when_written() {
        use std::os::unix::fs::PermissionsExt;
        let t = dir();
        let d = t.path();
        append_decision(d, &decision(1)).unwrap();
        fs::set_permissions(d.join(DECISIONS), fs::Permissions::from_mode(0o644)).unwrap();
        append_decision(d, &decision(2)).unwrap();
        let m = fs::metadata(d.join(DECISIONS))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(m & 0o777, 0o600);
    }

    #[test]
    fn decisions_are_appended_and_a_torn_last_line_is_ignored() {
        let t = dir();
        let d = t.path();
        append_decision(d, &decision(1)).unwrap();
        append_decision(d, &decision(2)).unwrap();
        let text = fs::read_to_string(d.join(DECISIONS)).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.ends_with('\n'));
        // A crash in the middle of a line.
        let mut f = OpenOptions::new()
            .append(true)
            .open(d.join(DECISIONS))
            .unwrap();
        f.write_all(br#"{"id":3,"at":1,"act"#).unwrap();
        drop(f);
        let ids: Vec<u64> = load_decisions(d).iter().map(|x| x.id).collect();
        assert_eq!(ids, vec![1, 2]);
        // The next append does not join the torn line.
        append_decision(d, &decision(4)).unwrap();
        let ids: Vec<u64> = load_decisions(d).iter().map(|x| x.id).collect();
        assert_eq!(ids, vec![1, 2, 4]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = fs::metadata(d.join(DECISIONS))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(m & 0o777, 0o600);
        }
    }

    #[test]
    fn decisions_are_cut_to_the_newest_4096_when_the_registry_is_saved() {
        let t = dir();
        let mut text = String::new();
        for id in 1..=4100u64 {
            text.push_str(&serde_json::to_string(&decision(id)).unwrap());
            text.push('\n');
        }
        fs::write(t.path().join(DECISIONS), text).unwrap();
        save(t.path(), &reg(1)).unwrap();
        let all = load_decisions(t.path());
        assert_eq!(all.len(), MAX_DECISIONS);
        assert_eq!(all[0].id, 5);
        assert_eq!(all.last().unwrap().id, 4100);
        let lines = fs::read_to_string(t.path().join(DECISIONS)).unwrap();
        assert_eq!(lines.lines().count(), MAX_DECISIONS);
        assert!(!t.path().join(DECISIONS_TMP).exists());
    }

    #[test]
    fn h4_decisions_are_trimmed_by_bytes_and_never_set_aside_for_size() {
        let t = dir();
        let mut text = String::new();
        for id in 1..=200u64 {
            let mut d = decision(id);
            d.before = "x".repeat(30_000);
            text.push_str(&serde_json::to_string(&d).unwrap());
            text.push('\n');
        }
        assert!((text.len() as u64) < MAX_DECISIONS_FILE, "still readable");
        assert!((text.len() as u64) > KEEP_DECISIONS_BYTES);
        fs::write(t.path().join(DECISIONS), &text).unwrap();
        trim_decisions(t.path()).unwrap();
        assert!(!t.path().join(DECISIONS_BAD).exists());
        let size = fs::metadata(t.path().join(DECISIONS)).unwrap().len();
        assert!(size <= KEEP_DECISIONS_BYTES, "{size}");
        let all = load_decisions(t.path());
        assert!(!all.is_empty() && all.len() < 200);
        assert_eq!(all.last().unwrap().id, 200, "the newest line is kept");
        let ids: Vec<u64> = all.iter().map(|d| d.id).collect();
        assert!(ids.windows(2).all(|w| w[1] == w[0] + 1), "newest, in a row");
        // A second trim has nothing to do.
        trim_decisions(t.path()).unwrap();
        assert_eq!(load_decisions(t.path()).len(), all.len());
    }

    #[test]
    fn the_key_is_made_once_and_a_wrong_file_is_an_error() {
        let t = dir();
        let d = t.path().join("identity");
        let _ = load_or_create_key(&d).unwrap();
        let bytes = fs::read(d.join(KEY)).unwrap();
        assert_eq!(bytes.len(), 16);
        let _ = load_or_create_key(&d).unwrap();
        assert_eq!(fs::read(d.join(KEY)).unwrap(), bytes, "not replaced");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let m = fs::metadata(d.join(KEY)).unwrap().permissions().mode();
            assert_eq!(m & 0o777, 0o600);
        }
        fs::write(d.join(KEY), b"short").unwrap();
        let e = load_or_create_key(&d).unwrap_err();
        assert!(e.contains(KEY), "{e}");
        assert_eq!(fs::read(d.join(KEY)).unwrap(), b"short", "not replaced");
        // The key is not in the registry file.
        let r = reg(2);
        save(&d, &r).unwrap();
        let reg_text = fs::read(d.join(REGISTRY)).unwrap();
        assert!(!reg_text.windows(5).any(|w| w == b"short"));
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_readable_by_group_or_other_is_refused_with_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let t = dir();
        let d = t.path().join("identity");
        load_or_create_key(&d).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&d.join(KEY)), 0o600, "created 0600");
        for bad in [0o640u32, 0o604, 0o644, 0o660] {
            fs::set_permissions(d.join(KEY), fs::Permissions::from_mode(bad)).unwrap();
            let e = load_or_create_key(&d).unwrap_err();
            assert!(e.contains(KEY), "{e}");
            assert!(e.contains(&format!("{bad:04o}")), "{e}");
            assert_eq!(mode(&d.join(KEY)), bad, "the file is left alone");
        }
        fs::set_permissions(d.join(KEY), fs::Permissions::from_mode(0o400)).unwrap();
        assert!(load_or_create_key(&d).is_ok(), "owner-only modes are fine");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_at_the_key_path_is_refused() {
        // G8: the key is opened with O_NOFOLLOW, so a link is never read, even to a good key.
        let t = dir();
        let d = t.path().join("identity");
        load_or_create_key(&d).unwrap();
        let real = t.path().join("real.key");
        fs::rename(d.join(KEY), &real).unwrap();
        std::os::unix::fs::symlink(&real, d.join(KEY)).unwrap();
        let e = load_or_create_key(&d).unwrap_err();
        assert!(e.contains(KEY), "{e}");
        assert!(fs::symlink_metadata(d.join(KEY)).unwrap().is_symlink());
    }

    #[test]
    fn clear_removes_the_registry_files_and_keeps_the_key() {
        let t = dir();
        let d = t.path();
        load_or_create_key(d).unwrap();
        save(d, &reg(1)).unwrap();
        save(d, &reg(2)).unwrap();
        append_decision(d, &decision(1)).unwrap();
        fs::write(d.join(BAD), b"x").unwrap();
        fs::write(d.join("other.txt"), b"x").unwrap();
        let c = clear(d);
        assert_eq!(
            c,
            Cleared {
                files: 4,
                failed: 0,
                dir_refused: false
            }
        );
        for name in [REGISTRY, PREV, BAD, DECISIONS] {
            assert!(!d.join(name).exists(), "{name}");
        }
        assert!(d.join(KEY).exists());
        assert!(d.join("other.txt").exists());
        assert_eq!(clear(d).files, 0);
        assert_eq!(clear(&d.join("missing")), Cleared::default());
        // A file where the directory should be is refused.
        let f = d.join("afile");
        fs::write(&f, b"x").unwrap();
        assert!(clear(&f).dir_refused);
    }

    #[cfg(unix)]
    #[test]
    fn clear_leaves_links_alone() {
        let t = dir();
        let d = t.path().join("identity");
        fs::create_dir(&d).unwrap();
        let outside = t.path().join("outside");
        fs::write(&outside, b"keep").unwrap();
        std::os::unix::fs::symlink(&outside, d.join(REGISTRY)).unwrap();
        let c = clear(&d);
        assert_eq!((c.files, c.failed), (0, 1));
        assert_eq!(fs::read(&outside).unwrap(), b"keep");
        // A linked directory is refused whole.
        let real = t.path().join("real");
        fs::create_dir(&real).unwrap();
        fs::write(real.join(REGISTRY), b"x").unwrap();
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(clear(&link).dir_refused);
        assert!(real.join(REGISTRY).exists());
        assert!(ensure_dir(&link).is_err());
    }

    #[test]
    fn approval_survives_a_round_trip() {
        let t = dir();
        let mut r = reg(2);
        r.devices[1].approval = Approval::Approved;
        r.add_rejected(r.devices[0].id, doc(0));
        save(t.path(), &r).unwrap();
        assert_eq!(load(t.path()).0.unwrap(), r);
    }

    #[test]
    fn an_oversize_decisions_file_is_set_aside_not_left_to_grow() {
        // F1.
        let t = dir();
        let big = vec![b'x'; MAX_DECISIONS_FILE as usize + 1];
        fs::write(t.path().join(DECISIONS), &big).unwrap();
        trim_decisions(t.path()).unwrap();
        assert!(!t.path().join(DECISIONS).exists());
        assert_eq!(
            fs::metadata(t.path().join(DECISIONS_BAD)).unwrap().len(),
            big.len() as u64
        );
        // A new decision starts a fresh file; a second oversize file replaces the .bad one.
        append_decision(t.path(), &decision(1)).unwrap();
        assert_eq!(load_decisions(t.path()).len(), 1);
        fs::write(t.path().join(DECISIONS), &big).unwrap();
        save(t.path(), &reg(1)).unwrap();
        assert!(!t.path().join(DECISIONS).exists());
        assert!(t.path().join(DECISIONS_BAD).exists());
        // clear removes it too.
        assert!(clear(t.path()).files >= 2);
        assert!(!t.path().join(DECISIONS_BAD).exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_identity_directory_is_reset_without_reading_through_it() {
        // F4.
        let t = dir();
        let real = t.path().join("real");
        save(&real, &reg(2)).unwrap();
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let (r, outcome) = load(&link);
        assert!(r.is_none());
        assert_eq!(outcome, LoadOutcome::Reset);
        assert!(
            real.join(REGISTRY).exists(),
            "nothing was renamed or removed"
        );
        assert_eq!(load(&real).1, LoadOutcome::Loaded);
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_set_aside_keeps_the_file_and_an_existing_directory_is_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let t = dir();
        // The .bad name is a non-empty directory, so the rename fails.
        fs::create_dir(t.path().join(BAD)).unwrap();
        fs::write(t.path().join(BAD).join("x"), b"x").unwrap();
        fs::write(t.path().join(REGISTRY), b"garbage").unwrap();
        assert!(set_aside(t.path()).is_err());
        let (r, outcome) = load(t.path());
        assert!(r.is_none());
        assert_eq!(outcome, LoadOutcome::Reset);
        assert_eq!(fs::read(t.path().join(REGISTRY)).unwrap(), b"garbage");
        // ensure_dir tightens an existing directory.
        let d = t.path().join("open");
        fs::create_dir(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_dir(&d).unwrap();
        assert_eq!(
            fs::metadata(&d).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn a_registry_written_by_r2_without_newer_fields_still_loads() {
        let t = dir();
        fs::write(
            t.path().join(REGISTRY),
            br#"{"v":1,"devices":[],"interfaces":[]}"#,
        )
        .unwrap();
        let (r, outcome) = load(t.path());
        assert_eq!(outcome, LoadOutcome::Loaded);
        let r = r.unwrap();
        assert_eq!(
            (r.refused_devices, r.history_dropped, r.next_decision_id),
            (0, 0, 1)
        );
    }
}
