//! Admin secret: Argon2id hashing, verification and the `pfarm passwd` command.

use std::io::Write;
use std::path::Path;

use argon2::password_hash::phc::PasswordHash;
use argon2::{Argon2, PasswordHasher, PasswordVerifier};

pub const MIN_LEN: usize = 12;

/// Checks a new secret typed twice. Pure, so it is tested without a terminal.
pub fn check_new(first: &str, second: &str) -> Result<(), String> {
    if first != second {
        return Err("the two entries do not match".into());
    }
    if first.chars().count() < MIN_LEN {
        return Err(format!("it must have at least {MIN_LEN} characters"));
    }
    Ok(())
}

/// Returns an Argon2id PHC string with a random salt.
pub fn hash(pw: &str) -> Result<String, String> {
    Argon2::default()
        .hash_password(pw.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| format!("hashing failed: {e}"))
}

pub fn verify(pw: &str, phc: &str) -> bool {
    Argon2::default()
        .verify_password(pw.as_bytes(), phc)
        .is_ok()
}

/// Opens `path` for `write_hash_file`: created when absent (mode 0600), never truncated here.
/// On unix the open does not follow a symbolic link at the last name (O_NOFOLLOW, so a link
/// fails with ELOOP) and does not wait on a FIFO (O_NONBLOCK); after it the open file must be
/// a regular file with one link (a hard link to another file is refused). Nothing is written
/// before these checks.
fn open_hash_file(path: &Path) -> Result<std::fs::File, String> {
    let err = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(err)?;
    let opened = file.metadata().map_err(err)?;
    if !opened.is_file() {
        return Err(format!(
            "cannot write {}: it is not a regular file (remove it first)",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened.nlink() != 1 {
            return Err(format!(
                "cannot write {}: it has {} names (hard links); remove it first",
                path.display(),
                opened.nlink()
            ));
        }
    }
    Ok(file)
}

/// Writes the hash (and nothing else) to `path`, mode 0600 on unix. `pfarm passwd` uses it:
/// an existing file is written in place, so its owner stays (root running `pfarm passwd` on
/// the `pfarm` user's file leaves it to `pfarm`). The file sits in a directory the console's
/// user may write, so a name that is not a regular file (a symbolic link, a FIFO) or a file
/// with another name too is refused (`open_hash_file`), and after the open the file is checked
/// to be the one at `path` before it is truncated.
pub fn write_hash_file(path: &Path, phc: &str) -> Result<(), String> {
    let err = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
    let not_regular = || {
        format!(
            "cannot write {}: it is not a regular file (remove it first)",
            path.display()
        )
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(err)?;
        }
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_file() => return Err(not_regular()),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(err(e)),
    }
    let mut file = open_hash_file(path)?;
    let named = std::fs::symlink_metadata(path).map_err(err)?;
    if !named.file_type().is_file() {
        return Err(not_regular());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let opened = file.metadata().map_err(err)?;
        if (opened.dev(), opened.ino()) != (named.dev(), named.ino()) {
            return Err(format!(
                "cannot write {}: the file changed while it was opened",
                path.display()
            ));
        }
    }
    file.set_len(0).map_err(err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(err)?;
    }
    write_hash_line(&mut file, phc).map_err(err)?;
    file.sync_all().map_err(err)
}

/// Writes `phc`, then the line ending in a write of its own, so the line ending is the last
/// byte to reach the file: a reader that sees it has the whole hash (`reread_hash_file`).
fn write_hash_line(file: &mut impl Write, phc: &str) -> std::io::Result<()> {
    file.write_all(phc.as_bytes())?;
    file.flush()?;
    file.write_all(b"\n")?;
    file.flush()
}

/// The fixed suffix of the temporary file `replace_hash_file` writes next to the hash file
/// (the same suffix `install.sh` uses for its temporary names).
pub const TEMP_SUFFIX: &str = ".pfarm-new";

/// Replaces the hash file atomically, for the console's password change: a temporary file
/// `<name>.pfarm-new` in the same directory (a leftover is removed first, a symbolic link
/// included, without following it) is created new with mode 0600, written and synced, then
/// renamed over `path`; on unix the directory is synced after the rename. On an error before
/// the rename, `path` is untouched and the temporary file is removed. Errors name the path
/// and the system error only.
pub fn replace_hash_file(path: &Path, phc: &str) -> Result<(), String> {
    let err = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
    let Some(name) = path.file_name() else {
        return Err(format!("cannot write {}: no file name", path.display()));
    };
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut temp_name = name.to_os_string();
    temp_name.push(TEMP_SUFFIX);
    let temp = dir.join(temp_name);
    // remove_file removes a link itself, never its target.
    match std::fs::remove_file(&temp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(err(e)),
    }
    let written = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        // create_new: O_CREAT | O_EXCL, which fails on any existing name, a link included.
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&temp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        write_hash_line(&mut file, phc)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&temp);
        return Err(err(e));
    }
    #[cfg(unix)]
    {
        // The rename is done and either file is whole; a failed directory sync only puts the
        // rename's durability across a power cut at risk, so it is reported, not returned.
        if let Err(e) = std::fs::File::open(dir).and_then(|d| d.sync_all()) {
            eprintln!(
                "pfarm: hash file replaced; syncing {} failed: {e}",
                dir.display()
            );
        }
    }
    Ok(())
}

/// Reads and validates the stored hash.
pub fn read_hash_file(path: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "cannot read {}: {e} (run `pfarm passwd` first)",
            path.display()
        )
    })?;
    parse_hash(path, &text)
}

fn parse_hash(path: &Path, text: &str) -> Result<String, String> {
    let phc = text.trim().to_string();
    PasswordHash::new(&phc).map_err(|e| format!("{} is not a valid hash: {e}", path.display()))?;
    Ok(phc)
}

/// The console's re-read of the hash file while it runs (R040-N3): as `read_hash_file`, but a
/// file that does not end with a line ending is refused, since `pfarm passwd` may be writing it
/// at that moment (it writes the line ending last, `write_hash_line`).
pub fn reread_hash_file(path: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if !text.ends_with('\n') {
        return Err(format!("{} is not complete", path.display()));
    }
    parse_hash(path, &text)
}

/// `pfarm passwd`: asks twice without echo, then writes the hash file.
pub fn run(hash_file: &Path) -> Result<(), String> {
    let first = rpassword::prompt_password("New admin password: ")
        .map_err(|e| format!("cannot read the input: {e}"))?;
    let second = rpassword::prompt_password("Repeat the password: ")
        .map_err(|e| format!("cannot read the input: {e}"))?;
    check_new(&first, &second)?;
    let phc = hash(&first)?;
    write_hash_file(hash_file, &phc)?;
    println!("Hash written to {}", hash_file.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "correct horse battery";

    #[test]
    fn hash_verify_round_trip() {
        let phc = hash(GOOD).unwrap();
        assert!(phc.starts_with("$argon2id$"));
        assert!(verify(GOOD, &phc));
        assert!(!verify("some other text!!", &phc));
        assert!(!verify(GOOD, "not a hash"));
    }

    #[test]
    fn mismatch_and_short_are_refused() {
        assert!(check_new(GOOD, "correct horse batterY").is_err());
        assert!(check_new("short", "short").is_err());
        assert!(check_new("elevenchars", "elevenchars").is_err());
        assert!(check_new("twelve chars", "twelve chars").is_ok());
    }

    #[test]
    fn file_holds_only_the_hash() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("admin.hash");
        let phc = hash(GOOD).unwrap();
        write_hash_file(&path, &phc).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(GOOD));
        assert_eq!(text.trim(), phc);
        assert_eq!(read_hash_file(&path).unwrap(), phc);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[cfg(unix)]
    fn mode_of(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn replace_writes_through_a_temporary_file_and_a_rename() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.hash");
        let temp = dir.path().join("admin.hash.pfarm-new");
        std::fs::write(&path, "old\n").unwrap();
        // A leftover temporary file of an interrupted change is replaced, not appended to.
        std::fs::write(&temp, "leftover junk\n").unwrap();
        replace_hash_file(&path, "$argon2id$new").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "$argon2id$new\n");
        assert!(temp.symlink_metadata().is_err(), "temporary file left");
        let names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(names.len(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(mode_of(&path), 0o600);
            // A new file, renamed over the old one: another inode.
            let before = std::fs::metadata(&path).unwrap().ino();
            replace_hash_file(&path, "$argon2id$newer").unwrap();
            assert_ne!(std::fs::metadata(&path).unwrap().ino(), before);
            assert_eq!(mode_of(&path), 0o600);
        }
        // An absent file is created.
        let fresh = dir.path().join("fresh.hash");
        replace_hash_file(&fresh, "$argon2id$x").unwrap();
        assert_eq!(std::fs::read_to_string(&fresh).unwrap(), "$argon2id$x\n");
    }

    #[cfg(unix)]
    #[test]
    fn replace_does_not_follow_a_leftover_link() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::write(&outside, "keep\n").unwrap();
        let sub = dir.path().join("state");
        std::fs::create_dir(&sub).unwrap();
        let path = sub.join("admin.hash");
        std::os::unix::fs::symlink(&outside, sub.join("admin.hash.pfarm-new")).unwrap();
        replace_hash_file(&path, "$argon2id$new").unwrap();
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep\n");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "$argon2id$new\n");
        assert!(!path.symlink_metadata().unwrap().file_type().is_symlink());
        assert!(sub.join("admin.hash.pfarm-new").symlink_metadata().is_err());
    }

    #[test]
    fn failed_replace_leaves_the_old_file() {
        let dir = tempfile::tempdir().unwrap();
        // The parent is a regular file: nothing can be created there (root included).
        let blocker = dir.path().join("not-a-dir");
        std::fs::write(&blocker, "x").unwrap();
        assert!(replace_hash_file(&blocker.join("admin.hash"), "$argon2id$new").is_err());
        assert_eq!(std::fs::read_to_string(&blocker).unwrap(), "x");
        // The temporary name is taken by a directory that cannot be removed: the old file
        // stays as it was.
        let path = dir.path().join("admin.hash");
        std::fs::write(&path, "old\n").unwrap();
        let temp = dir.path().join("admin.hash.pfarm-new");
        std::fs::create_dir(&temp).unwrap();
        std::fs::write(temp.join("f"), "x").unwrap();
        let e = replace_hash_file(&path, "$argon2id$new").unwrap_err();
        assert!(e.starts_with("cannot write "), "{e}");
        assert!(!e.contains("$argon2id$new"), "{e}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old\n");
    }

    #[cfg(unix)]
    #[test]
    fn passwd_writes_in_place_and_refuses_a_link() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.hash");
        std::fs::write(&path, "a much longer old content than the new one\n").unwrap();
        let before = std::fs::metadata(&path).unwrap();
        write_hash_file(&path, "$argon2id$new").unwrap();
        let after = std::fs::metadata(&path).unwrap();
        // The same file (so the same owner): written in place, not replaced.
        assert_eq!(
            (before.dev(), before.ino(), before.uid(), before.gid()),
            (after.dev(), after.ino(), after.uid(), after.gid())
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "$argon2id$new\n");
        assert_eq!(mode_of(&path), 0o600);
        // A link at the hash file's name is refused and its target left alone.
        let outside = dir.path().join("outside");
        std::fs::write(&outside, "keep\n").unwrap();
        let link = dir.path().join("linked.hash");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert!(write_hash_file(&link, "$argon2id$new").is_err());
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep\n");
        // So is a directory.
        assert!(write_hash_file(dir.path(), "$argon2id$new").is_err());
    }

    /// The open itself (R040-S3), past the name check a race could get around: a link is not
    /// followed, a FIFO does not block, a file with a second name is refused, and nothing is
    /// truncated or written in any of these cases.
    #[cfg(unix)]
    #[test]
    fn hash_file_open_refuses_link_fifo_and_hard_link() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::write(&outside, "keep\n").unwrap();
        let link = dir.path().join("link.hash");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let e = open_hash_file(&link).unwrap_err();
        assert!(e.starts_with("cannot write "), "{e}");
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep\n");
        // A dangling link is not followed to create its target either.
        let dangling = dir.path().join("dangling.hash");
        std::os::unix::fs::symlink(dir.path().join("made"), &dangling).unwrap();
        assert!(open_hash_file(&dangling).is_err());
        assert!(!dir.path().join("made").exists());
        // A FIFO with no reader: refused at once, not waited on.
        let fifo = dir.path().join("fifo.hash");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        assert!(open_hash_file(&fifo).is_err());
        assert!(write_hash_file(&fifo, "$argon2id$new").is_err());
        // A hard link: both names keep the old content.
        let first = dir.path().join("first.hash");
        let second = dir.path().join("second.hash");
        std::fs::write(&first, "old\n").unwrap();
        std::fs::hard_link(&first, &second).unwrap();
        let e = write_hash_file(&second, "$argon2id$new").unwrap_err();
        assert!(e.contains("hard links"), "{e}");
        assert_eq!(std::fs::read_to_string(&first).unwrap(), "old\n");
        // One name again: written.
        std::fs::remove_file(&first).unwrap();
        write_hash_file(&second, "$argon2id$new").unwrap();
        assert_eq!(std::fs::read_to_string(&second).unwrap(), "$argon2id$new\n");
    }

    #[test]
    fn garbage_hash_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.hash");
        std::fs::write(&path, "hello").unwrap();
        assert!(read_hash_file(&path).is_err());
        assert!(read_hash_file(&dir.path().join("missing")).is_err());
    }

    /// A writer that records each write call, to see the order of the bytes.
    #[derive(Default)]
    struct Writes(Vec<Vec<u8>>);

    impl Write for Writes {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.push(buf.to_vec());
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// R040-N3: the line ending is written last, in a write of its own, and the console's
    /// re-read takes a file only when it ends with it.
    #[test]
    fn line_ending_is_written_last_and_needed_on_reread() {
        let mut w = Writes::default();
        write_hash_line(&mut w, "$argon2id$new").unwrap();
        assert_eq!(w.0.last().unwrap(), b"\n");
        assert_eq!(w.0.concat(), b"$argon2id$new\n");
        assert!(w.0[..w.0.len() - 1].iter().all(|b| !b.contains(&b'\n')));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.hash");
        let phc = hash(GOOD).unwrap();
        // A file cut before its line ending (as while `pfarm passwd` writes it): refused,
        // even when what is there parses as a hash.
        std::fs::write(&path, &phc).unwrap();
        assert!(PasswordHash::new(&phc).is_ok());
        assert!(reread_hash_file(&path).is_err());
        let cut = &phc[..phc.len() - 4];
        std::fs::write(&path, cut).unwrap();
        assert!(reread_hash_file(&path).is_err());
        std::fs::write(&path, "").unwrap();
        assert!(reread_hash_file(&path).is_err());
        // Whole: taken. Both writers end the file with the line ending.
        write_hash_file(&path, &phc).unwrap();
        assert_eq!(reread_hash_file(&path).unwrap(), phc);
        replace_hash_file(&path, &phc).unwrap();
        assert_eq!(reread_hash_file(&path).unwrap(), phc);
        std::fs::write(&path, "not a hash\n").unwrap();
        assert!(reread_hash_file(&path).is_err());
        assert!(reread_hash_file(&dir.path().join("missing")).is_err());
    }
}
