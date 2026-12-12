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

/// Writes the hash (and nothing else) to `path`, mode 0600 on unix.
pub fn write_hash_file(path: &Path, phc: &str) -> Result<(), String> {
    let err = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(err)?;
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).map_err(err)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(err)?;
    }
    writeln!(file, "{phc}").map_err(err)
}

/// Reads and validates the stored hash.
pub fn read_hash_file(path: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "cannot read {}: {e} (run `pfarm passwd` first)",
            path.display()
        )
    })?;
    let phc = text.trim().to_string();
    PasswordHash::new(&phc).map_err(|e| format!("{} is not a valid hash: {e}", path.display()))?;
    Ok(phc)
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

    #[test]
    fn garbage_hash_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.hash");
        std::fs::write(&path, "hello").unwrap();
        assert!(read_hash_file(&path).is_err());
        assert!(read_hash_file(&dir.path().join("missing")).is_err());
    }
}
