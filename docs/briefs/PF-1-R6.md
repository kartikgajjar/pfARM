# Brief PF-1 R6: Certificate that iPhones accept

Fact: docs/design/PF-1.md: first start (rcgen), kept in `/var/lib/pfarm/`.

Interface: crates/pfarm/src/tls.rs: pub fn load_or_create(dir: &Path, names: &[String]) -> Result<Identity, String> (from R1)

## Notes for the author

- The user cannot open the console from an iPhone. The router serves a cert valid from 1975 to 4096 with no
  extended key usage; Apple requires TLS server certificates to carry serverAuth and limits validity, so Safari
  refuses the connection outright instead of offering to continue.
- Small row: tls.rs and the place in main.rs or server.rs that builds the names. Do not touch pages.
- Parsing the certificate for the checks may use x509-parser (or rcgen's own parsing feature); keep the dependency
  small. Use Context7 for rcgen and the parser.
- Fixtures and tests use 192.0.2.0/24 addresses and names like host-a only.

## Bar

Bar: The generated certificate is accepted by Apple devices: CN "pfArm", subject alternative names from the configured names, extended key usage serverAuth, not_before one day before now and not_after at most 397 days after, ECDSA P-256 with SHA-256.
Bar: The names are the listen IP address, "localhost" and the router hostname read from /proc/sys/kernel/hostname when present (plus <hostname>.local); a test checks the names given to the generator.
Bar: On start, an existing cert.pem is replaced (with a new key) when it expires within 30 days, is valid for more than 398 days, has no serverAuth usage, or its names differ from the wanted names; otherwise it is reused unchanged; tests cover reuse and each replace reason using a parsed certificate.
Bar: cargo fmt --all --check, cargo clippy --all-targets -- -D warnings and cargo test --all pass on the laptop.
