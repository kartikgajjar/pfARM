# Brief PF-1 R1: workspace, HTTPS server, login, empty pages

Item PF-1 (read-only router console). Design: docs/design/PF-1.md. Decisions U20 to U27 in docs/DECISIONS.md.
This row lays the foundation the next rows build on; keep it small and efficient (U20).

Fact: docs/design/PF-1.md: axum on a tokio current-thread runtime, rustls, HTTPS on
Fact: docs/design/PF-1.md: Sessions in memory, random 256-bit ids, cookie
Fact: docs/design/PF-1.md: stores an Argon2id hash in
Fact: docs/design/PF-1.md: Askama templates compiled into the binary. Pages:
Fact: docs/DECISIONS.md: No JavaScript, no Node, nothing fancy
Fact: docs/DECISIONS.md: Efficiency is paramount on the router
Fact: README.md: ABSOLUTELY NO WARRANTY

Interface: crates/pfarm/src/web.rs: pub fn router(state: AppState) -> axum::Router (the later rows add pages here)
Interface: crates/pfarm/src/config.rs: pub struct Config { listen, state_dir, hash_file } loaded from TOML
Interface: templates/base.html: the page layout every page extends (nav: Health, Rules, Devices, Traffic; footer)

## Notes for the author

- Proof runs on the Windows laptop (cargo fmt, clippy -D warnings, test on x86_64-pc-windows-msvc), and the
  product runs on aarch64 Linux. Code must build and test on both: put Linux-only parts behind cfg(unix) and keep
  logic in pure functions tested without the OS.
- Use Context7 for axum, askama, rustls, tokio-rustls, rcgen, argon2 and rpassword before writing code against
  them. Use rustls with the ring provider (no aws-lc: it needs cmake). If an API is deprecated, use the
  replacement the docs name; clippy runs with -D warnings.
- Keep the dependency list short; every crate costs binary size and build time on the router path (U20).
- Use placeholders only (192.0.2.0/24 addresses, <LAN_ADDR>); nothing from background/.

## Bar

Bar: The repo root Cargo.toml is a workspace with member crates/pfarm (binary `pfarm`); [profile.release] sets opt-level = "s", lto = true, codegen-units = 1, panic = "abort", strip = true.
Bar: `pfarm serve [--config PATH]` serves HTTPS with axum on a tokio current-thread runtime using rustls (ring); config is TOML with listen (default 127.0.0.1:8443), state_dir (default /var/lib/pfarm) and hash_file (default /etc/pfarm/admin.hash); a test loads a sample config and the defaults.
Bar: On first start a self-signed certificate and key are generated with rcgen into state_dir (key file mode 0600 on unix) and reused on later starts; a test shows generate-then-reuse returns the same certificate.
Bar: `pfarm passwd [--hash-file PATH]` reads the password twice from the terminal without echo, refuses a mismatch or fewer than 12 characters, and writes only an Argon2id PHC string (mode 0600 on unix); tests cover hash-verify round trip, mismatch refusal, and that the written file never contains the plaintext.
Bar: GET /login shows a form; POST /login with the right password sets cookie pfarm_session (HttpOnly; Secure; SameSite=Strict; Path=/) holding a 256-bit random id and redirects 303 to /health; a wrong password returns 401; more than 5 failed logins from one client address within 60 s returns 429; sessions expire after 12 h; POST /logout ends the session. Tests use tower::ServiceExt::oneshot.
Bar: /health, /rules, /devices and /traffic are Askama templates extending templates/base.html with a placeholder body, and without a valid session each returns 303 to /login; / redirects to /health.
Bar: Every response carries Content-Security-Policy "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'", X-Content-Type-Options nosniff, Referrer-Policy no-referrer and Cache-Control no-store; a test checks the headers, and a test fails if any template or served file contains "<script".
Bar: The page footer shows "pfArm comes with ABSOLUTELY NO WARRANTY"; one CSS file is embedded in the binary and served at /static/style.css.
Bar: `python packaging/cross-build.py` finds zig from the pip ziglang package (no machine path committed), runs cargo zigbuild --release --target aarch64-unknown-linux-musl and prints the path and size of the static pfarm binary.
Bar: cargo fmt --all --check, cargo clippy --all-targets -- -D warnings and cargo test --all pass on the laptop.
