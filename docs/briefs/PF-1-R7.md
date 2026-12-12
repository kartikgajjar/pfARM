# Brief PF-1 R7: Version on every page

Fact: docs/design/PF-1.md: Askama templates compiled into the binary.

Interface: crates/pfarm/templates/base.html: the shared page layout with the warranty footer (from R1)

## Notes for the author

- The user asked: "add version number, at least i see the difference on GUI". After each deploy the user must be able to
  see which build is running.
- Small row: a build script, the footer in the base template and the login page, `--version`, the version bump. Do not
  change page content beyond the footer and one Health line.
- Use Context7 for Cargo build scripts (cargo:rerun-if-changed on .git/HEAD and the ref it points to) and for clap or the
  existing argument parsing.

## Bar

Bar: Every page (login included) shows the version in the footer next to the warranty line: "pfArm <crate version> (<short git commit>, built <UTC date>)", and `pfarm --version` prints the same text.
Bar: The commit and date are captured at build time by a build script: the commit from `git rev-parse --short=8 HEAD` with "-dirty" appended when the tree has uncommitted changes, "unknown" when git is not available; PFARM_BUILD_COMMIT and SOURCE_DATE_EPOCH, when set, override them (for reproducible builds); the cross-build still works.
Bar: The workspace version is bumped to 0.2.0 (the Traffic release) and the /health page shows the version under System.
Bar: No <script; cargo fmt --all --check, cargo clippy --all-targets -- -D warnings and cargo test --all pass on the laptop, with a test that the footer contains the version text.
