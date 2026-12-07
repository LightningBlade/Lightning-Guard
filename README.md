# Lightning Guard

Free, open-source antivirus and firewall. **Pre-alpha: Phase 1 only.**
Do not use it as your only protection.

## What works today

`lguard`, a command-line scanner for Windows, Linux and macOS with no external dependencies:

- Recursive folder scanning (never follows symbolic links; skips devices and pipes)
- SHA-256 hash blocklist matching
- Our own rule format for byte patterns (see below)
- Quarantine and restore (never overwrites existing files)

Not built yet: real-time protection, firewall, machine learning, cloud lookups, GUI, Android.
It detects only what its blocklists and rules describe, so it is **not** a replacement for a real antivirus.

## Build and test

Install Rust from https://rustup.rs, then:

```
cargo test
cargo build --release
```

The program is `target/release/lguard` (`lguard.exe` on Windows). GitHub Actions also builds and tests on all three systems on every push and uploads the binaries.

## Use

```
lguard scan <folder or file> --hashes signatures/hashes.txt
lguard scan Downloads --rules my.rules --quarantine ~/lguard-quarantine
lguard quarantine list --dir ~/lguard-quarantine
lguard quarantine restore <id> --dir ~/lguard-quarantine
lguard hash <file>
```

Exit codes: 0 clean, 1 detections, 2 errors. Keep the quarantine folder outside the folders you scan.

Try it safely with the industry-standard EICAR test file, or any file containing the text `LIGHTNING-GUARD-TEST-MARKER-7f3a`.

## Rule format

```
rule My-Rule
match any
string "text to find"
hex 4d 5a 90 00
end
```

`match all` requires every pattern. String escapes: `\\ \" \n \r \t \xNN`. Lines starting with `#` are comments.

## Website

`docs/index.html` is the project website. Turn on GitHub Pages (Settings, Pages, branch `main`, folder `/docs`).

## Roadmap

1. Core scanner (this release)
2. Detection quality: larger rule sets, file-format parsers, machine learning, false-positive testing
3. Windows real-time protection and firewall
4. Linux, macOS, Android
5. Independent testing and a public bug bounty

## License

MIT. See LICENSE. Report vulnerabilities privately (see SECURITY.md).
