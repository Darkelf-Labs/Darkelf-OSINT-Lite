# Darkelf OSINT Lite 4.0.0 — Rust development candidate

Native terminal research toolkit for lawful, authorized OSINT. LGPL-3.0-or-later. The stable `v.3.0.5` Python release remains available.

**Development status:** source port; cross-platform compilation, live Tor/DoH/RDAP/search integration, local Ollama, and wheel installation must pass before a release tag is created. Do not treat this branch as a production privacy assurance.

## Build and test

Install stable Rust and Cargo. Start Tor separately (SOCKS port 9050, 9052, or 9150). Then:

```sh
cargo test
cargo build --release
cargo run -- --version
cargo run -- --tor-port 9050
```

No Python interpreter is needed to execute the native binary. The optional pipx distribution uses Maturin binary wheels, not a Python wrapper:

```sh
python -m pip install maturin
maturin build --release
pipx install --force target/wheels/darkelf_osint_lite-4.0.0-*.whl
```

## Commands

The terminal retains scan, dork, indicators, fetch, WHOIS/DNS, Scribe, viewer, help and quit, with an explicit export-draft command. Results are terminal text, JSON or Markdown. Report files are stored in Documents/Darkelf; existing files are not overwritten. The Scribe viewer reads files locally, renders report content as text and never uploads it.

- External HTTP requests use the detected local SOCKS5h Tor proxy; there is no direct fallback. Tor must be running and the configured port must be trusted. The TCP probe is not proof that a port belongs to Tor.
- Search uses DuckDuckGo HTML/Lite and Brave; provider responses and HTML selectors can change.
- DNS uses Google DNS-over-HTTPS through Tor; domain/IP registration uses RDAP through Tor rather than direct WHOIS sockets. The selected service sees the DNS query/registration input; IP geolocation uses the existing ipwhois.app service through Tor. DNS/RDAP outputs differ from earlier Python result schemas.
- Web fetch restricts schemes, ports, credentials, redirect depth, local hosts and response sizes. It never executes downloaded HTML.
- Scribe calls the fixed local Ollama API with redirects and environmental proxy use disabled. Install/run Ollama and pre-pull mistral or mixtral. Review the redaction preview: notes redact email/IPv4 but explicit current indicators are included after confirmation. Reports are AI drafts requiring human verification.
- Tor startup/identity control from the original unused/auxiliary manager is not migrated; use your locally managed Tor service. The menu is plain terminal text. Activity logs record command names rather than sensitive queries. Auto model selection uses available system memory capacity (24 GiB threshold). Scan uses the exact entered search term rather than automatically adding multiple expansions.
- Viewer binds to a random loopback port, serves only bundled assets and uses textContent instead of injecting report HTML.

## Release gate

Run unit tests, native build, dependency audit, local live-service smoke checks and OS/architecture wheel installation tests before creating a 4.0.0 tag. No release or PyPI publishing is triggered by this development branch. A generated Cargo.lock must be reviewed and committed before a reproducible release.

See SCRIBE_GUIDE.md. Use only systems and data you are authorized to investigate.


### Bundled Tor Expert runtime in 4.0.0

Each native wheel contains the complete signed platform-specific Tor Expert
Bundle 16.0.4 (Tor 0.4.9.18), including Lyrebird, bridge data, GeoIP databases,
libraries and upstream license files. Darkelf itself is native Rust. Python
and GnuPG are required only when building a wheel from source, not at runtime.

Test bundled Tor: `darkelf-osint-lite --bundled-tor --check-tor`.
Launch with bundled Tor only: `darkelf-osint-lite --bundled-tor`.
For a local Rust build: `python3 tools/prepare_tor_bundle.py` followed by
`cargo build --release --locked`.

The build downloads the official archive and verifies its OpenPGP signature
against the pinned Tor Browser Developers signing key. A fixed HTTPS check
validates the Tor route before reports or investigator queries are sent.
Forced bundled mode fails closed. Normal mode reuses a verified local Tor
service if available, otherwise tries the bundled engine, and retains the
explicit consent requirement for direct networking.

The bundled transports are included for future configuration; the current
UI does not automatically configure bridges. Tor does not guarantee anonymity.

Upstream distribution and corresponding source:
https://www.torproject.org/download/tor/
https://gitlab.torproject.org/tpo/applications/tor-browser-build
