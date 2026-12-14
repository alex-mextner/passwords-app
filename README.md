# Passwords app

Two-way iCloud Keychain sync for Linux. Your Apple Passwords show up in GNOME Keyring
("Passwords and Keys"), in a native GTK Passwords app, and in Firefox and Chrome autofill, and
changes made on Linux flow back to your iPhone, iPad, and Mac.

Status: under active development. Design: [`docs/superpowers/specs/2026-10-10-passwords-app-design.md`](docs/superpowers/specs/2026-10-10-passwords-app-design.md).

Unofficial, reverse-engineered for interoperability, not affiliated with Apple. Everything runs
on your machine and talks only to Apple: no third-party server ever sees your passwords.

License: MIT. See [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

## Private-topology check

`scripts/check-private-topology.sh` (run in CI by `.github/workflows/private-topology.yml`) fails when a tracked file
contains a private or tailnet IP address, a `*.local` or tailnet host name, a MAC address or an e-mail address. Real
machine names go in an untracked local denylist, `~/.config/private-topology/denylist.txt` (one regular expression per
line), which the script picks up automatically. Use placeholders (`<server-lan-ip>`, `<tailnet-host>`) in docs and
tests; a line that is generic on purpose carries a `topology-ok` marker, a whole file with such content is listed in
`.private-topology-allow` with a comment that says why.
