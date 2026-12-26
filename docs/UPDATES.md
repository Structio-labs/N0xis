# Updates and feedback

`n0xis update` installs a newer release, `n0xis update --check` only asks, and `n0xis update --rollback` goes back for this binary. A
download is checked against a signed manifest before anything moves.

The tool never replaces itself unasked, and never prompts. In a terminal, at most once a day, it prints one line on
standard error, such as `[n0x] 0.3.7 is available: n0xis update`. **That daily check is the only request the tool makes
on its own, and it carries nothing about what is being analysed.** It runs only when standard error is a terminal, so
a script, a pipe, `2>&1`, CI and a scheduler make no request and get no line. `--quiet` silences the line anywhere.
Turn the check off with `n0xis config set update.check false` or `N0X_NO_UPDATE_CHECK=1`. To install without being
asked, `n0xis config set update.auto true`.

`n0xis feedback "what happened"` shows, as JSON, the report it would send, saves it, and prints an issue link and an
address to write to; it sends only with `--send`. A report holds your text, the version, the OS family and architecture,
and the PNG or JPEG files you attach, and nothing about what you analyse: [FEEDBACK.md](FEEDBACK.md).

The design behind updates is in [design/UPDATE.md](design/UPDATE.md).
