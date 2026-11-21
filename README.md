# pass2vaultwarden

Migrate your [pass](https://www.passwordstore.org/) password store to [Bitwarden](https://bitwarden.com/) / [Vaultwarden](https://github.com/dani-garcia/vaultwarden) — including attachments — then **keep both in sync** and **tidy the vault** with `pvw`.

## pvw — sync, organize, audit

```bash
pvw status                       # what changed since the last sync (decrypts nothing)
pvw sync                         # compare and show the plan (dry run)
pvw sync --apply                 # reconcile, asking per change
pvw organize                     # suggest a <Scope>/<Category> folder layout -> pvw-organize-plan.json
pvw organize --apply pvw-organize-plan.json [--pass] [--prune-empty-folders]
pvw audit                        # reused / weak / duplicate / stale / http:// entries
```

**Privacy model.** Secrets are read with `pass show` / `bw list items`, compared in
memory and written back with `pass insert` / `bw edit` (item JSON goes through
stdin, never the command line). Output only ever shows entry paths and the
*names* of fields that differ. The state file (`~/.local/state/pvw/`) holds
paths, item ids, the sha256 of the *encrypted* `.gpg` file and revision dates —
nothing derived from a secret. `audit` compares passwords via an HMAC keyed
with a random per-run key.

**How sync works.** Items are linked to pass entries by the `pass_entry` custom
field written by the migration (or by matching `folder/name`). The state file
remembers each pair as of the last sync, so later runs only decrypt entries
that changed on either side, and can tell a deletion from a creation:

| situation | action |
|---|---|
| pass changed, vault not | push pass → vault (old password kept in the item's history) |
| vault changed, pass not | pull vault → pass: password/username are patched in place; anything that would lose formatting is refused |
| both changed / first run | `--prefer ask` (default; skipped when unattended), `newest` (git commit time vs revisionDate), `pass` or `vault` |
| new on one side | created on the other (vault folder = pass directory) |
| `pass mv` | vault item relinked (and moved if it still sat in the old folder) |
| deleted on one side | deleted on the other — only with `--allow-delete` (vault: trash; pass: git history); refused above 10 deletions / 20% of the store or when one side looks empty, unless `--force-mass-delete` |
| shared (organization) items | never touched |
| migrated attachment notes | not compared; flagged `manual` if the pass entry changes |

Unlock: reuses `$BW_SESSION`, or `--bw-password-cmd 'pass show bitwarden/master'`
(also `$PVW_BW_PASSWORD_CMD`), or prompts. `pvw sync --check` exits 2 on drift.

**Organize.** Rules match URI hosts, directories and names against a built-in
category list (Banking, Shopping, Homelab, Infra, …); scope comes from the top
pass directory (`personal` → `Personal`, `work` → `Work`). Personal keywords go
in `~/.config/pvw/organize.toml`:

```toml
default_scope = "Personal"
[scopes]
personal = "Personal"
work = "Work"
[extra_rules]            # checked before the built-in rules
Homelab = ["example.lan", "my-domain.tld"]
[overrides]              # pass path or item name -> category
"personal/http/foo.example" = "Media"
```

`--llm` asks a **local** Ollama model (default `qwen2.5:1.5b`, `$OLLAMA_HOST`)
to place the items the rules could not. It receives only the item name, URI
host and pass directory; non-local hosts are refused unless
`--llm-allow-remote`. The plan is a JSON file you can edit before `--apply`;
`--pass` also `pass mv`s the entries so both sides keep the same layout.

```bash
nix shell nixpkgs#ollama -c ollama serve &   # once
ollama pull qwen2.5:1.5b
pvw organize --llm -v
```

## Features

- Scans all `.gpg` entries in your password store via `pass show` (with `gpg --decrypt` fallback)
- Generates a Bitwarden-compatible CSV for bulk import
- Detects attachment candidates (PEM/cert blocks, binary or oversized entries) and exports them as files
- Optionally imports the CSV directly via the `bw` CLI and uploads attachments concurrently
- Infers URIs from entry paths when no explicit URL is present
- Handles TOTP (`otpauth://`) entries
- Security-conscious: writes sensitive files with `umask 077`, never prints `BW_SESSION` or secrets
- Retries with exponential backoff on transient Bitwarden API errors (rate limits, timeouts…)

## Requirements

- Python 3.8+
- [`pass`](https://www.passwordstore.org/) — for decryption
- `gpg` — fallback decryption
- [`bw` CLI](https://bitwarden.com/help/cli/) — only if using `--import-bw`

## Installation

```bash
git clone https://github.com/cyrinux/pass2vaultwarden.git
cd pass2vaultwarden
chmod +x pass2vaultwarden.py
```

## Usage

### Export to CSV only

```bash
./pass2vaultwarden.py --store ~/.password-store --out bitwarden.csv
```

### Export CSV + import into Bitwarden/Vaultwarden + upload attachments

```bash
./pass2vaultwarden.py \
  --store ~/.password-store \
  --attachments \
  --attachments-dir /dev/shm/bw_att \
  --import-bw \
  --concurrency 4 \
  --out attachments-report.csv
```

> **Note:** After migration, delete any temporary CSV files and attachment directories — they contain plaintext secrets.

### Options

| Flag | Default | Description |
|------|---------|-------------|
| `--store` | `~/.password-store` | Path to your pass store |
| `--out` | `bitwarden.csv` | Output CSV path (or report path when `--import-bw` is used) |
| `--attachments` | off | Export attachment candidates to files |
| `--attachments-dir` | `/dev/shm/bw_att` | Directory to write attachment files |
| `--max-inline-size` | `1024` | Max bytes before an entry is treated as attachment |
| `--import-bw` | off | Import CSV via `bw` CLI and upload attachments |
| `--interactive` | off | Prompt on ambiguous item matches (requires TTY + `--concurrency 1`) |
| `--concurrency` | `4` | Number of parallel attachment uploads |
| `--max-attempts` | `5` | Max retry attempts per attachment upload |
| `--backoff-base` | `1.0` | Initial backoff delay in seconds (doubles each retry) |
| `--dry-run` | off | Scan and report without writing anything |
| `--add-url` | off | Write inferred URLs back into the pass store |
| `--allow-nonascii` | off | Process entries with non-ASCII paths |
| `--skip-errors` | off | Continue on errors instead of aborting |
| `--verbose` | off | Verbose output |

## How it works

1. **Scan** — walks the store for `*.gpg` files
2. **Decrypt** — runs `pass show <entry>` (falls back to `gpg --decrypt`)
3. **Parse** — extracts password, username, email, URL, TOTP and custom fields using key-value heuristics
4. **Classify** — entries with PEM blocks, empty content, or large binary data become attachment candidates
5. **Export** — writes a Bitwarden CSV (and optionally attachment files)
6. **Import** *(optional)* — calls `bw import bitwardencsv` then uploads each attachment via `bw create attachment`

## Security

- Sensitive output files are created with `0600` permissions (`umask 077`)
- `BW_SESSION` and secrets are never printed to stdout/stderr
- Attachment files are written to `/dev/shm` by default (RAM-backed, not persisted to disk)
- Delete temporary files after migration

## License

MIT

## Contributors

- [cyrinux](https://github.com/cyrinux)
