# How to release a new version

PCs look at the **latest** GitHub release every 6 hours and install it by themselves. So a mistake here reaches every PC. The examples use version 0.5.1.

Order: test, live server, build, publish, record.

## 1. Prepare

1. Set `version` in the root `Cargo.toml`, then run `cargo update --workspace` so that `Cargo.lock` follows.
2. In `CHANGELOG.md`, change "(not released yet)" to the date.
3. Run the checks from `AGENTS.md`, commit and push to `main`. Wait until CI is green.

## 2. Test in a VM

Never on your own PC. Use a build of this exact commit (see "Test builds" in `AGENTS.md`):

- a fresh install, and an update from the last release that keeps the settings
- blocking, pausing, and what is new in this version
- uninstalling, with a comparison before and after

Write what was seen, and what was not tested, in `PROOF.md`.

## 3. Update the live server

Skip this if nothing changed in `workers/` or `dashboard/`. The new server must keep working with the last released version, because PCs update later than the server.

From the root of the repo, on the commit you release. Put the backup outside the repo; it holds personal data.

```bash
npx --prefix workers wrangler d1 export shalomkarr-filter --remote --output <folder outside the repo>/live-before-0.5.1.sql
npx --prefix workers wrangler d1 migrations apply shalomkarr-filter --remote
npx --prefix workers wrangler deploy
```

Then sign in at https://filter.shalomkarr.com/admin/ and check that a PC still shows as online.

To go back: `npx --prefix workers wrangler rollback`. That brings back the old server, not the old database.

## 4. Build and sign

On GitHub: **Actions > Release > Run workflow**, branch `main`, tick **publish**. Or:

```bash
gh workflow run release.yml --ref main -f publish=true
gh run watch
```

It tests, builds the four programs, collects the category lists, signs everything and checks the signatures. The result is a **draft**. No PC sees a draft. Without **publish** it only does a trial, and the files are attached to the run.

If you started it on the wrong commit, delete the draft and start again.

## 5. Publish

1. Open the draft under **Releases** and write the notes: what is new, what was not tested, how to install.
2. Check that these are attached: four `.exe` files, `update.json`, `lists.json`, both `.sig` files, and all `.txt` lists. PCs read everything from the latest release, so nothing may be missing.
3. Publish it as the latest release:

```bash
gh release edit v0.5.1 --draft=false --latest
```

## 6. Afterwards

1. Install the published download on a fresh VM, and let a VM with the last version update itself.
2. Add a record to `docs/releases.md`: commit, time, SHA-256 of the programs, migrations, tests, and the row for the live server.

## If a release is bad

A PC goes back by itself when the new version does not start, does not block or cannot reach the server. For any other fault, fix it and release a **higher** version: PCs never install a lower one. To keep more PCs from getting the bad one meanwhile, make the last good release the latest again:

```bash
gh release edit v0.5.0 --latest
```

## The signing key

PCs install only what is signed with our key. It is the secret `UPDATE_SIGNING_KEY` in the GitHub environment `release`, which only a workflow on `main` can use. Keep a second copy in a safe place: without the key, installed PCs can never be updated again.

Whoever has the key, or can change `main`, can install any program on every PC with the filter. So keep two-factor sign-in on for the GitHub account, and never put the key in a file of the repo, a log or a repository-wide secret.

Without GitHub Actions, sign on a PC that has the key file. `<folder>` holds the four programs and all `.txt` lists ([how to collect them](docs/architecture.md#category-lists)):

```bash
cargo build --locked --release --workspace
target/release/release-sign sign <key file> <folder>
target/release/release-sign lists <key file> <folder> 2026.12.31
```

A PC that builds releases by hand can leave its user name in the programs. See "Names inside programs" in `AGENTS.md`.
