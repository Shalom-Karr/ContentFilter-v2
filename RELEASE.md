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

First `npx --prefix workers wrangler secret list`: `JWT_SECRET` must be there, or nobody can sign in. It protects the codes in the database, so it must be long and random.

From the root of the repo, on the commit you release. Put the backup outside the repo; it holds personal data.

```bash
npx --prefix workers wrangler d1 export shalomkarr-filter --remote --output <folder outside the repo>/live-before-0.5.1.sql
npx --prefix workers wrangler d1 migrations apply shalomkarr-filter --remote
npx --prefix workers wrangler deploy
```

Then sign in at https://filter.shalomkarr.com/admin/ and check that a PC still shows as online.

To go back: `npx --prefix workers wrangler rollback`. That brings back the old server, not the old database.

**Back to a server from before 0.5.1**, which cannot read encrypted recovery codes: run this right after the rollback. Each PC then gets a new recovery code with its next sync. A PC without internet has none until then. Codes from emails and uninstall codes that are still open stop working; make new ones.

```bash
npx --prefix workers wrangler d1 execute shalomkarr-filter --remote --command "UPDATE devices SET recovery_next_code = NULL, recovery_next_hash = NULL WHERE recovery_next_code LIKE 'v1:%'; UPDATE devices SET recovery_code = NULL, recovery_hash = NULL, recovery_shown_at = NULL WHERE recovery_code LIKE 'v1:%'"
```

## 4. Build and sign

On GitHub: **Actions > Release > Run workflow**, branch `main`, tick **publish**. Or:

```bash
gh workflow run release.yml --ref main -f publish=true
gh run watch
```

It tests, builds the four programs, collects the category lists, signs everything and checks the signatures. The result is a **draft**. No PC sees a draft. Without **publish** it only does a trial, and the files are attached to the run.

If you started it on the wrong commit, delete the draft and start again. A trial takes about 10 minutes. It was run once, on 2026-12-24, up to the signed files; making the draft has not been tried yet.

## 5. Publish

1. Open the draft under **Releases** and write the notes: what is new, what was not tested, how to install.
2. Check that these are attached: four `.exe` files, `update.json`, `lists.json`, both `.sig` files, all `.txt` lists, `LISTS-LICENSES.txt` and `GPL-3.0.txt`. PCs read everything from the latest release, so nothing may be missing.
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

PCs install only what is signed with our key. It is the secret `UPDATE_SIGNING_KEY` in the GitHub environment `release`, which only a workflow on `main` can use. There are also copies on the PC of the owner and in the Cloudflare account. Keep one more **offline**, for example on a USB stick in a safe: without the key, installed PCs can never be updated again.

Whoever has the key, or can change `main`, can install any program on every PC with the filter. So keep two-factor sign-in on for the GitHub account, and never put the key in a file of the repo, a log or a repository-wide secret.

**If the key is lost**, installed PCs keep filtering but get no updates and no new lists. Make a new key (`release-sign new-key <key file>`), put its public half in `release/update-key.pub`, and install every PC again by hand.

**If someone else may have the key**, act the same day:

1. Remove the secret on GitHub and the copy at Cloudflare. Change both passwords and sign out every session. Look for releases and commits that are not yours; delete such a release and make the last good one the latest.
2. Make a new key (`release-sign new-key <key file>`). Put its public half on a **second line** of `release/update-key.pub`, below the old one. This version, the one between, trusts both keys.
3. Release it as a higher version, programs and lists signed with the **old** key, because installed PCs know only that one.
4. Leave it the latest until every PC in the dashboard has it. A PC that missed it must be installed again by hand.
5. Take the old line out of `release/update-key.pub`, put the new key into the secret, and release the next version signed with the **new** key. From then on the old key is worth nothing.
6. A PC that installed something you did not release must be set up again from scratch.

With only the new key in step 2, setup would refuse its own release and PCs would refuse the lists. A unit test goes through the three versions. In a VM it has not been tried yet.

Without GitHub Actions, sign on a PC that has the key file. `<folder>` holds the four programs and all `.txt` lists ([how to collect them](docs/architecture.md#category-lists)):

```bash
cargo build --locked --release --workspace
target/release/release-sign sign <key file> <folder>
target/release/release-sign lists <key file> <folder> 2026.12.31
```

A PC that builds releases by hand can leave its user name in the programs. See "Names inside programs" in `AGENTS.md`.
