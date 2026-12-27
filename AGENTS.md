# ShalomKarr Filter v2

Windows content filter. Rust programs run on the PC. A Cloudflare Worker and a dashboard manage them.

## Find your way

| Folder | What it is |
|---|---|
| `agent/` | Main service: DNS, firewall (WFP), page checking, sync, updates |
| `watchdog/` | Second service, restarts the agent |
| `installer/` | Win32 setup and uninstaller. Also applies updates and rolls them back |
| `tray/` | Tray icon and desktop window (WebView2) |
| `release/` | Signed release format, the `release-sign` tool, the public key |
| `workers/` | API: TypeScript on Workers and D1. Migrations in `workers/migrations/` |
| `dashboard/` | Static pages, vanilla JS, no build step |
| `extension/` | Browser extension |
| `tests/vm/` | Scripts that run inside the test VM |

`docs/architecture.md` explains how each part works. Search it for the part you are changing and read that section first. `docs/roles-and-access.md` covers accounts and permissions.

## Never

- Run the agent, watchdog or setup on the development PC. They change its DNS, firewall and services. Use a VM. Building and unit tests are fine.
- Commit keys, tokens, personal details, real user data or database backups. This repo is public.
- Edit a migration that has been applied. Add a new one.
- Skip or weaken a test, bypass a hook, force push, or amend a pushed commit.
- Show a script window to the user. Everything goes through an exe, which asks for permission with the normal Windows prompt.

## Before every commit

```bash
cargo test --locked --workspace
cd workers && npx tsc --noEmit && npm test
```

One test: `cargo test -p content-filter-agent <name>`, or `node --test --test-name-pattern "<name>" test/*.test.mjs` in `workers/`.

- A fix needs a test that fails before it and passes after.
- Update README, CHANGELOG and docs in the same commit.
- Check UI changes in a real browser at 1366 and 390 px wide.
- Work on `main`. Stage files by name. After a push, compare with `git ls-remote`, then check that CI is green.

## Run the dashboard locally

From the repo root, with `JWT_SECRET=anything` in a `.dev.vars` file (ignored by git):

```bash
npx --prefix workers wrangler d1 execute shalomkarr-filter --local --file=workers/schema.sql   # once
npx --prefix workers wrangler d1 migrations apply shalomkarr-filter --local
npx --prefix workers wrangler dev
```

## Traps

- **Rust flags:** `.cargo/config.toml` sets `crt-static`. Setting `RUSTFLAGS` replaces it, so repeat the flag.
- **Names inside programs:** release builds contain source paths. Build with `CARGO_HOME` and the target folder in a neutral place, then search the programs for your user name before publishing.
- **Test builds** set `FILTER_SERVER`, `FILTER_DOWNLOADS`, `FILTER_PAGE` and `FILTER_UPDATE_KEY` at compile time. A release build must have none of them set.
- **The agent's own downloads** must not go through the filter's rules, or "Allowed sites only" stops updates for good.
- **Releasing:** follow `RELEASE.md`.
- **Every GitHub release** needs the four programs, `update.json`, `lists.json`, both `.sig` files, all list `.txt` files, `LISTS-LICENSES.txt` and `GPL-3.0.txt`. PCs read from the latest release.
- **Pushing does not deploy.** Back up the live database, apply migrations, then run `npx --prefix workers wrangler deploy` from the repo root.
- **Older PCs stay in use.** The server must keep working with the last released agent.

## Proof

`PROOF.md` records what was observed: date, build and result. Never mark something proven that was not run. Say plainly what is untested.

## Writing

Plain, short words in the UI and docs. Example people: Avery Lane, Blake Rivera, Casey Morgan.
