# DDNet snapshots

`ddnet.py` prepares pinned [DDNet](https://github.com/ddnet/ddnet) snapshots, collects facts about them
with the review pipeline, and repeats the CodeQL scan that DDNet runs on GitHub. It works from this
checkout and does not use the live Dagster stack. Pins and limits are in `snapshots.toml`.

| Command | What it does |
|---|---|
| `checkout NAME` | Clones the pinned commit with its full history and checks that nothing else is in the clone |
| `image NAME` | Builds the build image: compilers, libraries and the locked Cargo crates |
| `config NAME [--codeql-source ID]` | Writes the ignored `ddnet-NAME.local.toml` and the image pins |
| `facts NAME [--check]` | Starts a collection-only run; `--check` only reports whether it could start |
| `history NAME [--check]` | Runs only the commit-history job and the five jobs it needs, under the same configuration |
| `job NAME JOB [--check]` | The same for any other job of a facts run, for example to prove the build alone |
| `lean NAME [--check]` | Runs the jobs of a facts run, ESBMC, and Lean model generation for the contracts in `data/lean/components` |
| `github-scan NAME [--build-only \| --keep-database] [--suite SUITE]` | Runs GitHub's default suite and then its extended suite as separate results, or only the one named. `--keep-database` queries the last scan's database without building again. The results contain the code around each location, because CodeQL does not name the commit |

Run `config` again after `appsec-review.toml`, `snapshots.toml` or an image changes, including when
`audit-buildenv-cpp:local` moves to or from a snapshot's image for a live review. `facts`, `history`, `job`,
`lean` and `github-scan` refuse to start while another review is active, or if the source, configuration or images are
not the pinned ones. A collection-only run cannot be resumed; after a failure, start a new one.

## Facts run

Model settings, the OWASP assessment and GitHub enrichment are off. The model connectivity job still asks
each configured provider which models it serves. In a collection-only run, a provider that does not answer is
a recorded gap unless a job in the collection graph needs it.

## Lean models

A collection-only run admits neither Lean model generation nor ESBMC. `lean` therefore starts the jobs one by one
in a normal run: first model generation and the jobs it needs, then the rest. The review jobs and all models are
off, and the command refuses to start if an enabled job would still use a model.

## Commit history

A facts run already includes the commit-history job. Use `history` for a snapshot that has no facts run. The
job reads the first-parent commits of the six months before the snapshot, and nothing newer, because the
checkout holds no later commit. It ranks files and functions by how often and how recently they changed; the
ranking orders review work and is not evidence of a flaw.

| Snapshot | Commits in the window | First-parent |
|---|---|---|
| 20.2.1 | 1,335 | 545 |
| 2026-03-05 | 1,375 | 586 |

## GitHub-style build

This repeats the C++ job of DDNet's `.github/workflows/codeql-analysis.yml`: RelWithDebInfo with antibot,
MySQL and WebSockets on, target `everything`, no network. The workflow's Python job is not repeated.

| Snapshot | Compiler | Build steps | Result |
|---|---|---|---|
| 20.2.1 | GCC 13.3.0 | 444 of 444, about 4 minutes with 4 CPUs | Client, server, antibot library and tools built, with no compiler warnings |
| 2026-03-05 | GCC 13.3.0 | 361 of 361, about 11 minutes with 4 CPUs on a busy host, including the library download | The same, with no compiler warnings |

The older snapshot has fewer steps because its source has fewer files and no `map_render` tool.

Not compiled, and therefore not scanned: `src/test` (GTest is not installed, as in the workflow),
`src/android/android_main.cpp`, and the bundled `glew`, `md5` and `zlib` sources, plus `wavpack` in
2026-03-05 (system libraries are used).
