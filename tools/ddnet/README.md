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
| `github-scan NAME [--build-only]` | Runs GitHub's default suite and then its extended suite as separate results |

Run `config` again after `appsec-review.toml`, `snapshots.toml` or an image changes. `facts` and
`github-scan` refuse to start while another review is active, or if the source, configuration or images are
not the pinned ones. A collection-only run cannot be resumed; after a failure, start a new one.

## Facts run

Model settings, the OWASP assessment and GitHub enrichment are off. The model connectivity job still asks
each configured provider which models it serves. In a collection-only run, a provider that does not answer is
a recorded gap unless a job in the collection graph needs it.

## GitHub-style build

This repeats the C++ job of DDNet's `.github/workflows/codeql-analysis.yml`: RelWithDebInfo with antibot,
MySQL and WebSockets on, target `everything`, no network. The workflow's Python job is not repeated.

| Snapshot | Compiler | Build steps | Result |
|---|---|---|---|
| 20.2.1 | GCC 13.3.0 | 444 of 444, about 4 minutes with 4 CPUs | Client, server, antibot library and tools built, with no compiler warnings |

Not compiled, and therefore not scanned: `src/test` (GTest is not installed, as in the workflow),
`src/android/android_main.cpp`, and the bundled `glew`, `md5` and `zlib` sources (system libraries are used).
