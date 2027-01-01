---
title: "Run archive and disk upkeep"
kind: "operations"
subsystem: "testing and operations"
status: "current"
jobs: []
last reconciled: "1504ebf454934d1e343cb088277c863cc4bb6d91"
---
# Run archive and disk upkeep

`scripts\run-upkeep.ps1` keeps a Windows review host ready for the next review. It stores finished runs in
a private GitHub repository, deletes the originals, deletes old test output, removes temporary Docker images and
gives the freed space back to Windows.

```powershell
.\scripts\run-upkeep.ps1            # shows the runs, test folders, images and sizes; changes nothing
.\scripts\run-upkeep.ps1 -Apply     # does it
.\scripts\run-upkeep.ps1 -Compact   # only compacts the WSL disk; deletes nothing
```

**It deletes nothing until you use `-Apply` or `-Schedule`.** It uploads no review until you have
[allowed its product](#set-it-up-once). It needs no administrator rights and no chat.

## What a pass does

1. Pack each finished run into zip files and upload them.
2. Download the uploaded files again and compare every file in them with the original.
3. Delete the original. Its reports and job records stay.
4. Delete [old test output](#which-test-folders-are-deleted) in the checkouts. It isn't archived.
5. Remove temporary Docker images that [nothing refers to](#which-images-are-removed).
6. Stop the Dagster stack, Docker and WSL.
7. Compact the WSL disk file.
8. Start WSL, Docker and the stack again, and check that a review could start.
9. Write a receipt: what was archived, deleted and freed.

Steps 5 to 8 run only when they are needed: when a pass has deleted a review or an image since the last
compaction, or when the disk file holds more empty space than its drive has left. Feed data and test output don't
cause a compaction by themselves. Otherwise WSL would go off again and again for small amounts.

`-Compact` does only steps 6 to 9, whether they are needed or not. It archives nothing, deletes no run, test folder
or image, and needs none of the settings below. It refuses while WSL is in use, like a full pass.

A full pass leaves the machine ready for a review, so it also starts Docker and a stack that were off before.
`-Compact` starts only what ran before. If the stack was off, the receipt says `not checked` for
`review_could_start`. In both cases `wsl_disk_readable` says whether WSL started and could read its disk.

A compaction switches WSL off for everybody on the machine. On a disk of 900 GiB it took 67 minutes. It needs no
additional space on the drive: it moves blocks inside the disk file and then shortens the file.
Packing runs at about 45 MB/s, plus the upload and the download.

## Set it up once

1. Sign in on Windows as the archive account. The sign-in inside a chat doesn't count: the scheduled task can't
   use it.

   ```powershell
   gh auth login --hostname github.com
   ```

2. In WSL, list the products whose run data may leave this machine, one per line. A product is the name of the
   target folder, and of the product folder if the run lies in `runs/<product>/`:

   ```bash
   mkdir -p ~/.config/appsec-review/upkeep
   echo "my-target-1.0" >> ~/.config/appsec-review/upkeep/products
   ```

   **Run data contains copies of source code.** List a product only when its owner has said that this data may be
   stored in the archive. Reviews of all other products stay here.
3. List the folders outside the checkouts whose scripts or notes use runs, test folders or images, one per line, in
   `reference-folders`. Every run, test folder or image named in them, and every run or test folder that a link in
   them leads to, stays. The file must exist, so that nobody forgets this step. If there are no such folders, leave
   it empty:

   ```bash
   touch ~/.config/appsec-review/upkeep/reference-folders
   ```

4. Look at the list from `.\scripts\run-upkeep.ps1`. Put a file named `KEEP` with a reason into each run or test
   folder that must stay for another reason:

   ```bash
   echo "Comparison run for the next model trial" > ~/projects/appsec-review/runs/<run-id>/KEEP
   ```

5. Look at the list again, then run it with `-Apply`.
6. Let it run by itself:

   ```powershell
   .\scripts\run-upkeep.ps1 -Schedule
   ```

   This creates the task `AppSec-Review-Upkeep` for your Windows account. The task runs every hour while you
   are signed in and **deletes without asking again**. Run it from the main checkout on a Windows drive.
   `Unregister-ScheduledTask AppSec-Review-Upkeep` removes it.

**On a server that reviews somebody else's source code**, leave `products` empty and don't use `-Schedule` until
the owner of the archive has decided about this target.

## First and last in a review

- **Last:** the scheduled task finds a finished run within an hour of the end of the work on the machine.
- **First:** a review start doesn't wait for a pass, except when space is short. `windows-review-intake.ps1`
  then says `WAITING FOR SPACE` and runs an outstanding pass before it prepares the host. It leaves the run alone
  that is about to be restarted. If that ID exists more than once and `-Product` doesn't say which run is meant,
  no pass is done and the review starts. When space is not short, it records that the pass will be done after this
  review.

Space is short when the system drive or the drive with the WSL disk file has less free space than the host
readiness check asks for (`MIN_WINDOWS_DRIVE_BYTES` in `deploy/dagster/bin/ops_readiness.py`). Both points need
`-Schedule`; without it, run `.\scripts\run-upkeep.ps1 -Apply` by hand.

A compaction that has already begun can't be interrupted. A review start then stops and says so.

## Which runs are archived

A run is archived when all of this is true:

- its log ends with `RUN_COMPLETED` as `SUCCEEDED` or `COMPLETED_WITH_GAPS`
- it has published its final report, or it only fetched feed data
- its product is listed in `products`; a run that only fetched feed data needs no entry
- it has no `KEEP` file
- no settings file names it in `predecessor_databases`
- the frozen configuration of no other run on this machine names it
- nothing in the `reference-folders` names it or links to it. There is one exception for copies of this
  repository, because its files in `docs`, `src` and `tests` use run IDs as examples: a line doesn't count if this
  checkout has the same line in the same file and the ID isn't part of a path in it

Every other run stays, and the list says why. Failed and canceled runs stay because they can still be
resumed, and partial runs because they have no report that would describe them. To archive one anyway, name
it: `-Also <checkout>/<run-id>`. That skips only the first two points. `-Except <run-id>` leaves a run alone for
this pass. Both must name exactly one existing run; otherwise the pass fails before it changes anything.

This is checked again before each run and once more right before its originals are deleted. A `KEEP` file or a
restart during a long upload therefore still saves the run; its uploaded copy stays in the archive. If the run
has changed since, the next pass stores it again as a second release with the name of the checkout at the end.

The script archives only runs in `runs/` of the `appsec-review*` folders under `~/projects`. It never touches
`runs/metadata`, feed data, targets, Git data or Docker volumes, and in worktrees and other clones it deletes only
test output.

What still names a run or an image counts in **every checkout** on this machine:

- the `appsec-review*` folders under `~/projects`, and every other folder there with a `containers/catalog.toml`
- every clone or copy of this repository anywhere in the home folder, recognized by its folder `src/appsec_review`
- all Git worktrees of these, wherever they are

The home folder is searched again each time, so a new clone counts at once. Only folder names are read for that,
which takes about two seconds and hardly any memory. Folders named like a run are left out. Folders that you
can't open are passed over without a message, because none of your runs can use what is in them. List a clone or
copy outside the home folder in `reference-folders`.

Otherwise the pass stops when it can't look everywhere, for example because a `runs` folder is a link or can't be
read, or because a copied worktree points to a repository that no longer exists. The message names the folder;
repair or delete it.

These parts stay on the machine, because later comparisons and the finding history read them:

- all files at the top of the run folder, and `ARCHIVED.json` with the address of the archive
- configuration, provenance, telemetry summary and verification results
- status, claim and gap records of all jobs
- the results of the review, report, proof, remediation and target catalog jobs

An archived run can't be resumed. Commands that evaluate a run refuse it too and name this page, because what is
left would look like a review that found nothing.

## Which test folders are deleted

Each run of `pytest` writes its files to `test/tmp/<name>`. Such a folder is deleted, without a copy, when all of
this is true:

- directly in it lie only the numbered folders that pytest creates for each test, the links to them, the folders of
  parallel workers, and what the fixtures of this repository share. One other file or folder there, for example a
  note or a `KEEP` file, saves the whole folder
- nothing in it changed for 24 hours. The longest test session measured here took 47 minutes, so no session is still
  running then. The day also leaves time to look at a failed test
- Git ignores it, and no file in it is tracked
- neither it nor `test/tmp` is a link
- no process works in it, has a file in it open or names it in its command, and no disk is mounted in it
- nothing in the `reference-folders` and no frozen configuration of an unarchived run names it or links to it. The
  name counts in every checkout and must be written out: `test/tmp/$name` in a script protects nothing

If one of these points can't be checked, the folder stays, and the list says why.

The script looks in [every checkout](#which-runs-are-archived). The small files next to the folders stay, because
they hold the results and times of the tests. Folders with other content stay until somebody deletes them by hand;
the list shows their sizes. To clean up a single checkout right after a test, use `scripts/clean-temp.sh`.

## Which images are removed

Only untagged images, replaced copies (`<tag>-replaced-<ID>`) and images that a review built for its target. Such
an image stays when a container uses it or when its tag or the first 12 digits of its ID appear in one of these
places:

- any file of [every checkout](#which-runs-are-archived). Files that Git ignores count in `deploy/dagster`,
  `docs/tasks`, `docs/walks`, `test/acceptance`, `data/development` and directly in `data`
- the settings files that `APPSEC_REVIEW_HOST_PINS` or `APPSEC_REVIEW_EXCLUSIONS_FILE` points to
- the frozen configuration of an unarchived run
- any file in the `reference-folders`

If one of these files can't be read, no image is removed. Always kept are the newest replaced copy of each image,
so that you can go back to it, and every `-candidate`. With many worktrees the search takes a few minutes.

The script talks only to the Docker engine inside this WSL distribution, whatever Docker context is selected.

## Where the archive is

The archive repository is private and belongs to the account in `ALLOWED_OWNER`. The script checks owner and
visibility before every upload and refuses any other repository.

- `README.md` lists all runs.
- `runs/<product>/<run-id>/README.md` holds the analysis: target, commit, models, dates, cost, counts,
  confirmed findings, known limits, zip files with checksums, and the restore command. It is built from the
  reports of the run, without a model.
- The release `<product>-<run-id>` holds the zip files. Each covers one job or one data folder, opens by
  itself and stays below GitHub's limit of 2 GiB. Larger parts continue in `.part-2.zip` and so on.

**Never copy these pages into this repository; it is public.**

Before packing, the script searches every file for the passwords and tokens stored on this machine and for
GitHub tokens. If it finds one, it deletes the draft release, puts a `KEEP` file into the run and goes on with
the next run. It doesn't look inside compressed files.

## When it refuses

A pass refuses, says why and changes nothing while

- a program runs in WSL that is neither part of the system nor of this pass; that includes background programs of
  the same terminal and a pipe such as `| tee`
- a container outside the Dagster stack runs
- a Dagster run is active
- another WSL distribution runs (this blocks only the compaction)
- somebody placed a hold
- the file `reference-folders` doesn't exist; this also applies to `run-upkeep.py tests --apply` and
  `run-upkeep.py images --apply`
- one of these points can't be checked

It checks this before it searches the runs and test folders, so an hourly pass doesn't slow down a running review.

It also waits for 15 quiet minutes before each deletion and before the disk pass, and checks once more right before
it shuts down WSL. When you start it by hand and know that nobody works in WSL, `-QuietMinutes 0` skips the wait,
but not the checks. If the last check refuses, the stack has already been stopped and is started again.

Some programs, for example the Copilot app, start WSL again as soon as it is shut down. If one of them is faster
than the compaction, the pass repeats the last check and shuts WSL down again, up to five times. Once the
compaction has the disk file, WSL can't start until it is finished; such a program shows errors meanwhile.

The script can't see a chat that thinks longer than that between two commands. **If your work
must not be interrupted, or Docker must stay off, place a hold:**

```bash
mkdir -p ~/.config/appsec-review/upkeep/holds
echo "Measuring until noon" > ~/.config/appsec-review/upkeep/holds/<your name>
```

Delete the file when you are done.

## After a failure

What the pass stopped is started again after every failure. The disk file is never attached, so nothing has to be
detached.

**After a power cut or restart during a compaction, Docker and the stack may stay off until the next pass.** The
scheduled task does that within an hour after you sign in. Without the task, run the script again with `-Apply` or
`-Compact`. Both first start what the cut-off pass was going to start. Every other call only says that an earlier
pass was cut off.

Before the pass starts anything, it checks that no review is active, and it leaves a stack alone that is already
running. If it can't tell, it starts nothing and refuses. That happens when only a part of the stack runs: look at
`scripts/stack-status.sh` and start the stack yourself with `scripts/stack-start.sh`. If the start fails, the pass
ends there and the next one tries again.

The next pass continues an interrupted upload, unless the run has changed since. It also finishes an interrupted
deletion, unless the run has a `KEEP` file by now. It then deletes only files that are in the archive with the
same content. Everything else stays; the output, the receipt and `not_archived` in `ARCHIVED.json` name it.

After a failed compaction the scheduled pass doesn't try again by itself; run `-Compact` by hand.

Receipts are in `%LOCALAPPDATA%\AppSecReview\upkeep`. `last-check.json` is the latest pass that changed
nothing. Exit codes: 0 done, 1 failed, 3 refused.

If `wsl.exe` reports `Wsl/Service/0x8007274c` and `dmesg` in WSL shows `page allocation failure: order:7`, the
memory of WSL is too fragmented for a new connection. The pass then fails without a change. Give WSL more
memory in `.wslconfig` or restart it.

## Restore a run

```powershell
.\scripts\run-upkeep.ps1 -Restore <run-id>
.\scripts\run-upkeep.ps1 -Restore <product>-<run-id> -Into ~/restored/<run-id>
```

The first form puts the deleted files back in place, so the run can be resumed again. The second works on any
machine with access to the archive. Both check every file against its checksum. A restored run gets a `KEEP`
file; delete it when the run may go again.

For a single part, download its zip file from the release and open it.

## Settings

| Setting | Default | Meaning |
| --- | --- | --- |
| `-Distro` | the default distribution | WSL distribution; the disk file is read from its Windows registry entry |
| `-Projects` | `~/projects` | folder with the checkouts |
| `-Repository` | `appsec-review-run-data` of the archive account | archive repository |
| `products` in `~/.config/appsec-review/upkeep` (WSL) | none | products whose run data may be uploaded |
| `reference-folders` in the same folder | must exist, may be empty | other folders that use runs, test folders or images |
| `-QuietMinutes` | 15 | quiet time before a pass deletes something or stops WSL |
| `$ConnectPauses` in `run-upkeep.ps1` | 5, 15, 30, 60 | seconds between attempts to reach WSL |
| `$DiskWaitSeconds` in `run-upkeep.ps1` | 120 | how long WSL may take to release its disk file |
| `$ShutdownTries` in `run-upkeep.ps1` | 5 | how often WSL is shut down when another program starts it again |
| `TEST_HOURS` in `run-upkeep.py` | 24 | hours without a change after which test output is deleted |
| `PART_BYTES` in `run-upkeep.py` | 2,000,000,000 | size at which a new zip file starts |
| `RETRY_SECONDS` in `run-upkeep.py` | 5, 30, 120 | seconds between attempts to reach GitHub |
| `--work-dir` of `run-upkeep.py` | the Windows drive with the most free space | folder for the zip file in transit |

The upload uses the GitHub CLI sign-in of the archive account on Windows, or `GH_TOKEN` if there is none. The
compaction needs write access to the disk file. If the distribution was imported with administrator rights, your
account may not have it; the pass then reports the compaction as failed.

Windows shows a WSL distribution only while its user's profile is loaded. Start the script signed in or from a
scheduled task of that user; a remote start through WMI ends with an error that says so.

## Single steps

`run-upkeep.py` is the part inside WSL. It needs Python 3.10 and, for the archive, `GH_TOKEN`. Each step can be
run alone and repeated:

```bash
python3 scripts/run-upkeep.py archive            # list; add --apply to archive and delete
python3 scripts/run-upkeep.py tests              # list; add --apply to delete
python3 scripts/run-upkeep.py images             # list; add --apply to remove
python3 scripts/run-upkeep.py idle --minutes 15  # exit code 3 with the reasons while in use
python3 scripts/run-upkeep.py stop
python3 scripts/run-upkeep.py start              # refuses while a review is active; --check only checks
python3 scripts/run-upkeep.py restore <run-id>
```

Only the compaction needs the Windows script.

**To let only an approved list go**, give `archive`, `tests` or `images` a file with `--only`:

```bash
python3 scripts/run-upkeep.py tests --only ~/approved.txt            # list; add --apply to delete
```

The file has one name per line, and `#` starts a comment. Copy the names from the approved list:

- a run as `<checkout>/<run-id>`
- a test folder as its full path
- an image as its full ID, with `sha256:`

A run, folder or image goes only if the file names it and all rules above still allow it. Everything that became
ready since the approval stays, and the list says so. An unfinished run also needs `--also`. An empty file lets
nothing go.

A single step differs from a full pass in three ways: `images` doesn't wait for quiet minutes, so run `idle` first;
no receipt is written; and an unreachable WSL isn't tried again.
