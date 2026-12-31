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
a private GitHub repository, deletes the originals, removes temporary Docker images and gives the freed
space back to Windows.

```powershell
.\scripts\run-upkeep.ps1            # shows the runs, images and sizes; changes nothing
.\scripts\run-upkeep.ps1 -Apply     # does it
```

**It deletes nothing until you use `-Apply` or `-Schedule`.** It needs no administrator rights and no chat.

## What a pass does

1. Pack each finished run into zip files and upload them.
2. Download the uploaded files again and compare every file in them with the original.
3. Delete the original. Its reports and job records stay.
4. Remove temporary Docker images that nothing refers to.
5. Stop the Dagster stack, Docker and WSL.
6. Compact the WSL disk file.
7. Start WSL, Docker and the stack again, and check that a review could start.
8. Write a receipt: what was archived, deleted and freed.

Steps 4 to 7 run only when they are needed: when a pass has deleted a review or an image since the last
compaction, or when the disk file holds more empty space than its drive has left. A run that only fetched
feed data doesn't cause a compaction by itself.

A compaction switches WSL off for everybody on the machine. On a disk of 900 GiB it took 67 minutes.
Packing runs at about 45 MB/s, plus the upload and the download.

## Set it up once

1. Look at the list from `.\scripts\run-upkeep.ps1`.
2. Put a file named `KEEP` with a reason into each run that must stay:

   ```bash
   echo "Comparison run for the next model trial" > ~/projects/appsec-review/runs/<run-id>/KEEP
   ```

3. Look at the list again, then run it with `-Apply`.
4. Let it run by itself:

   ```powershell
   .\scripts\run-upkeep.ps1 -Schedule
   ```

   This creates the task `AppSec-Review-Upkeep` for your Windows account. The task runs every hour while you
   are signed in and **deletes without asking again**. Run it from the main checkout on a Windows drive.
   `Unregister-ScheduledTask AppSec-Review-Upkeep` removes it.

**Don't use `-Schedule` or `-Apply` on a server that reviews somebody else's source code** until the owner of the
archive has said that the run data of this target may be stored there. Run data contains copies of source code.

## First and last in a review

- **Last:** the scheduled task finds a finished run within an hour of the end of the work on the machine.
- **First:** a review start doesn't wait for a pass, except when space is short. `windows-review-intake.ps1`
  then runs an outstanding pass before it prepares the host. Otherwise it records that the pass will be done
  after this review.

Space is short when the system drive or the drive with the WSL disk file has less free space than the host
readiness check asks for (`MIN_WINDOWS_DRIVE_BYTES` in `deploy/dagster/bin/ops_readiness.py`). Both points need
`-Schedule`; without it, run `.\scripts\run-upkeep.ps1 -Apply` by hand.

A compaction that has already begun can't be interrupted. A review start then stops and says so.

## Which runs are archived

A run is archived when all of this is true:

- its log ends with `RUN_COMPLETED` as `SUCCEEDED` or `COMPLETED_WITH_GAPS`
- it has published its final report, or it only fetched feed data
- it has no `KEEP` file
- no settings file names it in `predecessor_databases`

Every other run stays, and the list says why. Failed and canceled runs stay because they can still be
resumed, and partial runs because they have no report that would describe them. To archive one anyway, name
it: `-Also <checkout>/<run-id>`.

This is checked again before each run and once more right before its originals are deleted. A `KEEP` file or a
restart during a long upload therefore still saves the run; its uploaded copy stays in the archive.

The script looks in `runs/` of every `appsec-review*` folder under `~/projects`. It never touches
`runs/metadata`, feed data, targets, worktrees, Git data or Docker volumes. Settings and host pins that still
name a run or an image also count when they lie in a Git worktree elsewhere or in another clone under
`~/projects`.

These parts stay on the machine, because later comparisons and the finding history read them:

- all files at the top of the run folder, and `ARCHIVED.json` with the address of the archive
- configuration, provenance, telemetry summary and verification results
- status, claim and gap records of all jobs
- the results of the review, report, proof, remediation and target catalog jobs

An archived run can't be resumed. The application says so and names this page.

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

- a program of an ordinary user runs in WSL
- a container outside the Dagster stack runs
- a Dagster run is active, or the stack can't be checked
- another WSL distribution runs (this blocks only the compaction)
- somebody placed a hold

The scheduled pass also waits for 15 quiet minutes before each deletion and before it stops WSL. It can't see a
chat that thinks longer than that between two commands. **If your work must not be interrupted, or Docker must
stay off, place a hold:**

```bash
mkdir -p ~/.config/appsec-review/upkeep/holds
echo "Measuring until noon" > ~/.config/appsec-review/upkeep/holds/<your name>
```

Delete the file when you are done. After a compaction, Docker and the stack are started even if they were off
before.

## After a failure

WSL, Docker and the stack are started again after every failure. If the PC itself stopped in between, the next
pass starts them first. The disk file is never attached, so nothing has to be detached.

The next pass continues an interrupted upload, unless the run has changed since, and finishes an interrupted
deletion.
After a failed compaction the scheduled pass doesn't try again by itself; run `-Apply` by hand.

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
| `$QuietMinutes` in `run-upkeep.ps1` | 15 | quiet time before a scheduled pass deletes a run or stops WSL |
| `$ConnectPauses` in `run-upkeep.ps1` | 5, 15, 30, 60 | seconds between attempts to reach WSL |
| `$DiskWaitSeconds` in `run-upkeep.ps1` | 120 | how long WSL may take to release its disk file |
| `PART_BYTES` in `run-upkeep.py` | 2,000,000,000 | size at which a new zip file starts |
| `RETRY_SECONDS` in `run-upkeep.py` | 5, 30, 120 | seconds between attempts to reach GitHub |
| `--work-dir` of `run-upkeep.py` | the Windows drive with the most free space | folder for the zip file in transit |

The upload uses the GitHub CLI sign-in of the archive account on Windows.

## Single steps

`run-upkeep.py` is the part inside WSL. It needs Python 3.10 and, for the archive, `GH_TOKEN`. Each step can be
run alone and repeated:

```bash
python3 scripts/run-upkeep.py archive            # list; add --apply to archive and delete, --quiet-minutes 15 to wait first
python3 scripts/run-upkeep.py images             # list; add --apply to remove
python3 scripts/run-upkeep.py idle --minutes 15  # exit code 3 with the reasons while in use
python3 scripts/run-upkeep.py stop
python3 scripts/run-upkeep.py start
python3 scripts/run-upkeep.py restore <run-id>
```

Only the compaction needs the Windows script.
