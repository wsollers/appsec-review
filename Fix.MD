# Fix: the Titan index export is stopped for low memory before it is published

Written 2026-12-31 on the Windows host HAL5000 (64 GB of memory).

## The problem

`peelf-index` builds the 17 GB SQLite index for Titan. While it validates the finished database, a low-memory safeguard
ends it, so the index is never published and Titan can't use it. The run's own report found no damaged database and no
leak in the tool, and it blamed up to 14.6 GiB of "active file cache" in Windows.

## The cause

**The safeguard measures the memory of the whole machine, and the machine has none to spare. The export is stopped for
memory that it doesn't hold.**

1. The only safeguard that the `exe_viewer` repository names is a "12 GiB system physical/commit headroom guard"
   (`docs/reports/2026-12-28-index-diagnostics.md`). That report says of an earlier stop: "The stop measured shared-host
   headroom, not the exporter's private memory."
2. This host is at that line with no export running. Measured on 2026-12-31: 142.6 of 150.9 GiB were promised to programs,
   Windows could promise between 6.7 and 21 GiB more from one minute to the next, and 12.0 GiB of memory were available.
   Chrome held 45.6 GiB, Python 22.8 GiB (one `librarian mcp` process with 10.7 GiB and another Python process with
   10.2 GiB), Lean 16.6 GiB and WSL 13.6 GiB.
3. The tool can't hold much in its last stage. Its SQLite cache is 16 MB (`PRAGMA cache_size=-16384`), temporary data goes
   to files, and it doesn't map the database into memory. An earlier export peaked at 1.1 GB of working set.
4. The last stage does read and write a lot. After the merge it reads the whole database about five times: SQLite's
   integrity check, the foreign-key check, the counts, the logical digest, and one SHA-256 pass over the file. Each shard is
   hashed three times before that. All of it goes through the Windows file cache. So the numbers of the whole machine move by gigabytes
   while the tool's own memory stays small, and a guard 12 GiB above zero on a machine with 12 GiB available sees every
   one of those moves.

File cache is memory that Windows gives back when a program asks for it. It is no reason to stop a build.
`job_linked_binary_index` in this repository already follows that rule: it checks the host only before an export starts,
and it counts what Windows can still promise to programs, not the "available" number
([docs](docs/operations/job_linked_binary_index.md#settings)).

### How sure this is

I did not have the Titan run: not its log, not its staged database and not the guard script. None of them are in the
repositories or the scratch folders of this host. So the cause is what the code and the measurements below support, and
the 14.6 GiB figure and the claim that a process grew past 30 GB are not confirmed. The script in Fix 1 records both, so
the next run settles it.

I tried to make Windows hold the tool's file data as memory in use, and could not. Each test used a file of 2 or 3 GiB on
`F:` and the same kind of reads and writes as the tool:

| What was done | Memory in use by the system cache | Available memory |
|---|---|---|
| All 4 KB pages read in random order, file kept open | no change | no change |
| The file read from start to end in 64 KB pieces | no change | no change |
| Written and read back through one read/write handle | no change | 0.6 GiB less until the data was on disk |
| Written to a file opened like an SQLite temporary file | no change | no change |
| The file mapped into the process and every page touched | no change | 1.4 GiB less, and the process grew by 2 GiB |
| The file read without the cache (Fix 2) | no change | no change |

The data that was read went to the standby list, which Windows counts as available. Only a mapped file showed up as
memory of the process, and the tool doesn't map files. These tests ran while the host had 12 GiB available. A host with
much more free memory may keep more file data in use before it trims it, so the tests don't rule the report out.

## The fix

1. **Change what stops the export** (Fix 1). Stop it for its own private memory, or when Windows can promise almost
   nothing more. Never stop it for file cache or for the "available" number. This is the fix for the stop.
2. **Hash files past the cache** (Fix 2). The SHA-256 passes then leave no file data in memory at all. This takes 17 GB of
   cache traffic out of the last stage, and three times the size of each shard before it. It makes any guard's numbers steadier.
   It doesn't replace Fix 1.
3. **Give the host room before a long export** (below). With 142 of 151 GiB promised, any large job on this host can fail
   for reasons that have nothing to do with it.

## Fix 1: run the export under a guard that measures the export

Save this as `Watch-Export.ps1`. It needs PowerShell 7. It starts the tool, writes one line every five seconds with the
memory of the tool next to the memory of the machine, and stops the tool in two cases only:

- the tool's own private memory is above `-ProcessLimitGiB` (default 16), or
- Windows can promise less than `-CommitFloorGiB` (default 2) for `-FloorSamples` samples in a row (default 6).

```powershell
#requires -Version 7
<#
Runs one command (the peelf-index export) and records, every few seconds, the memory of that process next to the
memory of the whole machine. It stops the command only for memory that the command itself holds, or when Windows can
promise no more memory to anyone. File cache never stops it: Windows gives that memory back on demand.

Example:
  pwsh -NoProfile -File Watch-Export.ps1 -Log D:\titan\memory.csv -Tool C:\peelf\bin\peelf-index.exe -ToolArguments `
      'export --mode audit --image D:\titan\game.exe --debug D:\titan\game.pdb --output D:\titan\index --threads 8 --timings phases'
#>
param(
    [Parameter(Mandatory)][string]$Tool,
    [Parameter(Mandatory)][string]$Log,
    # The command is stopped when its own private memory passes this.
    [double]$ProcessLimitGiB = 16,
    # The command is stopped when Windows can promise less than this, that many samples in a row.
    [double]$CommitFloorGiB = 2,
    [int]$FloorSamples = 6,
    [int]$SampleSeconds = 5,
    # Everything after the tool's name, as one string. Put double quotes around a path with spaces.
    [string]$ToolArguments = ''
)
$ErrorActionPreference = 'Stop'
$GiB = 1GB

$null = New-Item -ItemType Directory -Force -Path (Split-Path -Parent ([IO.Path]::GetFullPath($Log)))
$stderr = [IO.Path]::ChangeExtension($Log, '.stderr.log')
$start = @{ FilePath = $Tool; PassThru = $true; NoNewWindow = $true; RedirectStandardError = $stderr }
if ($ToolArguments) { $start.ArgumentList = $ToolArguments }
$process = Start-Process @start
$null = $process.Handle     # without this, the exit code is lost when the process ends

'time,phase,process_private_gib,process_working_set_gib,available_gib,commit_free_gib,system_cache_resident_gib,standby_gib,modified_gib' |
    Set-Content -LiteralPath $Log -Encoding utf8
$peak = @{ private = 0.0; cache = 0.0; modified = 0.0 }
$least = @{ available = [double]::MaxValue; commit = [double]::MaxValue }
$below, $stopped = 0, ''
while (-not $process.WaitForExit($SampleSeconds * 1000)) {
    $process.Refresh()
    $memory = Get-CimInstance Win32_PerfRawData_PerfOS_Memory
    $phase = ''
    if (Test-Path -LiteralPath $stderr) {
        $last = Get-Content -LiteralPath $stderr -Tail 40 | Where-Object { $_ -match '"phase":"([^"]+)"' } | Select-Object -Last 1
        if ($last -match '"phase":"([^"]+)"') { $phase = "after $($Matches[1])" }
    }
    $private = $process.PrivateMemorySize64 / $GiB
    $commitFree = ($memory.CommitLimit - $memory.CommittedBytes) / $GiB
    $standby = ($memory.StandbyCacheCoreBytes + $memory.StandbyCacheNormalPriorityBytes + $memory.StandbyCacheReserveBytes) / $GiB
    $row = '{0:s},{1},{2:F2},{3:F2},{4:F2},{5:F2},{6:F2},{7:F2},{8:F2}' -f (Get-Date), $phase, $private,
        ($process.WorkingSet64 / $GiB), ($memory.AvailableBytes / $GiB), $commitFree,
        ($memory.SystemCacheResidentBytes / $GiB), $standby, ($memory.ModifiedPageListBytes / $GiB)
    Add-Content -LiteralPath $Log -Value $row
    $peak.private = [Math]::Max($peak.private, $private)
    $peak.cache = [Math]::Max($peak.cache, $memory.SystemCacheResidentBytes / $GiB)
    $peak.modified = [Math]::Max($peak.modified, $memory.ModifiedPageListBytes / $GiB)
    $least.available = [Math]::Min($least.available, $memory.AvailableBytes / $GiB)
    $least.commit = [Math]::Min($least.commit, $commitFree)
    $below = if ($commitFree -lt $CommitFloorGiB) { $below + 1 } else { 0 }
    if ($private -gt $ProcessLimitGiB) {
        $stopped = 'the command itself held {0:F1} GiB of private memory, more than {1} GiB' -f $private, $ProcessLimitGiB
    } elseif ($below -ge $FloorSamples) {
        $stopped = 'Windows could promise less than {0} GiB for {1} samples in a row' -f $CommitFloorGiB, $FloorSamples
    }
    if ($stopped) {
        Stop-Process -Id $process.Id -Force
        $process.WaitForExit()
        break
    }
}
$code = if ($stopped) { 90 } else { $process.ExitCode }
'exit code {0}{1}' -f $code, $(if ($stopped) { ", stopped: $stopped" }) | Write-Host
'peak private memory of the command {0:F2} GiB | least available {1:F2} GiB | least commit free {2:F2} GiB' -f $peak.private, $least.available, $least.commit | Write-Host
'peak system cache in use {0:F2} GiB | peak modified pages {1:F2} GiB | samples in {2}' -f $peak.cache, $peak.modified, $Log | Write-Host
exit $code
```

### Run it

Use a new output folder: the tool refuses one that has an index, a manifest or a staging folder. Remove what the stopped
attempts left first (`index.sqlite.stage` and the `.stage` folders of the shards).

```powershell
pwsh -NoProfile -File Watch-Export.ps1 -Log D:\titan\memory.csv -Tool C:\peelf\bin\peelf-index.exe -ToolArguments 'export --mode audit --image D:\titan\game.exe --debug D:\titan\game.pdb --output D:\titan\index --threads 8 --timings phases'
```

The paths are examples. `--timings phases` makes the tool name each finished stage on stderr, and the script copies the
last name into the `phase` column. The script ends with the tool's exit code: 0 for a complete index, 3 for a finished
index with gaps, 90 if the script stopped it. The tool's stderr is in the `.stderr.log` file beside the log.

### Read the log

| What the log shows | What it means | What to do |
|---|---|---|
| `process_private_gib` stays small, `system_cache_resident_gib` or `modified_gib` rises | Windows holds file data, as the report said. It gives this back on demand. | Nothing. The export finishes. Apply Fix 2 to make it smaller. |
| `process_private_gib` rises by gigabytes | The tool or SQLite holds the memory. The report was wrong about the leak. | The `phase` column names the stage. Look there in `exe_viewer/apps/index/src`. |
| `commit_free_gib` is low from the first line | Other programs hold the memory. | Give the host room, below. |

### What was tested

The script ran three times on HAL5000 against a stand-in program: it passed the exit code 3 through, recorded one line every
two seconds with the right private memory (0.30 GiB for a program that held 300 MiB), and stopped a program that held
600 MiB under a limit of 0.25 GiB with exit code 90. It has not run against `peelf-index`, because no build of it is on
this host.

## Fix 2: hash files without the file cache

In `exe_viewer`, `apps/index/src/database.cpp`. The tool hashes the finished index once, and each shard three times, with
`file_digest`, which reads through the file cache. On Windows this version reads past it. The hunks have no line numbers:
place each by the lines around it.

```diff
--- a/apps/index/src/database.cpp
+++ b/apps/index/src/database.cpp
@@
 #include <fstream>
 #include <limits>
+
+#ifdef _WIN32
+#ifndef NOMINMAX
+#define NOMINMAX
+#endif
+#ifndef WIN32_LEAN_AND_MEAN
+#define WIN32_LEAN_AND_MEAN
+#endif
+#include <windows.h>
+#endif
@@
 namespace peelf::index {
 namespace {
 void check(int result, sqlite3* db) {
     if (result != SQLITE_OK)
         throw std::runtime_error(db ? sqlite3_errmsg(db) : sqlite3_errstr(result));
 }
+
+#ifdef _WIN32
+struct FileHandle {
+    HANDLE value{INVALID_HANDLE_VALUE};
+    ~FileHandle() {
+        if (value != INVALID_HANDLE_VALUE)
+            ::CloseHandle(value);
+    }
+};
+struct PageBuffer {
+    void* value{};
+    ~PageBuffer() {
+        if (value)
+            ::VirtualFree(value, 0, MEM_RELEASE);
+    }
+};
+#endif
 } // namespace
@@
+#ifdef _WIN32
+// Reads past the system file cache. A buffered pass over a multi-gigabyte database leaves the
+// whole file in the cache and pushes out what the build still needs.
+std::string file_digest(const fs::path& path) {
+    constexpr DWORD block = 4u << 20; // a multiple of every sector size, as unbuffered reads need
+    const FileHandle file{::CreateFileW(path.c_str(), GENERIC_READ,
+                                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
+                                        nullptr, OPEN_EXISTING,
+                                        FILE_FLAG_NO_BUFFERING | FILE_FLAG_SEQUENTIAL_SCAN, nullptr)};
+    if (file.value == INVALID_HANDLE_VALUE)
+        throw std::runtime_error("cannot open input for hashing");
+    // VirtualAlloc returns page-aligned memory, which satisfies the sector alignment.
+    const PageBuffer buffer{::VirtualAlloc(nullptr, block, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)};
+    if (!buffer.value)
+        throw std::bad_alloc();
+    Sha256Hasher hash;
+    for (;;) {
+        DWORD count{};
+        if (!::ReadFile(file.value, buffer.value, block, &count, nullptr)) {
+            if (::GetLastError() == ERROR_HANDLE_EOF)
+                break;
+            throw std::runtime_error("input read error while hashing");
+        }
+        if (count == 0)
+            break;
+        hash.update(std::string_view(static_cast<const char*>(buffer.value), count));
+    }
+    return hash.finalize_hex();
+}
+#else
 std::string file_digest(const fs::path& path) {
     std::ifstream file(path, std::ios::binary);
     if (!file)
         throw std::runtime_error("cannot open input for hashing");
     Sha256Hasher hash;
     std::array<char, 65536> buffer;
     while (file.read(buffer.data(), buffer.size()) || file.gcount())
         hash.update(std::string_view(buffer.data(), static_cast<std::size_t>(file.gcount())));
     if (file.bad() || !file.eof())
         throw std::runtime_error("input read error while hashing");
     return hash.finalize_hex();
 }
+#endif
```

### Apply and test it

The patch is **not applied** to `exe_viewer`. That repository wants tests with every change and its whole CTest suite
passed before a merge, and it has not been pushed for this.

1. Make the change on a branch of `exe_viewer`, and add `#include <new>` if `std::bad_alloc` isn't found.
2. Add a unit test that hashes files of 0, 1, 4096, 4194304, 4194305 and 10485883 bytes and compares with known
   SHA-256 values, and one that hashes a file that another handle holds open for reading and writing.
3. Build and run the suite:

   ```powershell
   cmake --preset msvc-debug -DPEELF_BUILD_GUI=OFF
   ```

   ```powershell
   cmake --build --preset msvc-debug
   ```

   ```powershell
   ctest --test-dir out/build/msvc-debug -C Debug --output-on-failure
   ```

4. A new `peelf-index.exe` needs a new image and the three settings that `build-image.ps1` prints, before
   `job_linked_binary_index` uses it ([the image](containers/tools/peelf-index/README.md)).

### What was tested

The reading loop was compiled alone with MSVC (Visual Studio 18, `/std:c++latest /W4`, no warnings), with a SHA-256 from
Windows in place of `Sha256Hasher`. Its hashes equalled those of `Get-FileHash` for the six sizes above and for a file
held open for reading and writing by another handle, and a missing file gave the error. Reading 2 GiB this way took under
a second and left the cache and the available memory unchanged. It has not been built inside `exe_viewer`, and the Linux
branch is the code as it is now.

### What this doesn't change

SQLite's own checks still read the database through the cache: `PRAGMA integrity_check`, `PRAGMA foreign_key_check`, the
counts and the logical digest. In the tests above such reads didn't lower the available memory. If the log of Fix 1 shows
that they do on a full-size run, the next step is to give the validating connection a larger cache of its own and open
it without the system cache. Don't do that before the log asks for it: it makes the integrity check much slower, about
12,600 reads of 4 KB a second on `F:` without the cache.

## Give the host room before a long export

```powershell
$os = Get-CimInstance Win32_OperatingSystem; 'commit free {0:N1} GiB, available {1:N1} GiB' -f ($os.FreeVirtualMemory / 1MB), ($os.FreePhysicalMemory / 1MB)
```

```powershell
Get-Process | Group-Object ProcessName | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Count = $_.Count; PrivateGiB = [math]::Round(($_.Group | Measure-Object PrivateMemorySize64 -Sum).Sum / 1GB, 1) } } | Sort-Object PrivateGiB -Descending | Select-Object -First 10
```

On 2026-12-31 four `librarian mcp` processes ran, one of them with 10.7 GiB, beside ten Lean processes and 180 Chrome
processes. Close what isn't needed until the first command shows at least 20 GiB of commit free. Nothing was
stopped while this was written.

## What is still open

- Where the Titan run and its guard script are. The guard that stopped it should be replaced by the script of Fix 1, or
  changed to the same two rules.
- One full Titan export under that script. Its log confirms or corrects the cause above.
- Fix 2 in `exe_viewer`: apply, test, merge, and build a new tool image.
