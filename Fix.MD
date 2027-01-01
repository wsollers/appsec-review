# Fix: the Titan index export is stopped for low memory before it is published

Second version, 2027-01-01. It replaces the version of 2026-12-31, which was written without the run's data and named the
wrong guard. The data is now in `exe_viewer`, commit `3711d1c`:
`docs/reports/2026-12-31-sqlite-publication-stop.mmd` and
`docs/reports/2026-12-31-sqlite-validation-investigation-prompt.md`. Measurements marked "HAL5000" were made for this
document on a Windows 11 PC with 64 GB of memory.

## The problem

`peelf-index` built and committed the 17.11 GB database for Titan (75 images, 6 threads, 8 shards). In the `validate`
stage that follows, a watchdog outside the tool ended it on one sample with less than 1.5 GiB of memory available. That
was 582 seconds into the stage, at about 2,232 seconds. No manifest was written, so there is no index that a reader accepts.

## The cause

**SQLite's integrity check reads the database through the Windows file cache, and Windows counts the pages it reads as
memory in use for as long as it keeps them in the cache's working set. The tool holds none of that memory, but the
watchdog measures the whole machine.**

What the server recorded during `validate` (from the report, in GiB):

| | At the start | At the last logged sample |
|---|---:|---:|
| Available | 13.3 | 1.6 |
| System cache in use (`Cache Bytes`) | 1.19 | 13.41 |
| Standby | 12.92 | 1.58 |
| Private memory of the exporter | about 0.05 | about 0.05 |
| Memory promised to programs | 49.2 | 49.3 |

1. **It is not a leak in the tool or in SQLite.** The exporter held about 0.05 GiB in this stage, and 0.91 GiB at its peak
   in the whole run. No process reached gigabytes, and none came near 30 GB. The figure 31.8 in the report is the working
   set of the replay process in MiB.
2. **Every page that the check reads ends up in use.** It goes into the working set of the system cache, whether it
   came from the standby list, which counts as available, or from the disk. The cache rose by 12.2 GiB while standby fell
   by 11.3 GiB. The log can't say which file each page belongs to, and the database is larger than the memory that was
   available, so a check that reads all of it this way can take nearly all of that memory.
3. **The integrity check is the statement that does it.** On the PC in the report, `PRAGMA integrity_check` alone on a
   17.08 GB index took the cache to 14.58 and 14.79 GiB with a process of 32 to 40 MiB, and `PRAGMA foreign_key_check`
   after it stayed near 1 GiB. The server's log doesn't say which statement ran when it was stopped, so for that run this
   is the likely statement, not a recorded one.
4. **It scales with the database.** HAL5000, same SQLite version 3.50.4, a database of 1.94 GiB, read the exporter's way:
   the cache in use rose by 1.4 to 1.6 GiB in each of three runs, with a process of 0.03 GiB.
5. **Windows gives the pages back, but late.** On the PC it took them out of the working set while the check still ran.
   On the server it had not done so when 1.6 GiB were left. The watchdog acted on its first low sample.

### What the first version had wrong

- It named a 12 GiB headroom guard from an older report. The watchdog of this run stops at 1.5 GiB available, on one sample.
- It described HAL5000's own shortage of memory as part of the cause. That host is not the server.
- It said the cache growth could not be reproduced. Plain file reads of 2 to 3 GiB didn't show it. SQLite's integrity
  check on a real database does.
- It put the hashing change (now Fix 3) near the top. The file hash had not started when the run was stopped.

## The fix

1. **Fix 1, in the tool: read the committed database through a mapping, under a limit on the tool's own working set.**
   Then the pages belong to the tool's process, Windows keeps only as many of them in use as the limit allows, and the rest
   stay on the standby list, available. This is the only change here that acts on the stage that failed and that leaves
   the watchdog as it is.
2. **Fix 2, around the tool: a guard that needs several low samples and records whose memory it is.** One sample below
   a line is not a reason to throw away 37 minutes of work.
3. **Fix 3, in the tool: hash files without the file cache.** This is for the stages after `validate`, which the run never
   reached.

`--validation deferred` (the interim choice in the report) puts off the two checks, and `peelf-index validate` runs the same
reads later on the same host, under the same watchdog. It still needs Fix 1. The logical digest and the counts also read
through SQLite in a deferred export, so Fix 1 should cover them too.

### What Fix 1 does, measured on HAL5000

Integrity check and foreign-key check on the 1.94 GiB database, one read/write connection with the exporter's settings
(`cache_size=-16384`, `temp_store=FILE`, `trusted_schema=OFF`). All runs returned `ok` and no foreign-key rows.

| How the database is read | Cache in use, start to peak | Peak working set of the process | Both checks |
|---|---:|---:|---:|
| As now, SQLite 3.50.4 from Python | 1.12 to 2.63 GiB | 0.03 GiB | 162 s |
| As now, again | 1.14 to 2.51 GiB | 0.03 GiB | 161 s |
| As now, native build, SQLite 3.51.1 | 1.49 to 2.96 GiB | 0.02 GiB | 228 s |
| As now, thread at the lowest memory priority | 1.14 to 2.75 GiB | 0.03 GiB | 175 s |
| Mapped, no limit | 1.15 to 1.15 GiB | 1.95 GiB | 26 s |
| Mapped, limit 256 MiB, from Python | 1.13 to 1.16 GiB | 0.25 GiB | 62 s |
| **Mapped, limit 256 MiB, native (the code below)** | 1.53 to 1.57 GiB | 0.25 GiB | 83 s |
| **Mapped, limit 1 GiB, native (the code below)** | 1.53 to 1.57 GiB | 1.00 GiB | 36 s |

With the mapping the system cache doesn't grow at all, the process stays at its limit, and the checks are faster than
now. A lower memory priority for the thread changes nothing. The report found the same for `FILE_FLAG_SEQUENTIAL_SCAN`.
The host ran other work during these runs, so the times are rough and the available-memory numbers, which moved by up to
2 GiB on their own, are left out.

### What is not shown yet

- **The size.** 1.94 GiB was tested, not 17 GB, and not inside the exporter. The database was in memory already. On the
  server a part of it has to come from the disk.
- **A slow disk.** Pages that Windows has dropped come back one fault at a time. On the server's disk (4 KiB reads at
  about 11 MB/s in the report) that can be slower than the reads through the cache. Only a run there shows it.
- **The watchdog's number.** The system cache stays flat, so available memory should no longer fall with the size of the
  database. That follows from the measurements above, and it was not measured against the 1.5 GiB line.

## Fix 1: the code

Three changes in `exe_viewer`. They are **not applied** there.

**1. Let SQLite map more than 2 GiB.** SQLite maps at most `SQLITE_MAX_MMAP_SIZE`, which is 2,147,418,112 bytes unless the
build says otherwise. Without this, only the first 2 GiB of the index are mapped and the other 15 GB still go through
the cache. In `third_party/sqlite.cmake`:

```diff
-target_compile_definitions(peelf_sqlite PRIVATE SQLITE_OMIT_LOAD_EXTENSION SQLITE_DQS=0)
+# 1 TiB. The exporter maps a committed database to read all of it, see Database::finish.
+target_compile_definitions(peelf_sqlite PRIVATE SQLITE_OMIT_LOAD_EXTENSION SQLITE_DQS=0
+                                                SQLITE_MAX_MMAP_SIZE=1099511627776)
```

**2. The two helpers**, for `apps/index/src/database.cpp` (with `<windows.h>`, `<algorithm>`, `<format>`, `<cstdint>`).
This is the code that the native run in the table used:

```cpp
#ifdef _WIN32
// While one of these lives, Windows keeps at most `maximum` bytes of this process in memory and moves the rest of
// its pages to the standby list, where they count as available. Pages of a mapped file go there unchanged.
class WorkingSetLimit {
  public:
    explicit WorkingSetLimit(std::size_t maximum) {
        const HANDLE self = ::GetCurrentProcess();
        if (!::GetProcessWorkingSetSizeEx(self, &minimum_, &maximum_, &flags_))
            return;
        set_ = ::SetProcessWorkingSetSizeEx(
                   self, std::min<SIZE_T>(minimum_, maximum / 2), maximum,
                   QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_ENABLE) != FALSE;
    }
    ~WorkingSetLimit() {
        if (set_)
            ::SetProcessWorkingSetSizeEx(::GetCurrentProcess(), minimum_, maximum_, flags_);
    }
    WorkingSetLimit(const WorkingSetLimit&) = delete;
    WorkingSetLimit& operator=(const WorkingSetLimit&) = delete;
    bool active() const { return set_; }

  private:
    SIZE_T minimum_{};
    SIZE_T maximum_{};
    DWORD flags_{};
    bool set_{};
};

// Asks SQLite to read the whole database through a mapping. Returns the bytes that it agreed to map.
// SQLite maps at most SQLITE_MAX_MMAP_SIZE, which the build must raise above the size of the database.
std::int64_t map_database(sqlite3* db, std::uintmax_t file_size) {
    const auto wanted = static_cast<std::int64_t>(file_size) + (std::int64_t{64} << 20);
    sqlite3_stmt* stmt{};
    const auto sql = std::format("PRAGMA mmap_size={}", wanted);
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK)
        throw std::runtime_error(sqlite3_errmsg(db));
    const std::int64_t mapped = sqlite3_step(stmt) == SQLITE_ROW ? sqlite3_column_int64(stmt, 0) : 0;
    sqlite3_finalize(stmt);
    return mapped;
}
#endif
```

**3. Use them after `COMMIT`.** `Database` gets the path it was opened with and a member
`std::optional<WorkingSetLimit> read_limit_;`. The limit has to live until the database is closed, because the counts and
the logical digest read the whole database after `finish()` returns. Linux stays as it is.

```diff
 void Database::finish() {
     prepared_.clear();
     exec("COMMIT");
+#ifdef _WIN32
+    // The checks, the counts and the digest read the whole database. Through a mapping its pages belong to this
+    // process, and the limit keeps all but 1 GiB of them available to others.
+    if (map_database(get(), fs::file_size(path_)) < static_cast<std::int64_t>(fs::file_size(path_)))
+        throw std::runtime_error("SQLite can't map the whole database: raise SQLITE_MAX_MMAP_SIZE");
+    read_limit_.emplace(std::size_t{1} << 30);
+#endif
     if (scalar("PRAGMA integrity_check") != "ok")
         throw std::runtime_error("SQLite integrity check failed");
 }
```

Notes for whoever applies it:

- `finish()` runs for every shard and for the merged database, so the shards are covered too. A `validate` command and
  the deferred path must make the same two calls before they read.
- The limit counts the whole process. 1 GiB is well above the 0.05 GiB that the exporter holds in this stage. Read the
  result of `active()` and write it to stderr with the stage timings, so a host that refuses the limit is visible
  ([SetProcessWorkingSetSizeEx](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-setprocessworkingsetsizeex)).
- `observations.cpp` opens an in-memory database with the same class. Skip both calls when the database has no file.
- The mapping is only read. SQLite on Windows writes through `WriteFile` also when a mapping is set.
- With a mapping, a read error of the disk ends the process instead of returning `SQLITE_IOERR`
  ([SQLite: Memory-Mapped I/O](https://www.sqlite.org/mmap.html)). The manifest is written last, so a process that dies
  here publishes nothing, which is the safe side.
- Tests: a database larger than 2 GiB is needed to show that the whole file is mapped. The unit suite can check that
  `map_database` returns at least the file size and that the limit is restored when the object is destroyed.

### Confirm it on the existing 17 GB index first

This is the cheapest decisive test. It needs no export: only the probe below, SQLite's amalgamation, and the unchanged
17.08 GB index on the PC of the report.

```powershell
cl /nologo /c /O2 /DSQLITE_OMIT_LOAD_EXTENSION /DSQLITE_DQS=0 /DSQLITE_MAX_MMAP_SIZE=1099511627776 /Fo:sqlite3.obj sqlite3.c
```

```powershell
cl /nologo /std:c++latest /EHsc /W4 /O2 /I. native_probe.cpp sqlite3.obj psapi.lib ntdll.lib /Fe:native_probe.exe
```

```powershell
.\native_probe.exe D:\titan\index\index.sqlite buffered
```

```powershell
.\native_probe.exe D:\titan\index\index.sqlite capped 1024
```

Run both from a Visual Studio developer prompt, on a copy of the index if it must stay untouched: the probe opens it
read/write, as the exporter does, and writes nothing. Fix 1 is confirmed if the `capped` run reports `mapped` at least
as large as the file, `limit set`, a peak of the system cache that stays near its start, and `integrity ok`. It is
refuted if the cache still rises by gigabytes, or if the run takes much longer than the buffered one on that disk.

<details>
<summary><code>native_probe.cpp</code></summary>

```cpp
// Runs the exporter's two final SQLite checks on an existing database, the way it reads now ("buffered") or with the
// proposed change ("capped"), and reports where Windows kept the pages.
//   native_probe <database> buffered|capped [cap in MiB]
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <psapi.h>
#include <sqlite3.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <format>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>

namespace fs = std::filesystem;

// ---- proposed code begins ----
// While one of these lives, Windows keeps at most `maximum` bytes of this process in memory and moves the rest of
// its pages to the standby list, where they count as available. Pages of a mapped file go there unchanged.
class WorkingSetLimit {
  public:
    explicit WorkingSetLimit(std::size_t maximum) {
        const HANDLE self = ::GetCurrentProcess();
        if (!::GetProcessWorkingSetSizeEx(self, &minimum_, &maximum_, &flags_))
            return;
        set_ = ::SetProcessWorkingSetSizeEx(
                   self, std::min<SIZE_T>(minimum_, maximum / 2), maximum,
                   QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_ENABLE) != FALSE;
    }
    ~WorkingSetLimit() {
        if (set_)
            ::SetProcessWorkingSetSizeEx(::GetCurrentProcess(), minimum_, maximum_, flags_);
    }
    WorkingSetLimit(const WorkingSetLimit&) = delete;
    WorkingSetLimit& operator=(const WorkingSetLimit&) = delete;
    bool active() const { return set_; }

  private:
    SIZE_T minimum_{};
    SIZE_T maximum_{};
    DWORD flags_{};
    bool set_{};
};

// Asks SQLite to read the whole database through a mapping. Returns the bytes that it agreed to map.
// SQLite maps at most SQLITE_MAX_MMAP_SIZE, which the build must raise above the size of the database.
std::int64_t map_database(sqlite3* db, std::uintmax_t file_size) {
    const auto wanted = static_cast<std::int64_t>(file_size) + (std::int64_t{64} << 20);
    sqlite3_stmt* stmt{};
    const auto sql = std::format("PRAGMA mmap_size={}", wanted);
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK)
        throw std::runtime_error(sqlite3_errmsg(db));
    const std::int64_t mapped = sqlite3_step(stmt) == SQLITE_ROW ? sqlite3_column_int64(stmt, 0) : 0;
    sqlite3_finalize(stmt);
    return mapped;
}
// ---- proposed code ends ----

extern "C" long __stdcall NtQuerySystemInformation(int, void*, unsigned long, unsigned long*);
struct FileCacheInformation {
    SIZE_T current, peak;
    ULONG faults;
    SIZE_T minimum, maximum, with_transition, peak_with_transition;
    ULONG repurposed, flags;
};

struct Sample {
    double cache{}, available{}, working_set{}, private_bytes{};
};
Sample sample() {
    constexpr double gib = 1024.0 * 1024 * 1024;
    FileCacheInformation cache{};
    NtQuerySystemInformation(21, &cache, sizeof cache, nullptr);
    MEMORYSTATUSEX status{.dwLength = sizeof status};
    ::GlobalMemoryStatusEx(&status);
    PROCESS_MEMORY_COUNTERS_EX own{};
    ::GetProcessMemoryInfo(::GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&own), sizeof own);
    return {cache.current / gib, status.ullAvailPhys / gib, own.WorkingSetSize / gib, own.PrivateUsage / gib};
}

std::string scalar(sqlite3* db, const char* sql, std::int64_t* rows = nullptr) {
    sqlite3_stmt* stmt{};
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK)
        throw std::runtime_error(sqlite3_errmsg(db));
    std::string first;
    std::int64_t count{};
    for (int rc; (rc = sqlite3_step(stmt)) == SQLITE_ROW; ++count)
        if (!count && sqlite3_column_text(stmt, 0))
            first = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
    sqlite3_finalize(stmt);
    if (rows)
        *rows = count;
    return first;
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 3)
        return 2;
    const fs::path path = argv[1];
    const bool capped = std::wstring(argv[2]) == L"capped";
    const std::size_t cap = (argc > 3 ? std::stoull(argv[3]) : 256) << 20;
    try {
        sqlite3* db{};
        const auto name = path.u8string();
        if (sqlite3_open_v2(reinterpret_cast<const char*>(name.c_str()), &db,
                            SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW, nullptr) != SQLITE_OK)
            throw std::runtime_error("cannot open the database");
        sqlite3_exec(db, "PRAGMA trusted_schema=OFF; PRAGMA temp_store=FILE; PRAGMA cache_size=-16384;", nullptr,
                     nullptr, nullptr);
        const Sample before = sample();
        Sample worst = before;
        std::atomic<bool> done{};
        std::thread watcher([&] {
            while (!done) {
                const Sample now = sample();
                worst.cache = std::max(worst.cache, now.cache);
                worst.available = std::min(worst.available, now.available);
                worst.working_set = std::max(worst.working_set, now.working_set);
                worst.private_bytes = std::max(worst.private_bytes, now.private_bytes);
                std::this_thread::sleep_for(std::chrono::milliseconds(250));
            }
        });
        std::int64_t mapped{}, foreign{};
        std::string integrity;
        double integrity_seconds{}, foreign_seconds{};
        bool limited{};
        {
            using Clock = std::chrono::steady_clock;
            std::optional<WorkingSetLimit> limit;
            if (capped) {
                mapped = map_database(db, fs::file_size(path));
                limit.emplace(cap);
                limited = limit->active();
            }
            auto start = Clock::now();
            integrity = scalar(db, "PRAGMA integrity_check");
            integrity_seconds = std::chrono::duration<double>(Clock::now() - start).count();
            start = Clock::now();
            scalar(db, "PRAGMA foreign_key_check", &foreign);
            foreign_seconds = std::chrono::duration<double>(Clock::now() - start).count();
        }
        done = true;
        watcher.join();
        sqlite3_close(db);
        const Sample after = sample();
        std::cout << std::format(
            "{} (SQLite {}): integrity {} in {:.1f} s, foreign keys {} rows in {:.1f} s, mapped {:.2f} GiB, limit {}\n"
            "  system cache in use: start {:.2f}  peak {:.2f}  end {:.2f} GiB\n"
            "  available:           start {:.2f}  low  {:.2f}  end {:.2f} GiB\n"
            "  process:             peak working set {:.2f}  peak private {:.2f} GiB\n",
            capped ? "capped" : "buffered", sqlite3_libversion(), integrity, integrity_seconds, foreign,
            foreign_seconds, mapped / (1024.0 * 1024 * 1024), limited ? "set" : "not set", before.cache, worst.cache,
            after.cache, before.available, worst.available, after.available, worst.working_set, worst.private_bytes);
    } catch (const std::exception& problem) {
        std::cerr << problem.what() << '\n';
        return 1;
    }
    return 0;
}
```

</details>

## Fix 2: a guard that waits for several samples and records whose memory it is

The watchdog of the run is not in any repository that I could read, so this is a replacement, not a patch. It needs
PowerShell 7. It starts the tool, writes one line every five seconds, and stops the tool in three cases:

- the tool's own private memory is above `-ProcessLimitGiB` (default 16),
- Windows can promise less than `-CommitFloorGiB` (default 2) for `-FloorSamples` samples in a row (default 6), or
- less than `-AvailableFloorGiB` (default 1) is available for `-AvailableSamples` samples in a row (default 6).

The defaults are examples. Set them from a log of a good run on the host in question. The first version of this script
ignored available memory altogether. That was wrong for a shared host: memory that Windows can take back is not there
at once.

```powershell
#requires -Version 7
<#
Runs one command (the peelf-index export) and records, every few seconds, the memory of that process next to the
memory of the whole machine. It stops the command for memory that the command itself holds, when Windows can promise
no more memory to anyone, or when available memory stays low for several samples. One low sample never stops it.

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
    # The command is stopped when less than this is available, that many samples in a row.
    [double]$AvailableFloorGiB = 1,
    [int]$AvailableSamples = 6,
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
$below, $short, $stopped = 0, 0, ''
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
    $short = if ($memory.AvailableBytes / $GiB -lt $AvailableFloorGiB) { $short + 1 } else { 0 }
    if ($private -gt $ProcessLimitGiB) {
        $stopped = 'the command itself held {0:F1} GiB of private memory, more than {1} GiB' -f $private, $ProcessLimitGiB
    } elseif ($below -ge $FloorSamples) {
        $stopped = 'Windows could promise less than {0} GiB for {1} samples in a row' -f $CommitFloorGiB, $FloorSamples
    } elseif ($short -ge $AvailableSamples) {
        $stopped = 'less than {0} GiB of memory were available for {1} samples in a row' -f $AvailableFloorGiB, $AvailableSamples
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

```powershell
pwsh -NoProfile -File Watch-Export.ps1 -Log D:\titan\memory.csv -Tool C:\peelf\bin\peelf-index.exe -ToolArguments 'export <the arguments of the run> --timings phases'
```

The paths are examples, and the tool's arguments are those of the run with `--timings phases` added. The script ends with the tool's exit code, or with
90 if it stopped the tool. The tool's stderr is in the `.stderr.log` file beside the log, and the `phase` column has the
last stage that the tool reported as finished.

| What the log shows | What it means |
|---|---|
| `process_private_gib` small, `system_cache_resident_gib` up, `standby_gib` down by as much | The cause above. Fix 1 is missing or not active. |
| `process_private_gib` up by gigabytes | The tool or SQLite holds memory. That would be a new problem: the `phase` column says where. |
| `commit_free_gib` low from the first line | Other programs hold the memory. |

Tested on HAL5000 with a stand-in program only: the exit code 3 was passed through, one line was written per interval
with the right private memory, and each kind of stop ended the program with exit code 90 (the rule for promised memory
shares its code path with the other two and was not triggered). It has not run with `peelf-index`.

## Fix 3: hash files without the file cache

`file_digest` in `apps/index/src/database.cpp` hashes each shard three times and the finished index once, and a reader
hashes the index again before it reads. It uses buffered reads of 64 KiB. This version reads past the cache on Windows.
Whether those reads raise the cache in use like the integrity check does is not measured: plain reads from start to end
didn't on HAL5000. The change is cheap and removes the question. The hunks have no line numbers: place each by the lines
around it.

```diff
--- a/apps/index/src/database.cpp
+++ b/apps/index/src/database.cpp
@@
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

Tested on HAL5000: the reading loop was compiled alone with MSVC (Visual Studio 18, `/std:c++latest /W4`, no warnings),
with a SHA-256 from Windows in place of `Sha256Hasher`. Its hashes equalled those of `Get-FileHash` for files of 0, 1,
4096, 4194304, 4194305 and 10485883 bytes and for a file that another handle held open for reading and writing. It is
not applied to `exe_viewer`.

## Order of work

1. Run the probe on the existing 17 GB index (`buffered`, then `capped 1024`). This decides Fix 1 in minutes.
2. If it holds, apply Fix 1 in `exe_viewer` with tests, and pass its CTest suite (`cmake --preset msvc-debug`,
   `cmake --build --preset msvc-debug`, `ctest --test-dir out/build/msvc-debug -C Debug --output-on-failure`).
3. Export Titan once more with the new tool, under the existing watchdog or the script of Fix 2, with the log kept.
4. Apply Fix 3 with the same care. A new `peelf-index.exe` needs a new image and the three settings that `build-image.ps1`
   prints before `job_linked_binary_index` uses it ([the image](containers/tools/peelf-index/README.md)).

One result would change this: if the `capped` run on the 17 GB index still lets the system cache rise, or is several
times slower on the server's disk, then Fix 1 is not enough alone, and deferred validation with a sustained-sample guard
is the way to finish, with the check run later on a host that has the memory.
