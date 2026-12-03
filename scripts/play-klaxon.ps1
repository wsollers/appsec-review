param(
    [string]$WavPath = "$HOME\.copilot\sounds\fault-klaxon.wav",
    [int]$Repeats = 3,
    [switch]$GenerateOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$dir = Split-Path -Parent $WavPath
if (-not (Test-Path -LiteralPath $dir)) {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
}

if (-not (Test-Path -LiteralPath $WavPath)) {
    $sampleRate = 44100
    $cycleSec = 0.78
    $gapSec = 0.08
    $totalSec = ($cycleSec * $Repeats) + ($gapSec * ($Repeats - 1))
    $numSamples = [int]($sampleRate * $totalSec)
    $dataBytes = $numSamples * 2

    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)

    # RIFF PCM 16-bit mono WAV header
    $bw.Write([System.Text.Encoding]::ASCII.GetBytes("RIFF"))
    $bw.Write([int](36 + $dataBytes))
    $bw.Write([System.Text.Encoding]::ASCII.GetBytes("WAVEfmt "))
    $bw.Write([int]16)
    $bw.Write([int16]1)
    $bw.Write([int16]1)
    $bw.Write([int]$sampleRate)
    $bw.Write([int]($sampleRate * 2))
    $bw.Write([int16]2)
    $bw.Write([int16]16)
    $bw.Write([System.Text.Encoding]::ASCII.GetBytes("data"))
    $bw.Write([int]$dataBytes)

    $phase1 = 0.0
    $phase2 = 0.0
    $twoPi = 2.0 * [Math]::PI

    for ($i = 0; $i -lt $numSamples; $i++) {
        $t = $i / [double]$sampleRate
        $period = $cycleSec + $gapSec
        $cycleIdx = [int][Math]::Floor($t / $period)
        $tc = $t - ($cycleIdx * $period)

        if ($cycleIdx -ge $Repeats -or $tc -ge $cycleSec) {
            $bw.Write([int16]0)
            continue
        }

        # Two-stage klaxon pitch sweep ("A-WOO-GAH"): rise 310->540 Hz then drop 500->295 Hz
        $u = $tc / $cycleSec
        if ($u -lt 0.48) {
            $p = $u / 0.48
            $freq = 310.0 + 230.0 * [Math]::Pow($p, 0.75)
        } else {
            $p = ($u - 0.48) / 0.52
            $freq = 500.0 - 205.0 * [Math]::Pow($p, 0.85)
        }

        $env = 1.0
        if ($tc -lt 0.025) {
            $env = $tc / 0.025
        } elseif ($tc -gt ($cycleSec - 0.045)) {
            $env = ($cycleSec - $tc) / 0.045
        }
        if ([Math]::Abs($u - 0.48) -lt 0.03) {
            $env *= 0.55 + 0.45 * ([Math]::Abs($u - 0.48) / 0.03)
        }

        $phase1 += ($twoPi * $freq) / $sampleRate
        $phase2 += ($twoPi * ($freq * 1.008)) / $sampleRate

        $raw = 0.50 * [Math]::Sin($phase1) +
               0.32 * [Math]::Sin(2.0 * $phase1) +
               0.24 * [Math]::Sin(3.0 * $phase2) +
               0.14 * [Math]::Sin(4.0 * $phase1) +
               0.09 * [Math]::Sin(5.0 * $phase2)
        $driven = [Math]::Tanh(1.65 * $raw)
        $sample = [int][Math]::Round($env * $driven * 24500.0)
        if ($sample -gt 32767) { $sample = 32767 }
        if ($sample -lt -32768) { $sample = -32768 }
        $bw.Write([int16]$sample)
    }

    $bw.Flush()
    [System.IO.File]::WriteAllBytes($WavPath, $ms.ToArray())
    $bw.Close()
    $ms.Close()
}

if (-not $GenerateOnly) {
    $player = New-Object System.Media.SoundPlayer($WavPath)
    $player.Load()
    $player.PlaySync()
}
