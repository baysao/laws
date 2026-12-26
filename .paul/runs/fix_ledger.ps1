$p = '.paul\ledger.toml'
$l = [System.IO.File]::ReadAllLines($p)
$idx = -1
for ($i = $l.Count - 1; $i -ge 0; $i--) { if ($l[$i].Trim() -eq "'") { $idx = $i; break } }
if ($idx -lt 0) { Write-Output 'marker not found'; exit 1 }
$keep = @()
if ($idx -gt 0) { $keep = $l[0..($idx - 1)] }
while ($keep.Count -gt 0 -and $keep[$keep.Count - 1].Trim() -eq '') { $keep = $keep[0..($keep.Count - 2)] }
$block = @(
  '',
  '[[entry]]',
  'action = "unify"',
  'phase = 1',
  'plan = "01-16"',
  'at = "2026-12-24T03:47:00Z"',
  'result = "verified"'
)
$out = $keep + $block
[System.IO.File]::WriteAllLines((Resolve-Path $p), $out, (New-Object System.Text.UTF8Encoding($false)))
Write-Output ("lines now: " + $out.Count)
Get-Content $p -Tail 10
