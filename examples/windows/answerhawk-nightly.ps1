# Run every AnswerHawk parity check and keep a dated report folder (Windows).
#
# Register it once, from an elevated PowerShell (runs at 02:00 every night):
#   $a = New-ScheduledTaskAction -Execute "powershell.exe" `
#        -Argument "-NoProfile -ExecutionPolicy Bypass -File C:\AnswerHawk\answerhawk-nightly.ps1"
#   $t = New-ScheduledTaskTrigger -Daily -At 2am
#   Register-ScheduledTask -TaskName "AnswerHawk nightly" -Action $a -Trigger $t `
#        -User "DOMAIN\svc-answerhawk" -Password (Read-Host "Password")
#
# Exit codes: 0 MATCH, 1 DRIFT, 2 REVIEW, 3 INCOMPLETE, 4 setup error. Task Scheduler shows the
# code as "Last Run Result" (0x1 = DRIFT, and so on).

$ErrorActionPreference = "Continue"
$Checks = "C:\AnswerHawk\checks"
$Out = "C:\AnswerHawk\reports\" + (Get-Date -Format "yyyy-MM-dd")
$Exe = "C:\AnswerHawk\venv\Scripts\answerhawk.exe"
$CmdArgs = @("run-all", $Checks, "--out", $Out, "--quiet")
# Verdict-only alert: put the Slack/Teams address in this machine-level variable, not in the script.
if ($env:ANSWERHAWK_WEBHOOK) { $CmdArgs += @("--notify", $env:ANSWERHAWK_WEBHOOK) }

& $Exe @CmdArgs
$code = $LASTEXITCODE
# Optional retention: delete AnswerHawk report folders older than 180 days (choose your own period).
# & $Exe purge "C:\AnswerHawk\reports" --older-than 180 --yes
Add-Content -Path "C:\AnswerHawk\answerhawk.log" -Value "$(Get-Date -Format o) exit $code report $Out\summary.html"
exit $code
