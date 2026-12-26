# Run-steps: from a cold lab to captured evidence

A complete, exact runbook for the live phishing simulation, starting from the
VMs powered off. It follows the same shape as the Phase 4 techniques: every
observable step ends with an **Evidence** box to fill in on the run. The
payload is benign (see [attack/README.md](attack/README.md)) but it runs real
code on WS01, so treat it like any Phase 4 test.

> **Lab-only.** Everything runs on `corp.lab` hosts on `10.10.10.0/24` with no
> route to the internet. No passwords in chat or the repo.

## Hosts and identities

| Host | IP | Role in this run |
| --- | --- | --- |
| DC01 | 10.10.10.10 | Domain controller and DNS; power on first |
| SIEM01 | 10.10.10.20 | Wazuh (dashboard at `https://10.10.10.20`); also hosts the listener |
| WS01 | 10.10.10.101 | Victim workstation; the lure is opened here |

Victim identity: **CORP\pshah** (a standard domain user). Workstation admin for
setup tasks: **CORP\adm-t2-sokafor**.

---

## Step 0. Snapshot

In VMware, with the VMs off or running, take a snapshot of all three named
`phish-sim-start`, so you can revert cleanly afterwards.

---

## Step 1. Power the lab up (in order)

Order matters: DNS and the domain come from DC01, so it goes first; the SIEM
next so it is ready to receive; the workstation last.

1. **DC01** first. Power on, wait for the logon screen.
2. **SIEM01** next. Power on. Give it two or three minutes; Wazuh is several
   services.
3. **WS01** last. Power on.

Verify each layer before moving on.

**a) DNS and the domain (from WS01, once it is up).** Log in to WS01 and, in
PowerShell:
```powershell
Resolve-DnsName dc01.corp.lab
Resolve-DnsName siem01.corp.lab
Test-NetConnection 10.10.10.20 -Port 1514
```
DNS should resolve and port 1514 should succeed.

**b) Wazuh services (on SIEM01, over SSH or the console).**
```
ssh amit@10.10.10.20
sudo systemctl status wazuh-manager wazuh-indexer wazuh-dashboard filebeat --no-pager | grep -E "●|Active"
```
All four should read `active (running)`.

**c) Agents reporting (on SIEM01).**
```
sudo /var/ossec/bin/agent_control -l
```
DC01 and WS01 should both show **Active**. If WS01 is not active, on WS01 run
`Restart-Service -Name Wazuh` and recheck. Open `https://10.10.10.20` on your
laptop and log in as `admin` to confirm the dashboard loads.

> **Evidence (lab up):** the `agent_control -l` output showing WS01 Active, and
> the `Resolve-DnsName` / `Test-NetConnection` result from WS01.

---

## Step 2. Deploy the two new detection rules

The new rules (100260 user execution, 100261 callback) are in
`detections/wazuh/local_rules.xml`. Get that file onto SIEM01 and load it.

From your laptop (Git Bash), copy the file over:
```
scp "E:/cyber portfolio/secops-ad-lab/detections/wazuh/local_rules.xml" amit@10.10.10.20:/tmp/local_rules.xml
```
Then on SIEM01:
```
sudo cp /tmp/local_rules.xml /var/ossec/etc/rules/local_rules.xml
sudo systemctl restart wazuh-manager
# confirm the manager started cleanly and the rules parsed
sudo systemctl status wazuh-manager --no-pager | grep Active
sudo /var/ossec/bin/wazuh-logtest   # press Ctrl-C to exit; a clean start means rules compiled
```
If `wazuh-manager` fails to start, the rule file did not parse; check the last
lines of `/var/ossec/logs/ossec.log` and fix before continuing.

> **Evidence (rules loaded):** the `systemctl status` line showing the manager
> active after the restart.

---

## Step 3. Start the listener (on SIEM01)

SIEM01 is a convenient always-on Linux box on the lab network; it stands in for
the attacker endpoint. Copy the listener over and run it:
```
scp "E:/cyber portfolio/secops-ad-lab/phishing-triage/live-simulation/attack/listener.py" amit@10.10.10.20:/tmp/listener.py
ssh amit@10.10.10.20
python3 /tmp/listener.py --host 0.0.0.0 --port 8080
```
Leave it running in that SSH session. It prints each callback and writes
`listener.log` in the current directory. (Quick alternative if you prefer:
`python3 -m http.server 8080`, which also logs requests.)

The listener IP for the next step is therefore **10.10.10.20**, port **8080**.

---

## Step 4. Build the lure (on WS01)

On WS01, as `adm-t2-sokafor` in PowerShell, from the `attack` folder (copy the
folder to WS01 first, or build on the host and copy the `out` files in):
```powershell
.\build-lure.ps1 -ListenerIp 10.10.10.20 -ListenerPort 8080
```
This writes `Invoice-Review.hta` and `Invoice.pdf.lnk` to `.\out`. Use the HTA
as the primary carrier. (If Office is installed and you want the macro-document
variant, say so and I will add it; the steps below are otherwise identical.)

Optionally pre-check that Sysmon is logging network connections (Event 3), which
rule 100261 needs:
```powershell
Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 1 -FilterXPath "*[System[EventID=3]]" -ErrorAction SilentlyContinue
```
If that returns an event, Event 3 is being logged. If it returns nothing, the
callback may not raise 100261; the marker file and the listener log still prove
the callback, and you record 100261 as a gap.

---

## Step 5. Simulate delivery

Copy the chosen carrier to where a delivered attachment would sit for the
victim, for example:
```powershell
Copy-Item .\out\Invoice-Review.hta C:\Users\pshah\Downloads\
```
This stands in for the phishing email arriving in pshah's mailbox.

---

## Step 6. Detonate as the user

Sign out of the admin account and log in to WS01 as **CORP\pshah** (choose
*Other user*, then `CORP\pshah`). Open the carrier the way a user would:
double-click `Invoice-Review.hta` in Downloads. The window is hidden by design,
so nothing visible happens. Wait about ten seconds for the callback.

---

## Step 7. Observe and capture

Open the Wazuh dashboard at `https://10.10.10.20`, go to **Threat Hunting**
(or **Discover**), and set the time range to **Last 15 minutes**.

**a) Execution (rule 100260).** Search:
```
rule.id:100260
```
Open the hit and read `data.win.eventdata.parentImage` (should be `mshta.exe`
for the HTA) and `data.win.eventdata.image` (`powershell.exe`).

> **Evidence (execution):** expand the alert, use the JSON tab, and save or
> screenshot it. Capture the matching Sysmon Event 1 showing ParentImage and
> Image. Save as `evidence/01-execution-100260.*`.

**b) Callback (rule 100261).** Search:
```
rule.id:100261
```
Read `data.win.eventdata.image` (`powershell.exe`) and
`data.win.eventdata.destinationIp` (`10.10.10.20`), `destinationPort` (`8080`).

> **Evidence (callback):** save the alert JSON and the matching Sysmon Event 3.
> On SIEM01, copy the listener line showing the GET to `/sim-beacon`. Save as
> `evidence/02-callback-100261.*`.

**c) On-host artefact (on WS01).**
```powershell
Get-Content C:\Users\Public\phish-sim-marker.txt
```
> **Evidence (artefact):** the marker line (user, host, timestamp). Save as
> `evidence/03-marker.txt`.

**d) Bonus, the command itself (PowerShell 4104).** Because the lab collects the
PowerShell channel, search:
```
data.win.system.channel:"Microsoft-Windows-PowerShell/Operational" and data.win.system.eventID:4104
```
to capture the script-block showing the benign command that ran.

Capture the whole thing from the dashboard with a tail on SIEM01 as a backstop:
```
sudo tail -n 200 /var/ossec/logs/alerts/alerts.json | grep -E '"id":"100260"|"id":"100261"'
```

---

## Step 8. Optional: chain to the existing techniques

From the foothold as `pshah` (then elevating to `adm-t2-sokafor` where a
technique needs it), run the five Phase 4 techniques in order so the whole run
reads as one intrusion from the email to domain impact. Their detections already
exist (rules 100210 to 100251); capture them as in Phase 4. This is what lets
the Phase 5 incident begin with the phish.

---

## Step 9. Score, clean up, revert

1. Score each stage **detected**, **partial** or **missed** against what fired,
   and record any gap. Fill in [writeup.md](writeup.md) from the captured
   evidence; I will turn your pasted alerts into the finished write-up and the
   scoring table.
2. On WS01 delete the marker and carriers:
   `Remove-Item C:\Users\Public\phish-sim-marker.txt, C:\Users\pshah\Downloads\Invoice-Review.hta`.
3. Stop the listener (Ctrl-C) on SIEM01.
4. Revert all three VMs to the `phish-sim-start` snapshot.

> **Evidence (scoring):** the completed table in writeup.md, with the alert IDs
> that fired as the proof for each row.

---

## What to send back

Paste into the thread, or drop into `evidence/`:
- the `agent_control -l` output (lab up),
- the 100260 alert and its Sysmon Event 1,
- the 100261 alert, its Sysmon Event 3, and the listener line,
- the marker file line,
- optionally the PowerShell 4104 script-block.

From those I complete `writeup.md`: the timeline, the per-stage findings, the
honest detected/partial/missed scoring, and the recommendations.
