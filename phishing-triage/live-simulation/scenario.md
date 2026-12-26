# Scenario design

A single, realistic initial-access sequence, broken into stages so each one can
be observed and detected on its own. The design mirrors how a real commodity
phishing intrusion begins, using a benign payload so nothing harmful runs.

## Roles and hosts

| Role | Host | Identity |
| --- | --- | --- |
| Victim workstation | WS01 (10.10.10.101) | `CORP\pshah`, a standard domain user |
| Attacker listener | TEST01 (the reserved Linux box) or the lab host | a simple HTTP listener on the lab network |
| Detection | SIEM01 | Wazuh, with the two new rules |

Running as `pshah`, not an admin, is deliberate: real phishing lands on an
ordinary user, and the detection must work without privilege.

## Stages

### 1. Delivery (T1566.001 / T1566.002)

The phishing email is delivered. In an isolated lab with no mail server, the
delivery is simulated: the lure attachment is staged on WS01 as though it had
arrived in `pshah`'s mailbox (placed in Downloads or on the Desktop). This is
the same simplification Phase 4 makes by using Atomic Red Team instead of a
live adversary; the stages after delivery are identical to the real thing.

An optional, heavier variant stands up a local mail server (for example
smtp4dev or Papercut) and sends the lure to `pshah` for a fuller end-to-end
demonstration. The run-steps default to simulated delivery.

Telemetry if a mail client is used: Sysmon file-create events under
`Content.Outlook` (the Sysmon config already watches this path).

### 2. User execution (T1204.002)

`pshah` opens the lure. Two benign carriers are provided:

- An HTA (`.hta`), opened by `mshta.exe`. Needs no Office.
- A shortcut with a deceptive name (`Invoice.pdf.lnk`), opened from Explorer.

A macro-enabled Word document (`.docm`) variant is documented as an option for
labs where Office is installed; the Sysmon config is already tuned for Office
child processes and macro-enabled file creation.

Telemetry: Sysmon Event 1 (process creation) showing the carrier process
(`mshta.exe`, `explorer.exe`, or `winword.exe`) as the parent of the next
stage.

### 3. Command execution (T1059.001)

The carrier spawns PowerShell with a hidden window. This parent-child
relationship, a document or script host launching an interpreter, is the
highest-signal moment in a commodity phishing chain and is what rule 100260
detects.

Telemetry: Sysmon Event 1, `ParentImage` = the carrier, `Image` =
`powershell.exe`, with a hidden-window and (optionally) encoded command line.

### 4. Callback (T1071.001, simulated)

PowerShell writes a marker file and makes one labelled HTTP GET to the lab
listener. This stands in for a command-and-control beacon. Because the lab has
no internet route, the destination is a lab IP only.

Telemetry: Sysmon Event 3 (network connection) with `Image` = `powershell.exe`,
caught by rule 100261; and a corresponding hit in the listener log.

### 5. Foothold and the existing chain

With a foothold as `pshah`, the operator can run the five Phase 4 techniques in
sequence (account and group discovery, Kerberoasting, LSASS access, SMB lateral
movement, scheduled-task persistence) so the whole thing reads as one
intrusion, from the email to domain impact. Those detections already exist
(rules 100210 to 100251); this sub-module supplies the missing front end.

## Expected detections

| Stage | ATT&CK | Event | Rule |
| --- | --- | --- | --- |
| User execution to interpreter | T1204.002 / T1059.001 | Sysmon 1 (parent/child) | 100260 (new) |
| Callback | T1071.001 | Sysmon 3 (network) | 100261 (new) |
| Discovery | T1087 / T1069 | Sysmon 1 (`net group /domain`) | 100211 |
| Credential access | T1003.001 | Defender / Sysmon 1 | 100230 / 100231 |
| Lateral movement | T1021.002 | Security 5140 | 100240 |
| Persistence | T1053.005 | Security 4698 | 100250 / 100251 |

## Honest scoring

As in Phase 4, each stage is scored **detected**, **partial** or **missed**
against the evidence actually captured on the run, and any gap is recorded. The
scoring is completed in [writeup.md](writeup.md) from the real Wazuh output, not
assumed here.

## What could legitimately not fire

Stated up front so the write-up stays honest:

- If Office is not installed and the HTA or LNK carrier is used, the Office
  macro-specific Sysmon rules will not apply; the parent will be `mshta.exe` or
  `explorer.exe` instead, which rule 100260 covers.
- The SwiftOnSecurity Sysmon config filters some Event 3 network noise. The
  listener uses a port and a script-interpreter image that the config includes,
  but if Event 3 does not appear, rule 100261 will show as a gap and the marker
  file plus the listener log remain as corroborating evidence.
- Window-hidden and encoded-command signals depend on how the lure is built;
  the generator sets them so the command line carries the expected indicators.
