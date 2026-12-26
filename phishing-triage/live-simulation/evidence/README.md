# evidence

Captured proof from the live run goes here, one item per stage. Until the run
is done this directory holds only this note; the write-up in
[../writeup.md](../writeup.md) references these files once they exist.

Capture, with all indicators defanged and no passwords:

- `01-execution-100260.*` the Wazuh alert for rule 100260 and the matching
  Sysmon Event 1 (ParentImage and Image).
- `02-callback-100261.*` the Wazuh alert for rule 100261, the Sysmon Event 3
  (Image and DestinationIp), and the listener log line.
- `03-marker.txt` the line written to `C:\Users\Public\phish-sim-marker.txt`.
- `04-dashboard.*` an optional dashboard screenshot showing the alerts in
  sequence.

Raw captures that are large or sensitive go under a `raw/` subdirectory, which
is git-ignored; the committed files describe and reference them.

See [../run-steps.md](../run-steps.md) for exactly what to capture at each step.
