# attack/

The tooling for the live simulation. Both files are benign and intended only
for the author's isolated lab.

## Lab-only, benign by design

- `build-lure.ps1` generates a phishing carrier (an HTA and a deceptively named
  shortcut) whose only actions are to append one line to a marker file and make
  a single labelled HTTP GET to a listener you run on the lab network. It
  downloads nothing, executes no further code, and does not touch credentials
  or system settings. It reproduces the *execution pattern* of a phishing lure,
  which is what the detection rules key on, without doing anything harmful.
- `listener.py` is a standard-library HTTP server that logs the callback and
  answers 200. It serves no content and runs nothing from requests.

The lab has no route to the internet; the callback can only reach the lab
network. This is the same controlled-test approach the lab uses for its Phase 4
Atomic Red Team runs. Do not run these against anything other than your own lab.

## Build the lure

On WS01 (or on the host, then copy the carrier to WS01):

```powershell
.\build-lure.ps1 -ListenerIp 10.10.10.50 -ListenerPort 8080
# optional: -OutDir .\out   -Encode   (base64 the command, as real lures do)
```

Set `-ListenerIp` to wherever you run the listener (TEST01 or the host, on the
lab network). It writes two carriers to the output directory:

- `Invoice-Review.hta`, opened by `mshta.exe`.
- `Invoice.pdf.lnk`, opened from Explorer, which launches `powershell.exe`.

## Run the listener

On the attacker box or the host, on the lab network:

```
python3 listener.py --host 0.0.0.0 --port 8080
```

It logs each callback to the console and to `listener.log`. Stop it with
Ctrl-C after the run.

## Optional macro-document variant

Where Office is installed, the same benign PowerShell action can be placed in a
Word macro (`Document_Open` / `AutoOpen`) saved as a `.docm`. The parent process
then becomes `winword.exe`, which the Sysmon config already watches and which
rule 100260 covers. The run-steps default to the HTA or LNK carriers so no
Office install is required.

See [../run-steps.md](../run-steps.md) for the full procedure and
[../scenario.md](../scenario.md) for the design.
