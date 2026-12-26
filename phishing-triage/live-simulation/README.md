# Live simulation: detonating a phishing lure in the lab

> The companion to the static [triage analyses](../analysis/). Here the email is
> not just read, it is detonated. A phishing lure is opened by a standard user
> inside the isolated lab, and the resulting execution and callback are caught
> in Wazuh with two new detection rules. It closes the loop: triage on the way
> in, telemetry and detection on the way through.

## What this adds

The ten sample analyses stop at the inbox: given an email, is it phishing?
This sub-module answers the next question a blue team cares about: **if a user
opens it, do we see the execution, and what fires?**

It runs entirely inside the Build 1 lab (`corp.lab`, `10.10.10.0/24`, no route
to the internet), uses a benign payload that only writes a marker and calls
back to a listener on the lab network, and is scored honestly like every Phase
4 technique.

## The attack chain

```
Phishing email (simulated delivery)
        | T1566.001/.002
        v
pshah opens the lure on WS01
        | T1204.002  user execution
        v
Lure spawns PowerShell (hidden window)
        | T1059.001  command and scripting interpreter
        v
PowerShell writes a marker and beacons to the lab listener
        | T1071.001  application-layer C2 (simulated, in-lab only)
        v
Wazuh detections 100260 (execution) and 100261 (beacon) fire
        |
        v
Foothold established -> optionally chain the existing Phase 4 techniques
(discovery -> credential access -> lateral movement -> persistence)
```

The last step is the point of building it on Build 1: this initial-access stage
sits directly in front of the five techniques the lab already detects, so the
Phase 5 incident can now begin where real intrusions begin, with an email.

## Layout

```
live-simulation/
  README.md       this overview
  scenario.md     the design: each stage, its ATT&CK id, the telemetry it
                  leaves, and the rule that catches it
  run-steps.md    the runbook: snapshot, deliver, detonate, observe, capture,
                  clean up. Evidence boxes to fill in on the run.
  attack/         the benign lure generator and the lab listener, with a
                  lab-only safety banner
  evidence/       where the captured Wazuh alerts, screenshots and logs go
  writeup.md      the incident write-up template, completed from real evidence
```

The two detection rules live with the rest of the lab's rules, in
[detections/wazuh/local_rules.xml](../../detections/wazuh/local_rules.xml)
(IDs 100260 and 100261) and as a portable Sigma rule in
[detections/sigma/phishing-user-execution.yml](../../detections/sigma/phishing-user-execution.yml).

## Safety

This is a controlled test in an isolated lab the author owns, in the same
spirit as the Phase 4 Atomic Red Team runs.

- The lab has no route to the internet. The simulated callback targets a
  listener on the lab network only.
- The payload is benign: it writes a marker file and makes one labelled HTTP
  request. It does not download or run any further code, touch credentials, or
  change the system.
- Snapshot all three VMs before the run and revert afterwards.
- No real phishing infrastructure, no third-party systems, and no real malware
  are involved. See [attack/README.md](attack/README.md).
