# Live simulation write-up

> This is the incident-style write-up of the live run, completed from the
> captured evidence in [evidence/](evidence/). It is a template until the
> detonation has been performed; the placeholders in _italics_ are filled with
> the real Wazuh output, not assumed. The scoring is honest, as in Phase 4: a
> stage that does not fire is recorded as a gap.

## Summary

_One paragraph: a standard user on WS01 opened a phishing lure; what executed,
what called back, and which detections fired. State the overall result and any
gap._

## Timeline

| Time (UTC) | Host | Stage | Observed event | Detection |
| --- | --- | --- | --- | --- |
| _hh:mm:ss_ | WS01 | Delivery | _staged / mail event_ | _n/a or file-create_ |
| _hh:mm:ss_ | WS01 | User execution | _Sysmon 1 parent/child_ | _100260_ |
| _hh:mm:ss_ | WS01 | Callback | _Sysmon 3 to listener_ | _100261_ |
| _hh:mm:ss_ | listener | Callback received | _listener.log line_ | _corroboration_ |

## Per-stage findings

### Delivery (T1566)
_How the lure was delivered (simulated or via a mail server), and what, if
anything, that produced in telemetry._

### User execution (T1204.002 / T1059.001)
_The carrier process and the interpreter it spawned, from the captured Sysmon
Event 1. Reference evidence/01-execution-100260.*_

### Callback (T1071.001, simulated)
_The outbound connection from the interpreter to the lab listener, from Sysmon
Event 3 and the listener log. Reference evidence/02-callback-100261.* and the
marker file evidence/03-marker.txt_

### Onward chain (optional)
_If the Phase 4 techniques were run from the foothold, summarise which fired
(rules 100210 to 100251) so the sequence reads as one intrusion._

## Detection scoring

| Stage | ATT&CK | Rule | Result | Notes |
| --- | --- | --- | --- | --- |
| User execution | T1204.002 / T1059.001 | 100260 | _detected / partial / missed_ | _..._ |
| Callback | T1071.001 | 100261 | _detected / partial / missed_ | _..._ |

## Root cause and recommendations

_What let the execution happen (a user opening an attachment), and the controls
that would reduce it: attachment filtering for HTML and macro-enabled files,
blocking or warning on mshta and on script-host execution for standard users,
Office macro policy, and user-reporting. Tie back to the authentication findings
in the triage module: the controls at the gateway (DMARC enforcement, attachment
handling) and the controls at the endpoint (execution detection) are two layers
of the same defence._

## Relationship to the triage module

The [sample analyses](../analysis/) triage the email before a click; this run
shows what the endpoint sees after one. Together they cover the phishing kill
chain from the inbox to the foothold, in front of the identity attacks the rest
of the lab detects.
