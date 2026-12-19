# Blue Range Lab

Two defensive exercises: an isolated SOC workflow and an offline network-policy simulator.
Status: prepared only. The code and examples have not been run or validated.

## Design and boundaries
A future VM lab should use an isolated virtual network, not a bridged production network. Use only authorized systems.
A client VM and log-analysis VM can exchange sanitized exports. This repository does not create VMs, collect live logs, or modify firewalls.

## SOC exercise
Normalize authentication events as a JSON array with id, UTC time, host, user and action. See soc-events.json for synthetic examples.
The analyzer correlates by host and user in a rolling ten-minute window: five failures produce a case; a success after at least five failures produces another.
Cases contain evidence IDs and a triage prompt, not a conclusion. Review source logs and host context; document findings, disposition and rationale.
Duplicate IDs or equal timestamps can produce ambiguous or duplicate cases. Tune thresholds and validate with representative benign and suspicious events before use.

## Network-defense exercise
network.json defines ordered IPv4 CIDR rules, expected test outcomes and synthetic flows. First match wins; no match defaults to deny.
The report includes each test's expected and actual verdict, pass status, per-flow verdicts and a denied-flow count.
Rules use src and dst CIDRs, protocol and destination port; protocol or port may be "any". Actions are "allow" or "deny".
This simplified model has no IPv6, connection state, NAT, packet capture or enforcement. Validate inputs and compare with real-device behavior separately.

## Future use
With Node.js already available, from this folder use the following commands to print JSON reports. They were not executed during preparation.
`node lab.js soc soc-events.json`
`node lab.js network network.json`

Expected from the fixtures, not verified: two SOC cases for lab-user and three passing network tests, with two denied flows.
Next, check window boundaries, nonmatching users, first-match order and CIDR edges; review case evidence before any response.