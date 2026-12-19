# Blue Range Lab

Two defensive exercises: an isolated SOC workflow and an offline network-policy simulator.
Status: offline prototype; sample fixtures and eight automated tests passed locally. See Run and validation for scope and limitations.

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

## Run and validation
With Node.js already installed, from this folder:
`node lab.js soc soc-events.json`
`node lab.js network network.json`
`node --test lab.test.js`

On Node.js v26.13.1, the samples produced two SOC cases, three passing network tests and two denied flows. Eight automated tests passed, covering sample outputs, the window boundary, expired failures, identity separation, first-match order, CIDR edges and invalid inputs.
This validates only these offline synthetic cases, not live VM collection, production coverage or firewall enforcement. Review case evidence before any response.