# 0006: No public security datasets for now

- **Status:** Accepted
- **Date:** 2026-12-27

## Context

The platform needs security data to test storage, search and investigations. Phase 1 already produces alerts from our own Wazuh lab. This record decides whether public datasets should be added to them.

A dataset is useful here if it can answer the [investigation checklist](../architecture.md#how-an-alert-is-investigated). That needs a source IP, a rule with a level, a machine, an account, a time, and whether a login succeeded.

The review used the official dataset pages. For CSE-CIC-IDS2018, the column names of all ten flow files and the Ubuntu logs of all ten days were also checked, along with the Windows logs of one day (14 February 2018). The other datasets were not downloaded.

## Options considered

| | Licence | Size | Format |
| --- | --- | --- | --- |
| [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) | "Publicly available for researchers", with a citation. Redistribution is not mentioned. | About 51 GB of captured traffic over 5 days | Captured traffic (PCAP) and labelled network flows (CSV) |
| [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html) | Redistribution allowed, with a citation and a link | 486 GB in total. Flows are 6.9 GB and machine logs 1.9 GB compressed. | PCAP, labelled flows (CSV), Windows event logs and Ubuntu system logs |
| [CTU-13](https://www.stratosphereips.org/datasets-ctu13) | [CC BY 2.0](https://mcfp.felk.cvut.cz/publicDatasets/CTU-13-Dataset/) | 1.9 GB compressed | Labelled flows, PCAP of the botnet traffic, and the malware programs themselves |
| [LANL 2015](https://csr.lanl.gov/data/cyber1/) | CC0 (no restrictions). The download page asks for an email address. | About 12 GB compressed, 1.6 billion events over 58 days | CSV: logins, processes, flows, DNS, and a list of known attack logins |
| [LANL 2017](https://csr.lanl.gov/data/2017/) | CC0, same download page | Not stated. About 90 days, one file per day. | Windows events (JSON) and flows (CSV) |

None of them contains alerts, so none has a rule or a level. The rest of the fit:

| | Source IP | Machine | Account | Login result | Attacks labelled |
| --- | --- | --- | --- | --- | --- |
| CIC-IDS2017 | Yes | By IP only | No | No | Yes, with [known errors](https://intrusion-detection.distrinet-research.be/CNS2022/index.html) |
| CSE-CIC-IDS2018 | In 1 of 10 flow files | In the logs | No | No | Flows only, with [known errors](https://intrusion-detection.distrinet-research.be/CNS2022/index.html) |
| CTU-13 | In the flows | By IP only | No | No | Yes |
| LANL 2015 | No, replaced by computer codes | Yes, as codes | Yes, as codes | Yes | Yes, for logins |
| LANL 2017 | No, replaced by device codes | Yes, as codes | Yes, as codes | Yes | No labels described |

The CSE-CIC-IDS2018 logs looked the most promising, because Wazuh reads the same kinds of log. They do not hold the login evidence: the Ubuntu logs have no SSH login lines on any day, including the day of the SSH password attack, and the Windows logs checked have no login events.

## Decision

Use none of these datasets. Tests use the alerts from our own Wazuh lab.

If a later phase needs a large volume of login data, look at LANL 2015 first.

## Why

- Without a rule and a level, checks 2 and 3 cannot run. We would have to invent those values, and the tests would then measure our own guesses.
- No dataset has both a source IP and a login result, which check 5 needs together.
- Our lab alerts come in the exact format the Wazuh pack has to read.
- LANL 2015 is the closest: it has machines, accounts, login results and labelled attack logins, and its licence has no restrictions. Its times count from 1 instead of giving real dates.

## Consequences

- No dataset has to be downloaded, stored or credited.
- The lab must produce every alert type that the checklist needs, including a successful login after failures.
- The lab gives a small number of alerts. Search speed on large volumes stays untested until data is generated or a dataset is added.
- Look again if the platform gets a use case built on network flows, or if tests need more volume than the lab gives.
