# 0011: Do not check addresses and files against outside lists for now

- **Status:** Accepted
- **Date:** 2027-01-01

## Context

About half of the sources in [how analysts investigate](../research/2026-12-31-how-analysts-investigate.md#2-do-our-eight-checks-match) check whether an address or a file is already known to be bad. Our checklist does not. Asking an outside service tells it what we are looking at, so this is decided before any code.

Two things in our alerts could be checked: the source address of a sign-in, and the hash of a changed file. A hash is a fingerprint: the same file always gives the same one.

**How the facts were collected.** No address, hash or other data of ours was looked up, and no account was made. Most official sites could not be opened from the machine used. Each fact links to its source, and [Sources](#sources) gives the date and says whether the page itself was read or only what a web search showed of it. Where only a search result was read, someone must read the full page before the list is used.

## Options considered

"Request details" means what any download shows the other side: our public internet address, the time and the name of the program. A key also shows which account is asking.

| Option | Cost | Licence | Limits and age of the data | Data that leaves our network |
| --- | --- | --- | --- | --- |
| **Use none** | None | None needed | The report cannot say that an address or file is known to be bad | Nothing |
| **Downloaded lists of addresses** | | | | |
| Spamhaus DROP: address ranges run by criminals | Free [[S1]][S1] | Free for any organisation [[S2]][S2]. A product must name The Spamhaus Project and keep the date and copyright text with the data [[S1]][S1] [[S4]][S4]. Their name may not be used in marketing or other commercial material, and no rights to the data are given [[S3]][S3] | Download at most once a day [[S4]][S4]. Spamhaus checks the entries again every day [[S1]][S1]. 1,486 ranges with 15.1 million addresses in a copy of 2026-12-27 [[S5]][S5] | Request details, once a day |
| IPsum: addresses collected from more than 30 public lists, each with the number of lists that name it | Free, no key [[S6]][S6] | Public domain [[S7]][S7]. It does not say whether the lists it is made from allow this | New every 24 hours [[S6]][S6]. 173,111 addresses, of which 21,533 are on three or more lists [[S8]][S8] | Request details, to GitHub, once a day |
| blocklist.de: addresses that attacked servers, for example over SSH | Free [[S9]][S9] | None found. Use at your own risk [[S10]][S10] | Last 48 hours, new every 30 minutes [[S10]][S10]. 26,793 addresses in a copy of 2026-12-31 [[S11]][S11] | Request details |
| Feodo Tracker: servers that control infected machines | Free [[S12]][S12] | Commercial use allowed [[S12]][S12] | New every 5 minutes [[S13]][S13], but the list is empty now [[S14]][S14] | Request details |
| ThreatFox: addresses, web names and hashes linked to malware | Free. Companies may have to pay [[S15]][S15] | Fair use. The full terms were not seen [[S15]][S15] | Needs a key [[S16]][S16]. Entries older than 6 months are left out [[S17]][S17] | Request details and our key |
| **Online services for addresses** | | | | |
| AbuseIPDB | Free plan. Paid from 19 dollars a month, billed yearly [[S18]][S18] | Free plan not for commercial use. No resale of the data [[S19]][S19] | 1,000 checks a day, or 10,000 on the cheapest paid plan [[S18]][S18]. Counts reports of the last 1 to 365 days, 30 if not set [[S20]][S20] | **The address**, the number of days, our key and request details, for every check |
| AbuseIPDB, its worst addresses as a download | Same | Same | 10,000 addresses, 5 downloads a day [[S18]][S18] | Request details and our key |
| GreyNoise Community | Free [[S21]][S21] | Internal business use allowed. The data may not train a model [[S22]][S22] | 50 searches a week, or 10 a day without an account. A key needs a business email address [[S21]][S21]. Looks back 90 days [[S23]][S23] | **The address** and request details, and our key if we have one, for every check |
| AlienVault OTX | Free [[S24]][S24] | Non-commercial use only [[S24]][S24] | 10,000 requests an hour with a key, from an old post [[S25]][S25] | **The address**, our key and request details, for every check |
| **Downloaded lists of files** | | | | |
| MalwareBazaar: hashes of malware | Free. Companies may have to pay [[S26]][S26] | The API page asks companies to pay. An older post allows all use [[S27]][S27] | Needs a key. Last 48 hours every 5 minutes, or everything every hour [[S28]][S28] | Request details and our key |
| NIST NSRL: hashes of known software | Free [[S29]][S29] | May be copied and passed on [[S30]][S30] | Every 3 months [[S31]][S31]. "Known" means neither good nor bad [[S32]][S32]. Size not found | Request details |
| CIRCL hashlookup, as a download | Free [[S33]][S33] | CC BY: any use, with credit [[S33]][S33] | About 700 MB, new every month. SHA-1 only, and about 1 in 10,000 unknown files looks known. A match does not say whether a file is bad [[S33]][S33] | Request details |
| **Online services for files** | | | | |
| CIRCL hashlookup, online | Free, best effort [[S33]][S33] | CC BY [[S33]][S33] | Not confirmed: the text we saw of the service page names no limit [[S33]][S33] | **The hash** and request details, for every check |
| VirusTotal | Free service with limits [[S34]][S34]. Price of the paid service not found | The free service may not be used in commercial products, or in business work that adds no new files [[S34]][S34] | 500 requests a day, 4 a minute [[S34]][S34] | **The hash**, or the address, our key and request details, for every check. An uploaded file is shared with partners [[S35]][S35] |

**Our own reasoning, not taken from a source:** the request details, and that GreyNoise and OTX receive the address. A lookup cannot work without it. The documents of AbuseIPDB [[S20]][S20], CIRCL [[S33]][S33] and VirusTotal [[S38]][S38] do name what is sent.

**What we could not find out:** how long AbuseIPDB, GreyNoise, OTX and CIRCL keep the addresses or hashes that people look up. For VirusTotal, an older privacy policy says that search terms are collected [[S36]][S36].

## Decision

Use none of them in the first version. Nothing leaves our network, and the report says: "Not checked against outside lists."

## Why

- **A match cannot prove a verdict.** A list entry says something about the address in the past, and the verdict is about what happened on our machine. At most, a match could stop the tool from suggesting "noise".
- **We could not measure the gain.** Our 110 sample alerts have two source addresses: the invented outsider (71 alerts) and our own web server (3 alerts). Neither can tell us how often a real attacker is listed.
- **File lists do not fit our alerts.** All 20 file alerts in the samples are about settings, account files and one service file. Each system has its own version of these, so we expect that lists of programs and malware rarely know them. We did not test this.
- **The online services learn every address or file we check.** Most free ones do not fit our need either. AbuseIPDB, OTX and VirusTotal limit their free use to non-commercial work or similar. AbuseIPDB has a cheap paid plan, but the address still leaves our network. GreyNoise allows internal business use, but 50 searches a week is little for a team. For CIRCL, a limit is not confirmed, and it does not say whether a file is bad.
- **Downloaded lists are the safer kind, but not free of work.** They need a daily download, an age check, a licence check and tests.

## Rules for any outside list

**What may leave our network**

| Data | May it leave? |
| --- | --- |
| Internal addresses | Never |
| Account names | Never |
| Machine names | Never |
| File contents | Never |
| File names, paths and commands | Never. They can hold names and passwords |
| Hash of a file | Never. Settings files are short and partly known, so someone could guess the content and check the guess against the hash |
| Outside source address | No. Sending it to an online service needs a new decision. It can belong to one of our own people who works from home |
| Request details of a download | Not now, because nothing is downloaded. Acceptable for a list that is approved later |

**What a result means**

- **A match is never enough for "real".** A Spamhaus range covers many addresses, IPsum also lists companies that scan the internet for research [[S6]][S6], and ThreatFox drops old entries because addresses change owner [[S17]][S17].
- **"Not listed" never means "safe", and never supports "noise".** GreyNoise, for example, answers "not found" when it has not seen the address scan the internet [[S37]][S37]. An attacker who only targets us would get that answer.
- **If a list is added later,** the report gives its name and date: "Not on the list [name] of [date]. This does not mean that the address is safe." A list that is missing or too old is a failed check.

## Consequences

**Easier**

- No licence, key, download or outside dependency to look after.
- Nobody outside learns which addresses or files we investigate.

**Harder**

- The tool leaves out a step that about half of the guides and studies include. An analyst who wants it has to do it by hand, and the rules above apply then too.
- The VirusTotal connection that comes with Wazuh must stay off. Once set up, it sends the hash by itself for every file alert it is set to cover [[S38]][S38].

**What would make us change this**

- A real system with sign-ins from the internet, where the gain can be measured.
- Analysts who use the tool say that they miss this check.

Then try one downloaded list first, as its own issue: Spamhaus DROP. It comes straight from its publisher, is free for any organisation and needs no account. IPsum is also free, but its licence does not say whether the lists it is made from allow this. Count how many outside addresses of one month are on it before anything is built into the report. Wazuh can also compare an address with a local list itself [[S39]][S39].

## Sources

All were read on 2027-01-01. **Page** means that the page or file itself was read. **Search** means that only the text shown by a web search limited to the official site was read. Such text can be old or incomplete.

| | Source | Date read | How |
| --- | --- | --- | --- |
| S1 | [Spamhaus: DROP][S1] | 2027-01-01 | Search |
| S2 | [Spamhaus: DROP and EDROP become one list][S2] | 2027-01-01 | Search |
| S3 | [Spamhaus: DROP terms][S3] | 2027-01-01 | Search |
| S4 | [Spamhaus: DROP questions][S4] | 2027-01-01 | Search |
| S5 | [FireHOL: copy of Spamhaus DROP][S5] | 2027-01-01 | Page, first lines |
| S6 | [IPsum: description][S6] | 2027-01-01 | Page |
| S7 | [IPsum: licence][S7] | 2027-01-01 | Page |
| S8 | [IPsum: the list of 2027-01-01][S8], counted by us | 2027-01-01 | Page |
| S9 | [blocklist.de: home page][S9] | 2027-01-01 | Search |
| S10 | [blocklist.de: export][S10] | 2027-01-01 | Search |
| S11 | [FireHOL: copy of blocklist.de][S11] | 2027-01-01 | Page, first lines |
| S12 | [Feodo Tracker: about][S12] | 2027-01-01 | Search |
| S13 | [Feodo Tracker: blocklist][S13] | 2027-01-01 | Search |
| S14 | [Feodo Tracker: questions][S14] | 2027-01-01 | Search |
| S15 | [ThreatFox: API][S15] | 2027-01-01 | Search |
| S16 | [ThreatFox: export][S16] | 2027-01-01 | Search |
| S17 | [ThreatFox: questions][S17] | 2027-01-01 | Search |
| S18 | [AbuseIPDB: plans and prices][S18] | 2027-01-01 | Search |
| S19 | [AbuseIPDB: legal information][S19] | 2027-01-01 | Search |
| S20 | [AbuseIPDB: API][S20] | 2027-01-01 | Search |
| S21 | [GreyNoise: Community API][S21] | 2027-01-01 | Search. Another GreyNoise page says 50 a day |
| S22 | [GreyNoise: terms][S22] | 2027-01-01 | Search |
| S23 | [GreyNoise: Community response][S23] | 2027-01-01 | Search |
| S24 | [OTX: user agreement][S24] | 2027-01-01 | Search |
| S25 | [OTX: post about the API][S25] | 2027-01-01 | Search. The post is about 9 years old |
| S26 | [MalwareBazaar: API][S26] | 2027-01-01 | Search |
| S27 | [abuse.ch: introducing MalwareBazaar][S27] | 2027-01-01 | Search |
| S28 | [MalwareBazaar: export][S28] | 2027-01-01 | Search |
| S29 | [NIST: current NSRL files][S29] | 2027-01-01 | Search |
| S30 | [NIST: Special Database 28][S30] | 2027-01-01 | Search |
| S31 | [NIST: NSRL introduction][S31] | 2027-01-01 | Search |
| S32 | [NIST: NSRL questions][S32] | 2027-01-01 | Search |
| S33 | [CIRCL: hashlookup][S33] | 2027-01-01 | Search |
| S34 | [Wazuh 4.14.12: VirusTotal terms][S34]. [VirusTotal's own page][S34b] says the same | 2027-01-01 | Page. VirusTotal's own: search |
| S35 | [VirusTotal: how it works][S35] | 2027-01-01 | Search |
| S36 | [VirusTotal: older privacy policy][S36] | 2027-01-01 | Search |
| S37 | [GreyNoise: Community API][S37] | 2027-01-01 | Search |
| S38 | [Wazuh 4.14.12: VirusTotal connection][S38] | 2027-01-01 | Page |
| S39 | [Wazuh 4.14.12: local lists][S39] | 2027-01-01 | Page |

[S1]: https://www.spamhaus.org/blocklists/do-not-route-or-peer/
[S2]: https://www.spamhaus.org/resource-hub/network-security/spamhaus-drop-and-edrop-to-become-a-single-list/
[S3]: https://www.spamhaus.org/drop/terms/
[S4]: https://www.spamhaus.org/faqs/do-not-route-or-peer-drop/
[S5]: https://github.com/firehol/blocklist-ipsets/blob/master/spamhaus_drop.netset
[S6]: https://github.com/stamparm/ipsum
[S7]: https://github.com/stamparm/ipsum/blob/master/LICENSE
[S8]: https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt
[S9]: https://blocklist.de/
[S10]: https://www.blocklist.de/en/export.html
[S11]: https://github.com/firehol/blocklist-ipsets/blob/master/blocklist_de.ipset
[S12]: https://feodotracker.abuse.ch/about/
[S13]: https://feodotracker.abuse.ch/blocklist/
[S14]: https://feodotracker.abuse.ch/faq/
[S15]: https://threatfox.abuse.ch/api/
[S16]: https://threatfox.abuse.ch/export/
[S17]: https://threatfox.abuse.ch/faq/
[S18]: https://www.abuseipdb.com/pricing
[S19]: https://www.abuseipdb.com/legal
[S20]: https://docs.abuseipdb.com/api/v2
[S21]: https://docs.greynoise.io/docs/using-the-greynoise-community-api
[S22]: https://www.greynoise.io/terms
[S23]: https://docs.greynoise.io/docs/community-response
[S24]: https://www.levelblue.com/legal/otx-eula-terms
[S25]: https://levelblue.com/blogs/security-essentials/the-upgraded-alienvault-otx-api-ways-to-score-swag
[S26]: https://bazaar.abuse.ch/api/
[S27]: https://abuse.ch/blog/introducing-malwarebazaar/
[S28]: https://bazaar.abuse.ch/export/
[S29]: https://www.nist.gov/itl/csd/secure-systems-and-applications/national-software-reference-library-nsrl/nsrl-download-0
[S30]: https://www.nist.gov/srd/nist-special-database-28
[S31]: https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl/about-nsrl/nsrl-introduction
[S32]: https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl/about-nsrl/nsrl-frequently-0
[S33]: https://www.circl.lu/services/hashlookup/
[S34]: https://github.com/wazuh/wazuh-documentation/blob/v4.14.12/source/user-manual/capabilities/malware-detection/virus-total-integration.rst#terms-of-service
[S34b]: https://docs.virustotal.com/reference/public-vs-premium-api
[S35]: https://docs.virustotal.com/docs/how-it-works
[S36]: https://docs.virustotal.com/docs/historic-privacy-policy
[S37]: https://docs.greynoise.io/reference/getcommunityip
[S38]: https://github.com/wazuh/wazuh-documentation/blob/v4.14.12/source/user-manual/capabilities/malware-detection/virus-total-integration.rst#how-it-works
[S39]: https://github.com/wazuh/wazuh-documentation/blob/v4.14.12/source/user-manual/ruleset/cdb-list.rst
