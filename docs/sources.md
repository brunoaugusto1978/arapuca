# Sources

## Official alerts

- CISA, 30 November 2026: [Defending Against Malicious Use of Agentic Offensive Frameworks](https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks)
- FBI, 13 November 2026: [FLASH-20261113-001](https://www.ic3.gov/CSA/2026/261113.pdf)
- FBI, 5 December 2026: [public service announcement](https://www.ic3.gov/PSA/2026/PSA261205)

## Where our strings come from

- Tool names: feeds of [ThreatDefence/agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections), MIT. See the [notice](../NOTICE).
- Impossible values, file names and marks used by `hunt`, `inspect` and `gateway`: published by incident responders, among them [Unit 42](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-10-30-activity-using-ARTEX-agentic-AI.txt), [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) and [S-RM](https://www.s-rminform.com/latest-thinking/artex-in-the-wild-lessons-from-responding-to-agentic-ai-attacks), and collected in the same ThreatDefence project.

## Rules for your SIEM, IDS and WAF

Arapuca does not copy other people's rules: get them from whoever maintains them. The ThreatDefence project has Sigma, Sentinel, Splunk, Elastic, Suricata, Zeek and YARA rules, and rules for Cloudflare, AWS WAF and Azure WAF.

```bash
git clone https://github.com/ThreatDefence/agentic-attack-detections
python3 -m arapuca hunt access.log --feed agentic-attack-detections/feeds/by-framework/artex/ipv4.txt
```

## Browser behaviour

- [Fetch Metadata Request Headers](https://www.w3.org/TR/fetch-metadata/), W3C: the standard behind `borrowed_browser`
