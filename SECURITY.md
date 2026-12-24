# Security & RF Operational Policy

## Reporting a Vulnerability

Please report security issues responsibly via GitHub Security Advisories at
<https://github.com/siderix/swifi/security/advisories> or by emailing the
maintainers listed in [CITATION.cff](CITATION.cff). Include reproduction steps
and affected commit/file paths rather than filing a public issue with exploit
details.

## Deployment Security Checklist

- **Rotate the Default Wi-Fi Passphrase:** Change the initial demonstration
  passphrase in `/etc/swifi/router_config.json` (or via the dashboard **Wi-Fi
  Networks** tab) before operating SWiFi outside an isolated laboratory. Keep
  `/etc/swifi/router_config.json` readable only by root (`chmod 0600`).
- **Protect the Management API:** Set a strong `SWIFI_API_TOKEN` in
  `/etc/systemd/system/swifi.service` (see [deploy/swifi.service](deploy/swifi.service))
  or bind `--bind 127.0.0.1` / an isolated management VLAN before exposing the
  HTTP/SSE control plane on a shared network.
- **Credential Hygiene in Benchmarks:** Always pass WPA3 passphrases to
  `tools/swifi_bench.py` via the `SWIFI_PSK` environment variable or a
  `chmod 0600` `--psk-file`, never on the command line or inside Git.

## RF Spectrum Compliance

SWiFi operates in the 2.4 GHz and 5 GHz ISM/UNII bands (including 160 MHz
channels) via direct-RF converters and an external sub-6 GHz TDD RF front-end.
Users are responsible for complying with local regulatory limits (e.g., FCC Part
15, ETSI EN 300 328 / EN 301 893), transmit power/EIRP limits, DFS/TPC
requirements on DFS channels, and conducted-vs-radiated test rules. Verify
complementary TDD T/R switch polarity and fail-safe defaults (`PMOD0_0/4` Link 0
and `PMOD0_1/5` Link 1 default to RX mode on reset) before connecting external
power amplifiers.
