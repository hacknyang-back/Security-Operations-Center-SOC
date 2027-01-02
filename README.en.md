# HackNyang SOC · Sentinel

**Trace an alert to its source and compare rules against the same evidence.**

[Download v1.5.1](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/tag/v1.5.1)　·　Ubuntu 22.04 / 24.04　·　[한국어](README.ko.md)

**Quick start**　Extract on an isolated server, follow the [installation steps](docs/INSTALL.en.md) and run scripts/verify_install.sh to check the installation.

Replay an incident in the 24-unit academy and explain how a rule change affects false positives.

<p align="center"><img src="docs/screenshots/readme/dashboard.png" width="620" alt="HackNyang SOC · Sentinel — Trace an alert to its source and compare rules against the same evidence."></p>

[Lab and operations guide](docs/SENTINEL_GUIDE.en.md)

<details>
<summary><strong>Files and SHA-256</strong></summary>

#### [v1.5.1](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/tag/v1.5.1) · 2027-01-03

- [hacknyang-soc-sentinel-1.5.1.tar.gz](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/download/v1.5.1/hacknyang-soc-sentinel-1.5.1.tar.gz)

[SHA256SUMS](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/download/v1.5.1/SHA256SUMS)

Put both files in one folder and run `sha256sum -c SHA256SUMS`. The release page shows the same value.

</details>

<details>
<summary><strong>Test results, limitations and development history</strong></summary>

1,029 checks passed on Ubuntu 22.04. Against 30 attacks built from the real order of SSH alerts, the low-and-slow and distributed rules fired every time (v1.5.0: never). This version has not yet been checked on Ubuntu 24.04 or on a live installation.

[Setup & usage](docs/INSTALL.en.md) · [Tests](VERIFICATION.md) · [History](CHANGELOG.md) · [Roadmap & gaps](docs/ROADMAP.md)

</details>
