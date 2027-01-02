# Sentinel lab and operations guide · v1.5.0

[Home](../README.md) · [English overview](../README.en.md) · [한국어](SENTINEL_GUIDE.ko.md) · [Release and downloads](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/tag/v1.5.0)

Pick one alert, trace it to its source and explain what changes when a rule changes. All measurements below come from the published release records.

## 1. Prepare the installation

- **New lab** — Use an isolated Ubuntu environment. Earlier lab guidance listed 2 vCPUs, 4 GiB RAM and 20 GiB disk as minimums. Budget separately for raw event retention and backups. These figures do not guarantee throughput.
- **Upgrade from v1.4.0** — Back up first. Record the previous version and last successful ingestion time. Check that the backup can be restored in a separate environment.
- Download the packaged tar.gz and SHA256SUMS together from the [official release](https://github.com/hacknyang-back/Security-Operations-Center-SOC/releases/tag/v1.5.0). Avoid mixing them with GitHub’s auto-generated source archives. Stop if verification fails. Follow the applicable section in the [release installation and upgrade instructions in Korean](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/v1.5.0/README.md#빠른-시작).

Check installation integrity, console startup and sample events for the selected time range separately. A responsive console alone cannot establish that ingestion is working. After an upgrade, verify sign-in, access to existing incidents and restored lesson progress.

## 2. Follow the evidence

| Question | What to check |
| --- | --- |
| Did data arrive? | Compare source and last receipt time in the same window. Distinguish delayed input from an absence of alerts. |
| What triggered the alert? | Identify the fields in the raw event that match the rule. Only some events produce alerts. |
| Why were alerts grouped? | Compare timestamps and shared assets. Flag alerts whose connection to the incident is unclear. |
| Is the response justified? | Preview the playbook and list any remaining human checks. A preview does not establish that an action ran. |

Preview FAC, LAC and KSC result files before importing a selection manually. Automatic import is off by default. Check each installation separately for backlog growth, stalled ingestion and recovery.

[Architecture and flow](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/v1.5.0/docs/ARCHITECTURE.md) · [Data sources](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/v1.5.0/docs/DATA_SOURCES.md) · [Feature inventory](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/v1.5.0/docs/FEATURE_INVENTORY.md) · [Playbooks](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/v1.5.0/docs/PLAYBOOKS.md)

## 3. Teach one session

The academy has 24 units across eight levels. It supports instructor grading and progress recovery. Course levels grant no operational privileges.

1. **Predict** — Have students record expected alerts and possible false positives for a synthetic example.
2. **Compare** — Replay the incident with the same input and time window. Compare one rule change at a time. Flag conditions outside the supported subset of Sigma conversion.
3. **Explain** — Ask for three observations covering alerts that changed, evidence that stayed the same and remaining uncertainty. Keep personal data out of student submissions.
4. **Assess** — Check whether students can locate supporting evidence and distinguish unknowns from findings. Verify saved progress at the next session.

## 4. Interpret the release checks

| Published result | Scope |
| --- | --- |
| 965 checks passed on each of Ubuntu 22.04 and 24.04 | These suites overlap. Do not add their totals. |
| A real Wazuh installation processed synthetic input. The database matched 436 alerts and 362,625 raw events. | No ingestion errors or duplicate IDs were reported in that upgrade test. It does not measure field detection accuracy. |
| The largest observed write-ahead log was 16 MiB across two runs at 2,000 events per second. | Reducing log space came with a 6.4–8.7% slowdown in initial ingestion of one million synthetic events versus the previous candidate. Sustained throughput remains unverified. |

Physical external devices and classroom outcomes need further validation. Check the date and version before applying earlier measurements. STEP 10 AI agent integration is outside this release.

[Final checks and earlier candidates](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/v1.5.0/VERIFICATION.md) · [Pending validation](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/v1.5.0/docs/TO_VERIFY.md) · [Change log](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/v1.5.0/CHANGELOG.md) · [Roadmap](https://github.com/hacknyang-back/Security-Operations-Center-SOC/blob/v1.5.0/docs/ROADMAP.md)
