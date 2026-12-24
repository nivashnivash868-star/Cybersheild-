# Operating the security dashboard

Start with the [local setup](../README.md#run-it). No database migration or additional dependency is required. Use a separate development database for simulation.

## Review an alert

1. Open **Overview** as a SOC analyst or security administrator. Priority shows up to 20 open high and critical alerts. Recent includes all severities. The counters cover the full matching population.
2. Open an alert to inspect its evidence, automation history and related events. Acknowledgement records who reviewed the alert. It leaves the incident open.
3. Use **Open incident** to see the linked case. In **Incident Management**, use the open, unassigned, severity and search filters. **Assign to me** uses your signed-in identity. An analyst's request to close a critical case still requires administrator approval.
4. In **Monitoring Center**, open **All events** for full coverage. The web, email and file tabs group known source names. New connectors may only appear in All events. The first page refreshes automatically. Older pages support manual refresh.

## Monitoring behavior

The server checks indexed event and audit IDs every two seconds, sharing a short cache across tabs in each worker. The authenticated stream at `/api/v1/dashboard/stream` sends change notifications only. Alert content comes from separate staff-only requests. Connections renew after one minute. Allow response streaming through the reverse proxy and disable buffering for this route.

The overview falls back to ten-second polling during an interruption. Summary charts refresh less frequently than the queue. The monitoring center also checks for changes every 15 seconds. Pausing the overview freezes that view while ingestion continues. A connected stream only describes the browser's connection to the application. Check source heartbeats and Zetaris ingestion separately. External ingestion has its own schedule.

## Optional IP intelligence

Set `ABUSEIPDB_API_KEY` in the backend environment and restart the service to enable manual checks. Leave it empty to keep checks disabled. Keep keys out of frontend settings and version control. Review your organization's IP sharing rules before enabling this feature.

The **Check source IP** action sends a stored public IP and a 90-day lookback to the [AbuseIPDB Check API](https://docs.abuseipdb.com/api/v2). It avoids simulated events, private addresses and raw evidence. Requests require staff access and CSRF validation and create an audit entry before the lookup. No report is submitted to the provider. No automatic enforcement follows. Failed queries leave the reputation unknown.

Each process caches up to 512 successful results for 15 minutes. The limits are ten requests per user and 30 outbound checks per process per minute. Multiple workers do not share counters. Account-wide quotas still apply.

## Reports

Choose 24 hours, 7 days, 30 days or 90 days. The chart uses hourly, daily, daily or three-day intervals respectively. Windows exclude their start and include their end. The interface displays local time and CSV timestamps use UTC. **Export CSV** uses the same snapshot as the report. **Print / PDF** opens the browser print dialog.

Flagged events have risk scores of at least 35. Incident counts use creation time and current status, so a previously resolved issue can move between status groups if reopened. Disabling simulated data removes test events, incidents with any test events and unlinked cases of unknown origin. Reports contain summaries rather than raw event evidence.

## Message detection

Run these commands from `backend/` with the project's Python environment active.

```bash
python -m pytest -q
python -m scripts.evaluate_phishing
python -m scripts.evaluate_phishing tests/data/phishing_challenge.jsonl
```

The evaluation uses the same threshold of 35 as event creation. The old detector is from commit `a1d9dab`. Both sets are hand-written and balanced, each containing 16 phishing messages and 16 benign messages. The first set informed development. The second was written after the scoring change to probe harder cases. Neither measures production effectiveness.

| Synthetic set | Version | Caught out of 16 | False alarms out of 16 | Precision | Recall | F1 |
|---|---|---:|---:|---:|---:|---:|
| Development | Previous | 10 | 8 | 55.6% | 62.5% | 0.588 |
| Development | Revised | 16 | 0 | 100% | 100% | 1.000 |
| Challenge | Previous | 6 | 2 | 75.0% | 37.5% | 0.500 |
| Challenge | Revised | 11 | 4 | 73.3% | 68.8% | 0.710 |

The revised detector catches more phishing messages on the challenge set and raises two additional false alarms. Its scores are uncalibrated. Keep a human in the review process. The evaluation covers message classification only.

For independent validation, provide a local JSONL file with one object per line, for example `{"text":"Meeting moved to Friday","label":0}`. Use 0 for benign and 1 for phishing. Pass the path to `python -m scripts.evaluate_phishing`. Use authorized, de-identified data outside the repository. Keep the evaluation set separate from training and tuning data. The command prints aggregate metrics only.
