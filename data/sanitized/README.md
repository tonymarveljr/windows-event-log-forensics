# Sanitized case data

These CSVs are derived from the analyst's supplied, verified console output. They are not raw logs, original CSV exports, or fabricated test evidence. The 16 public CSVs are a curated release, separate from the 16 private analysis artifacts inventoried at case closure.

- `log_counts.csv`: six observed event counts and aggregate hash-verification outcomes.
- `authentication_summary.csv`, `failed_logon_patterns.csv`, `failed_logon_by_day.csv`: selected event counts, failure codes and case-relative dates (case day 1 is the first observed calendar date).
- `clock_changes.csv`, `authentication_order_discrepancy.csv`: corroborated rollback and relative timestamp discrepancy; negative offsets are intentional.
- `security_control_counts.csv`, `firewall_counts.csv`: provider-specific triage and the complete firewall ID histogram for this dataset.
- `defender_configuration.csv`, `defender_prioritized.csv`, `exclusion_corroboration.csv`: configuration categories and sanitized product matches, not exclusion paths.
- `correlation_window_counts.csv`, `correlation_milestones.csv`: 30-minute window counts and selected milestones, with times rounded to milliseconds relative to window start.
- `script_block_review.csv`: counts from the selected 77-record static review; no source code or arguments are included.
- `service_installations.csv`, `installation_indicators.csv`: selected software fields and MSI product identifiers; no full paths or service accounts.

Record identifiers are scoped by log. Some subsets overlap and must not be added to the 27,748 baseline. Case-relative dates and offsets preserve relationships while avoiding disclosure of full event timestamps. Product indicator strings and state values are observations rather than proof of cause or authorization.

Private evidence is not downloadable through this repository. The public case tables can be checked using `python -m unittest discover -s tests -p "test_*.py" -v` from the repository root.
