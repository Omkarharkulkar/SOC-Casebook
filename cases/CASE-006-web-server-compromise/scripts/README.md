# CASE-006 Analysis Scripts

These scripts analyze selected CSV-by-sourcetype exports from the public
Splunk BOTS v1 dataset. Raw exports remain outside the repository.

## profile_bots.py

Initial profiling of IIS and Stream HTTP telemetry.

Inputs:
- `botsv1.iis.csv.gz`
- `botsv1.stream-http.csv.gz`

Run from the case directory:

    python3 scripts/profile_bots.py --data-dir ~/case006-private

Records and time ranges, IIS methods/statuses/client IPs/URIs, HTTP sites,
methods/statuses/IPs/paths, and malformed JSON counts are profiled.

Recorded output: `analysis/initial-profile.txt`.

## pivot_bots.py

Targeted pivots across IIS, Stream HTTP and Sysmon telemetry.

Required arguments:

- `--data-dir` — directory containing the three compressed BOTS exports.
- `--out-dir` — directory for generated pivot CSV files.

Example:

    python3 scripts/pivot_bots.py \
      --data-dir ~/case006-private \
      --out-dir analysis/output

Generated files:

- `iis-client-23.22.63.114.csv` — IIS requests from the selected client IP.
- `stream-http-ip-filename-pivot.csv` — HTTP events matching the client IP
  or mentioning `3791.exe`.
- `sysmon-process-pivot.csv` — selected process creation events.
- `sysmon-network-pivot.csv` — selected initiated outbound connections.
- `sysmon-event-counts.csv` — event ID counts for the full export and
  10 August 2016.

The Stream HTTP pivot includes a `raw_event` field containing the original
event JSON. Treat this as raw evidence and keep generated output private;
do not commit it without removing that field and reviewing the remaining
derived data for sensitive content.

The Sysmon `hashes` field preserves the source `Hashes` value, which may
contain multiple hash algorithms rather than a single SHA-256 value.

## Time handling

Sysmon timestamps are UTC. The IIS pivot preserves the raw timestamp as
UTC and also retains the source `_time` field in MDT. These timestamps
were compared and the observed offset is six hours (MDT = UTC−6).

## Reproducibility

Both scripts accept explicit input paths. The pivot script also accepts an
explicit output directory. Raw exports and generated intermediate pivots
are retained privately; findings and selected results are documented in
the case analysis and incident report.
