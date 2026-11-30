# CASE-006 Source Register

## Dataset

**Source:** Splunk Boss of the SOC (BOTS) v1 dataset  
**Publisher location:** `https://s3.amazonaws.com/botsdataset/botsv1/csv-by-sourcetype/`  
**Dataset licence:** CC0, as identified in the dataset's published materials.  
**Retrieval date:** Not recorded in the investigation notes; intentionally
left unspecified rather than inferred from local file timestamps.  
**Published solution/answer key use:** Not recorded in the investigation
notes. No answer-key-derived claim is used as evidence in this report.

## Selected exports

| Evidence ID | Export | SHA256 | Purpose |
|---|---|---|---|
| E-006-01 | `botsv1.iis.csv.gz` | `d9b319a6a379ebe9c69968a44cbce3efcf8f561172107433930a17f6311f715b` | IIS web-server telemetry |
| E-006-02 | `botsv1.stream-http.csv.gz` | `9a068751de9162c1a043f1b13f458263e67f4a9cacb2931169f890dbb020ee4a` | HTTP request and response telemetry |
| E-006-03 | `botsv1.sysmon.csv.gz` | `f563fd82689e2efb62f879ba2e2a975279452bed504371ec7fdeaa71e032d4ae` | Windows Sysmon operational telemetry |

The source exports are retained in private local storage and are not
committed to this repository. Hashes are reproduced from the local
evidence manifest.
