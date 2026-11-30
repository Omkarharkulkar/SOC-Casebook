# CASE-006 Investigation Findings

| ID | Finding | Evidence | Severity | Confidence | Assessment |
|---|---|---|---|---|---|
| F-01 | Automated vulnerability scanning against Joomla | E-006-01, E-006-02: IIS/HTTP request patterns, Acunetix indicators and file/path probes | High | High | Confirmed |
| F-02 | Joomla file-manager directory listing exposed `3791.exe` in web root | E-006-02: `com_extplorer` directory-listing response at 21:52:47 UTC | High | High | Confirmed |
| F-03 | Application-associated command execution | E-006-03: Sysmon process telemetry showing `php-cgi.exe` spawning `cmd.exe` | High | High | Confirmed |
| F-04 | Executable launched from Joomla web directory | E-006-02 and E-006-03: HTTP directory listing followed by Sysmon process creation for `3791.exe` | High | High | Confirmed |
| F-05 | Executable spawned command-shell processes | E-006-03: Sysmon process ancestry for `3791.exe` and `cmd.exe` | High | High | Confirmed |
| F-06 | Suspicious outbound network activity | E-006-03: Sysmon connections initiated by `php-cgi.exe` and `3791.exe` | High | High | Confirmed |
| F-07 | Command-and-control activity | E-006-03: suspicious outbound connections without sufficient purpose/protocol corroboration | High | Low | Suspected; not confirmed |
| F-08 | Data exfiltration or full impact | Selected exports do not establish data transfer or full scope | Undetermined | Undetermined | Undetermined |

## Overall Assessment

The combination of web request activity, application-associated command
execution, an executable listed in the web root shortly before execution,
and suspicious outbound connections supports a high-confidence finding
of web-server compromise.

HTTP success responses are not treated as proof of exploitation. The
outbound connections are not described as confirmed command-and-control
without further corroboration.
