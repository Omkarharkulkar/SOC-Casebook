# CASE-006 Investigation Findings

| ID | Finding | Evidence | Assessment |
|---|---|---|---|
| F-01 | Automated vulnerability scanning against Joomla | IIS and Stream HTTP request patterns; Acunetix indicators and file/path probes | Confirmed |
| F-02 | Application-associated command execution | Sysmon process telemetry showing php-cgi.exe spawning cmd.exe | Confirmed |
| F-03 | Executable launched from Joomla web directory | Sysmon process creation for 3791.exe, running as NT AUTHORITY\IUSR | Confirmed |
| F-04 | Executable spawned command-shell processes | Sysmon process ancestry for 3791.exe and cmd.exe | Confirmed |
| F-05 | Suspicious outbound network activity | Sysmon network events initiated by php-cgi.exe and 3791.exe | Confirmed |
| F-06 | Command-and-control activity | Suspicious outbound connections, but insufficient corroboration of C2 purpose | Suspected; not confirmed |
| F-07 | Data exfiltration or full impact | Not established by the selected exports | Undetermined |

## Overall Assessment

The combination of web request activity, application-associated command execution, execution of an additional binary from the web directory and suspicious outbound connections supports a high-confidence finding of web-server compromise.

Do not interpret HTTP success responses as proof of exploitation. Do not describe the outbound connections as confirmed command-and-control without further corroboration.
