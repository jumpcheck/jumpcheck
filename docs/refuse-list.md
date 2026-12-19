# What the bundle compiler refuses

Rendered from `data/refuse-list.toml` by `python tools/check.py --write`; do not edit by hand. The compiler
(`ceremony/policy.go`) embeds the same file, so this page and the compiler cannot disagree (case K4).

A target on a listed TCP port is refused whatever its rule kind. An entry without ports is refused by what
it is: a UDP address, or an `rdp` target without `nla_tls = true`.

| Refused | TCP ports | Why |
|---|---|---|
| UDP targets (SNMP, IPMI 623, syslog) | 161, 162, 514, 623 | the node forwards TCP only; UDP belongs to a separate collector or gate role |
| RDP without Network Level Authentication over TLS | - | without NLA the target shows its logon screen, and its pre-authentication code, to anyone who reaches the port |
| dynamic-port protocols (WMI/DCOM, active FTP) | 21, 135 | ports cannot be pinned in a bundle |
| SMB admin shares, PsExec | 139, 445 | classic lateral-movement path |
| cleartext legacy (Telnet, SNMPv1/2c, classic VNC auth) | 23 | credentials in clear text |
| Docker API on 2375 | 2375 | unauthenticated root on the host; use DOCKER_HOST=ssh:// |
| WinRM over HTTP 5985 | 5985 | use PowerShell over SSH or WinRM HTTPS 5986 |
| PLC protocols other than Modbus/TCP (S7, EtherNet/IP, DNP3), and Modbus writes | 102, 20000, 44818 | no authentication of their own; the node can enforce only Modbus reads (function codes 1 to 4, P2) |
