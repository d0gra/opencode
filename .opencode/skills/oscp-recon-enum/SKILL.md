---
name: oscp-recon-enum
description: OSCP recon and enumeration playbook — full port sweep, per-service manual enumeration, and the host-triage block that finds pivots. Use at the start of every target and on every new shell. Only manual/allowed tools; exam-banned scanners are hard-blocked in OSCP mode.
---

# Recon & enumeration (OSCP)

Scope-check first. Never scan a host before the operator has confirmed it in scope.

## Port scanning (never top-ports only)
- Quick: `nmap -sC -sV -T4 --top-ports 1000 <ip>` for immediate wins.
- Full, in parallel: `nmap -p- -T4 --min-rate 2000 <ip>`, then service-scan any NEW high ports (`-sCV -p <ports>`). High ports (8080/8443/9090/49152+) are common.
- UDP top-20: `nmap -sU --top-ports 20 -T4 <ip>` (SNMP/TFTP/DNS are staples).
- Mass vulnerability scanners (Nessus, OpenVAS, NeXpose, etc.) are banned and hard-blocked here — read `nmap` NSE output and verify by hand instead.

## Per-service enumeration
- Web: `gobuster`/`feroxbuster dir` + `vhost`, `whatweb`, `nikto`, `wpscan`/`droopescan`/`joomscan`. Read source + robots.txt; proxy everything.
- SMB: `smbclient -L //<ip>/`, `smbmap -H <ip>`, `nxc smb <ip> --shares --users`, `rpcclient -U "" <ip>` (`enumdomusers`, `querydispinfo`).
- SMTP: user enum `smtp-user-enum -M VRFY -U users.txt -t <ip>`.
- MSSQL: `mssqlclient.py` / `nxc mssql` — `xp_cmdshell`, linked servers, `sysadmin`.
- MySQL / PostgreSQL: creds, `INTO OUTFILE` / `COPY ... TO PROGRAM`, UDF.
- Redis: `redis-cli -h <ip>` — unauth, module-load RCE, write SSH key/webshell.
- Kerberos/AD: `kerbrute userenum`, `nxc`, `rpcclient`.
- WinRM (5985/5986): `nxc winrm` to test, `evil-winrm` to use.
- SNMP `snmpwalk -v2c -c public <ip>`; NFS `showmount -e <ip>`; FTP anon + version CVEs; IMAP/POP3.

## Host triage — run on EVERY shell, immediately
- Identity/priv: `id` / `whoami /priv` + `whoami /groups`.
- Interfaces/routes: `ip a`, `ss -tlnp` / `ipconfig /all`, `route`/`netstat -rn`.
- A second NIC or an internal-only listening port is a pivot — flag it and load `oscp-pivoting`.

End by naming the first exploitation move and which skill to load (`oscp-web-manual`, etc.).
