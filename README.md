# SMB Brute-Force Simulation & Windows Security Log Investigation

## Overview
Simulated an SMB (`TCP Port 445`) password-guessing attack from a Kali Linux VM against a Windows 11 endpoint in an isolated VirtualBox lab to analyze authentication telemetry (`Event ID 4625` & `4624`) and perform L1 SOC alert triage.

## Lab Environment & Indicators of Compromise (IOCs)
* **Attacker Machine:** Kali Linux (`10.153.76.165`)
* **Target Host:** `DEEPAK` (`10.153.76.32` – Windows 11 Build 26100)
* **Targeted Account:** `DEEPAK\windows`
* **Protocol / Port:** SMB / TCP `445`
* **MITRE ATT&CK Mapping:** Credential Access – Brute Force: Password Guessing (`T1110.001`)

---

## Investigation Findings & Evidence

### 1. Attacker Attribution (`10.153.76.165`)
Verified the source IP address of the attacking Kali Linux machine prior to log correlation.
![Kali IP Configuration](screenshots/1_kali_ifconfig.png)

### 2. Attack Execution (`netexec` SMB Password Guessing)
Executed `netexec` against `10.153.76.32` on port `445` targeting local account `windows`, resulting in multiple failed attempts followed by valid credential discovery (`deepak\windows:windows`).
![NetExec SMB Brute Force](screenshots/2_netexec_bruteforce.png)

### 3. Failed Logon Telemetry (`Event ID 4625`)
Filtered Windows Security logs (`bruteforce_logs_16_12_26.evtx`) and identified `Audit Failure` events (`12:02:09 PM` – `12:02:11 PM`):
* **Logon Type:** `3` (Network Logon)
* **Failure Reason:** Unknown user name or bad password (`Status: 0xC000006D` / `Sub Status: 0xC000006A`)
* **Source Network Address:** `10.153.76.165` (Confirmed Kali Attacker IP)
![Event ID 4625 Details](screenshots/3_event_4625_failed.png)

### 4. Successful Compromise Verification (`Event ID 4624`)
Identified subsequent `Audit Success` event at `12:02:20 PM` confirming unauthorized authentication:
* **Logon Type:** `3` (Network Logon)
* **Account Name:** `windows` (`DEEPAK`)
* **Logon ID:** `0x947794`
![Event ID 4624 Details](screenshots/4_event_4624_success.png)

---

## Remediation & Hardening Recommendations
1. **Account Lockout Policy:** Configure Windows Local Security Policy to lock accounts for 15–30 minutes after 5 failed logon attempts.
2. **Network Segmentation & Firewall:** Restrict inbound SMB (`TCP 445`) traffic via Windows Defender Firewall to trusted administrative subnets only.
3. **Credential Hygiene:** Enforce strong password complexity and disable unused local accounts.
