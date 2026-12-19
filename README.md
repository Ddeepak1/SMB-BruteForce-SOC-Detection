# SMB Brute-Force Simulation & Windows Security Log Investigation

## Overview
Simulated an SMB (`TCP Port 445`) password-guessing attack from a Kali Linux VM against a Windows target in an isolated lab environment to analyze authentication telemetry (`Event ID 4625` & `4624`) and perform L1 SOC alert triage.

## Repository Structure
* `README.md` — Investigation summary, IOCs, timeline, and remediation steps
* `bruteforce logs 16_12_26.evtx` — Filtered Windows Security event log export
* `screenshots/`
  * `1_kali_ifconfig.png` — Kali Linux attacker IP verification
  * `2_netexec_bruteforce.png` — SMB password-guessing execution and credential match
  * `3_event_4625_failed.png` — Failed logon event details (`Event ID 4625`)
  * `4_event_4624_success.png` — Successful logon event details (`Event ID 4624`)

## Lab Environment & Indicators of Compromise (IOCs)
* **Attacker Machine:** Kali Linux (`10.153.76.165`)
* **Target Host:** `DEEPAK` (`10.153.76.32`)
* **Targeted Account:** `DEEPAK\windows`
* **Protocol / Port:** SMB / TCP `445`
* **MITRE ATT&CK Mapping:** Credential Access – Brute Force: Password Guessing (`T1110.001`)

---

## Investigation Findings & Evidence

### 1. Attacker Attribution (`10.153.76.165`)
Verified the network interface and source IP address of the Kali Linux attacking host.
![Kali IP Configuration](screenshots/1_kali_ifconfig.png)

### 2. Attack Execution (`netexec` SMB Password Guessing)
Ran `netexec` against `10.153.76.32` on port `445` targeting user `windows`, observing failed attempts and a successful match (`deepak\windows:windows`).
![NetExec SMB Brute Force](screenshots/2_netexec_bruteforce.png)

### 3. Failed Logon Telemetry (`Event ID 4625`)
Reviewed filtered security log `bruteforce logs 16_12_26.evtx` and identified `Audit Failure` events (`12:02:09 PM` – `12:02:11 PM`) with **Logon Type 3 (Network)**, failure status `0xC000006D` (`0xC000006A` – bad password), and **Source Network Address `10.153.76.165`**.
![Event ID 4625 Details](screenshots/3_event_4625_failed.png)

### 4. Successful Compromise Verification (`Event ID 4624`)
Identified subsequent `Audit Success` event at `12:02:20 PM` under **Logon Type 3** (`Logon ID: 0x947794`), confirming successful network authentication.
![Event ID 4624 Details](screenshots/4_event_4624_success.png)

---

## Remediation & Hardening Recommendations
1. **Account Lockout Policy:** Enforce an account lockout policy (e.g., lock account after 5 failed logon attempts).
2. **Firewall & Network Segmentation:** Restrict inbound SMB (`TCP 445`) access via firewall rules to authorized administrative hosts only.
3. **Password & Account Hygiene:** Use strong passwords for local accounts and disable unused accounts.


## Detection Query / Rule (MITRE T1110.001)

### 1. PowerShell `Get-WinEvent` Correlation (Offline `.evtx` Triage)
Correlates **Logon Type 3 (Network / SMB)** failed logons (`4625`) and successful logons (`4624`) by source IP from `bruteforce_logs_16_12_26.evtx`.

```powershell
$e = Get-WinEvent -Path ".\bruteforce_logs_16_12_26.evtx" -FilterXPath "*[System[(EventID=4625 or EventID=4624)]]" | ForEach-Object {
    $x = [xml]$_.ToXml()
    $d = @{}
    foreach ($n in $x.Event.EventData.Data) {$d[$n.Name] =$n.'#text' }
    if ($d.LogonType -eq '3' -and $d.IpAddress -and$d.IpAddress -ne '-') {
        [PSCustomObject]@{ Time = $_.TimeCreated; Id =$_.Id; Ip = $d.IpAddress; User =$d.TargetUserName }
    }
}
$e | Group-Object Ip | Where-Object { ($_.Group.Id -eq 4625).Count -ge 3 -and ($_.Group.Id -eq 4624).Count -ge 1 } |
Select-Object @{N='SourceIP';E={$_.Name}}, @{N='Failed_4625';E={($_.Group.Id -eq 4625).Count}}, @{N='Success_4624';E={($_.Group.Id -eq 4624).Count}}, @{N='Accounts';E={($_.Group.User | Select-Object -Unique) -join ', '}}
```
![PowerShell Detection Query Output](screenshots/5_powershell_detection_query.png)

### 2. Splunk SPL Equivalent (SIEM Correlation)
Reference SIEM correlation query for **Logon Type 3** failed logons (`4625`) followed by successful logons (`4624`) from the same source IP (offline `.evtx` triage was validated via PowerShell above).

```spl
index=wineventlog EventCode IN (4625, 4624) Logon_Type=3
| eval src_ip=coalesce(src_ip, IpAddress, Source_Network_Address)
| where isnotnull(src_ip) AND src_ip!="-"
| stats count(eval(EventCode=4625)) AS failed_4625,
        count(eval(EventCode=4624)) AS success_4624,
        values(TargetUserName) AS target_accounts,
        earliest(_time) AS first_seen,
        latest(_time) AS last_seen
  BY src_ip
| where failed_4625 >= 5 AND success_4624 >= 1
| convert ctime(first_seen) ctime(last_seen)
```


