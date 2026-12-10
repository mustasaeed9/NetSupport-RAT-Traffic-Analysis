# Network Traffic Analysis: NetSupport RAT Infection (PCAP Investigation)

## Executive Summary
This report documents a SOC Tier 1 network forensic investigation of a **NetSupport RAT** infection within an Active Directory environment (`THELUCKYTURKEY` / `theluckyturkey[.]com`). Triggered by an alert for suspicious outbound traffic to `93.152.209[.]36:443`, the analysis confirms a true positive infection, identifies the compromised Windows host and user account, and maps the initial delivery and C2 beaconing timeline.

*Source: Malware-Traffic-Analysis.net (2026-11-10 Exercise)*

---

## Compromised Host & User Details
| Attribute | Value |
| :--- | :--- |
| **Infection / C2 Start Time** | `2026-11-10 18:22:07 UTC` |
| **Infected Host IP** | `10.11.10[.]147` |
| **MAC Address** | `00:12:f0:e5:17:43` |
| **Host Name** | `DESKTOP-5OMVI3L` |
| **User Account** | `edward.winslow` |
| **Domain** | `theluckyturkey[.]com` (`THELUCKYTURKEY`) |

---

## Attack Timeline & Analysis

1. **Initial Delivery (`18:21:49 – 18:21:59 UTC`):**
   * Using `http.request`, the host `10.11.10[.]147` accessed `vericheckusgo[.]com` (`96.62.224[.]200:80`) and retrieved a malicious script, followed by a decoy/secondary file (`5555.mp4`).
2. **Command & Control (C2) Beaconing (`18:22:07 UTC`):**
   * Filtering on `ip.addr == 93.152.209.36` revealed unencrypted HTTP `POST` requests to `/fakeurl.htm` over port `443` — a classic network signature of **NetSupport RAT**.
3. **Host & User Identification:**
   * Using `kerberos.CNameString && ip.addr == 10.11.10.147` and `kerberos.CNameString && !(kerberos.CNameString contains "$") && ip.addr == 10.11.10.147`, I extracted both the machine account (`DESKTOP-5OMVI3L$`) and the active domain user (`edward.winslow`).

---

## Evidence & Screenshots

### 1. NetSupport RAT C2 Traffic & MAC Address
![C2 Traffic](1_c2_traffic.png)

### 2. Compromised Host Name (Kerberos)
![Host Name](2_hostname.png)

### 3. Compromised User Account (Kerberos)
![User Account](3_hostname.png)

---

## Indicators of Compromise (IoCs)
* **C2 Server:** `93.152.209[.]36:443`
* **C2 URI Pattern:** `POST /fakeurl.htm`
* **Delivery Domain / IP:** `vericheckusgo[.]com` (`96.62.224[.]200:80`)

---

## Containment & Remediation Recommendations
1. **Host Isolation:** Immediately isolate `DESKTOP-5OMVI3L` (`10.11.10[.]147`) from the LAN to halt C2 communication.
2. **Network Blocking:** Block `93.152.209[.]36` and `96.62.224[.]200` / `vericheckusgo[.]com` at the perimeter firewall and DNS sinkhole.
3. **Account Security:** Reset credentials and revoke active Kerberos tickets for `edward.winslow`.
4. **Endpoint Forensics:** Inspect persistence mechanisms (Scheduled Tasks, Startup folders, Registry Run keys) for NetSupport client binaries (`client32.exe`) and re-image the host if necessary.
