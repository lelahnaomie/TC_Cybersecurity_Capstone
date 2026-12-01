# SOC Build-Out and SIEM Deployment (Wazuh)

A small Security Operations Center built from scratch in a VirtualBox lab: a central Wazuh SIEM, two monitored endpoints (Linux and Windows), five simulated attacks, alert analysis, and a formal incident report.

> **Scope:** isolated lab only. All attacks were run against my own virtual machines for training purposes.
> **Context:** Project 3 of the TechCrush Cybersecurity Track (Cohort 7) capstone. I completed this project independently.

## Results at a glance

| # | Simulated attack | Endpoint | Wazuh rule IDs | MITRE ATT&CK |
|---|---|---|---|---|
| 1 | SSH brute force with a non-existent user | Ubuntu | 5710, 5712 | T1110 |
| 2 | Hidden local account (no home directory, `/bin/false` shell) | Ubuntu | 5901 | T1136.001 |
| 3 | Credential file access (`/etc/shadow`) and a planted cron file | Ubuntu | 5402 | T1003.008, T1053.003 |
| 4 | New administrator account | Windows 10 | 60109, 60154 | T1136.001 |
| 5 | Windows Security event log cleared | Windows 10 | 63103 | T1070.001 |

All five simulations were detected and evidenced with raw alert logs or dashboard events.

## 1. Architecture

```mermaid
flowchart LR
    A["Analyst browser<br/>Wazuh dashboard :443"] --> M
    subgraph M["Wazuh Manager (Kali Linux)<br/>Manager + Indexer + Dashboard"]
    end
    U["Ubuntu 26.04 endpoint<br/>192.168.100.20<br/>Wazuh agent"] -- "1514/tcp<br/>internal network 192.168.100.0/24" --> M
    W["Windows 10 endpoint<br/>Wazuh agent #003"] -- "1514/tcp<br/>host-only network 192.168.56.0/24" --> M
```

- **Manager, Indexer and Dashboard** installed on Kali Linux with the official Wazuh installation script, with two network interfaces (one per network).
- **Ubuntu endpoint:** Wazuh agent v4.14.6 from the official apt repository, enrolled with `manage_agents`.
- **Windows 10 endpoint:** Wazuh agent v4.14.6, enrolled as agent 003 and pointed at the manager's host-only interface (`192.168.56.102`).
- **Windows telemetry:** `ossec.conf` collects the Application, Security and System event channels.

### Windows agent connectivity and service check

| Ping from Windows to the manager | Wazuh service running |
|---|---|
| ![Windows endpoint pinging the manager](images/01-windows-ping-manager.jpg) | ![WazuhSvc running](images/02-windows-agent-service-running.jpg) |

The Windows agent's Events view showed 430+ hits within 24 hours, including Security Configuration Assessment baseline scans and, after the simulations, Security and System event entries.

## 2. Attack simulations and detections

### Attack 1: SSH brute force (Ubuntu)

Ten consecutive failed SSH logins with a non-existent username.

- **First attempt (troubleshooting record):** I targeted the Kali manager instead of the monitored endpoint, and SSH was not yet running, so the connection was refused and no agent saw anything.

  ![Refused brute-force attempt](images/03-first-bruteforce-refused.jpg)

- **Fix:** enabled OpenSSH on the Ubuntu endpoint (the host whose `auth.log` Wazuh ingests) and verified it.

  ![sshd active on Ubuntu](images/04-sshd-active-ubuntu.jpg)

- **Re-run against the correct target:** the connection was accepted and sshd returned repeated authentication failures.

  ![Brute-force run against the Ubuntu endpoint](images/05-bruteforce-run-ubuntu.jpg)

- **Detection:** agent 002 recorded 17 authentication failures and 8 authentication successes in the test window. Rule 5710 (level 5, attempt to login using a non-existent user) fired, and rule 5712 (level 10, brute force) fired once the repeated-failure threshold was crossed.

  ![Wazuh dashboard showing 17 failures and 8 successes](images/06-dashboard-auth-failures.jpg)

### Attack 2: Hidden local account (Ubuntu)

An account named `hiddenuser` was created with no home directory and `/bin/false` as its shell, a common persistence technique.

![Hidden account creation](images/07-hidden-account-created.jpg)

### Attack 3: Sensitive file access and cron persistence (Ubuntu)

`/etc/shadow` was read with `sudo` to simulate credential theft, and a file was planted under `/etc/cron.d/` to simulate persistence through a scheduled task.

![/etc/shadow access and cron file](images/08-shadow-access.jpg)

### Attack 4: Unauthorized administrator account (Windows)

A new account was created and added to the local Administrators group, mirroring the Linux hidden-account technique on a second operating system.

### Attack 5: Security event log cleared (Windows)

The Windows Security event log was cleared to simulate an attacker covering their tracks (defense evasion).

## 3. Detection and alert analysis

### Ubuntu: raw alert evidence

Entries from `/var/ossec/logs/alerts/alerts.log` on the manager show rule 5901 (new user added) and rule 5402 (successful sudo to root) with full command context and timestamps.

![alerts.log entries on the manager](images/09-alerts-log-linux.jpg)

### Windows: dashboard evidence

The Events view for the Windows agent shows rule 63103 (the audit log was cleared, level 5) confirming Attack 5, and rule 60154 (Administrators group changed, level 12) with rule 60109 (user account enabled or created, level 8) confirming Attack 4.

![Windows endpoint events in Wazuh](images/10-windows-events-dashboard.jpg)

### Detection summary

| Attack | Rule ID | Level | Description |
|---|---|---|---|
| SSH brute force (Linux) | 5710 / 5712 | 5 / 10 | Attempt to login using a non-existent user / sshd brute force |
| Hidden Linux account | 5901 | 3 | New user added to the system |
| `/etc/shadow` access | 5402 | 3 | Successful sudo to ROOT executed |
| Windows admin account | 60154 / 60109 | 12 / 8 | Administrators group changed / user account enabled or created |
| Security log cleared | 63103 | 5 | The audit log was cleared |

## 4. Formal incident report: hidden local account

**Summary.** On 19 July 2026 a local account named `hiddenuser` was created on the Ubuntu endpoint (agent 002) with no home directory and a non-interactive shell (`/bin/false`), consistent with an attacker establishing covert persistence while avoiding an interactive login footprint.

**MITRE ATT&CK.** Persistence (TA0003), T1136.001 Create Account: Local Account.

**Timeline**

| Time | Event |
|---|---|
| 03:42:45 | `useradd` executed through `sudo`, creating `hiddenuser` |
| 03:42:45 | Wazuh rule 5901 fires: "New user added to the system" |
| 03:45:03 | Follow-on access to `/etc/shadow` in the same session (rule 5402) |

**Raw log evidence**

```text
Jul 19 03:42:45 lelahnaomie-VirtualBox sudo[6944]: lelahnaomie : TTY=/dev/pts/0 ; PWD=/home/lelahnaomie ; USER=root ; COMMAND=/usr/sbin/useradd -M -s /bin/false hiddenuser
Rule: 5901 (level 3) -> 'New user added to the system'
```

**Recommendations**

- Restrict `useradd` and other account-management commands through `sudoers` to authorized administrators.
- Enable `auditd` on all Linux endpoints to log privileged command execution with full context.
- Configure Wazuh active response to alert on new local accounts outside approved change windows.
- Maintain a baseline of authorized accounts and alert on anything not on it.
- Apply the same controls to the Windows Administrators group, since the equivalent technique (Attack 4) was detected by rule 60154 and should follow the same escalation path.

## 5. Challenges and what I learned

- **Directional error in the brute-force test.** My first attempt targeted the manager instead of the monitored endpoint, so no agent ingested the failed logins. I enabled and verified OpenSSH on the Ubuntu endpoint, re-ran the test against the correct target and confirmed detection through rules 5710 and 5712. The lesson: detection only works if the test traffic reaches a monitored host.
- **Hardware limits.** An 8 GB RAM host limited how many VMs could run at once, so endpoints were brought up and torn down in sequence.

## 6. Conclusion

A fully operational two-endpoint Wazuh SIEM: a central manager on Kali Linux ingesting telemetry from a Linux and a Windows endpoint across two network segments. Five attack simulations covered brute force, persistence through hidden accounts on both operating systems, credential-file access and defense evasion through log clearing. All were detected, and one was carried through to a formal incident report with MITRE ATT&CK mapping and remediation guidance.

## Tools

Wazuh 4.14.6, Kali Linux, Ubuntu, Windows 10, VirtualBox

## Note on published evidence

Screenshots that displayed agent enrollment keys were left out on purpose.
