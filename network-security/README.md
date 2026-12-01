# Network Security Fundamentals

Lab setup, network reconnaissance and a comparison of encrypted versus unencrypted file transfer, captured in Wireshark.

> **Context:** Project 1 of the TechCrush Cybersecurity Track (Cohort 7) capstone, "Networking and Securing Data Transmission". Tasks 2, 3 and 5 were completed together with a teammate, Adejumobi Aishat Adedamola. The other capstone tasks (VLAN design in Packet Tracer and the incident response playbooks) were done by other teammates and are not included here.
> **Scope:** isolated VirtualBox lab. No real systems were scanned.

## Lab environment

| Machine | Role | IP address |
|---|---|---|
| Ubuntu VM | Target | 192.168.56.103 |
| Kali Linux VM | Security workstation | 192.168.56.102 |

Both VMs run in VirtualBox on a Host-Only network (`192.168.56.0/24`). OpenSSH server was installed and enabled on Ubuntu:

```bash
sudo apt install openssh-server
sudo systemctl enable ssh --now
```

| Ubuntu (target) | Kali (workstation) |
|---|---|
| ![ip a on Ubuntu](images/01-ubuntu-ip.jpg) | ![ip a on Kali](images/02-kali-ip.jpg) |

Connectivity was confirmed from Kali with `ping` (0% packet loss, sub-2 ms latency), then remote access with SSH:

![Ping and SSH from Kali to Ubuntu](images/03-ping-and-ssh.jpg)

![Successful SSH login](images/04-ssh-login.jpg)

## Task 3: Reconnaissance with Nmap

| Scan | Command | Result |
|---|---|---|
| Host discovery | `nmap -sn 192.168.56.103` | Host is up |
| TCP port scan | `nmap -sT 192.168.56.103` | 999 ports closed, only 22/tcp (SSH) open |
| Service version | `nmap -sV 192.168.56.103` | OpenSSH 10.2p1 on Ubuntu Linux |
| OS detection | `sudo nmap -O 192.168.56.103` | No exact match in the database, but the TCP/IP fingerprint and service banner both point to Linux (Ubuntu) |

![Ping scan and TCP port scan](images/05-nmap-ping-tcp-scan.jpg)

![Service version and OS detection](images/06-nmap-version-os.jpg)

**Finding.** The attack surface is minimal (SSH only), but the exposed version banner could help an attacker look for vulnerabilities in that specific OpenSSH version.

**Recommendations**

- Restrict SSH to trusted IP addresses with firewall rules (UFW or iptables) rather than allowing it from any source.
- Keep OpenSSH patched and up to date, and minimize the version banner where possible.

## Task 5: Securing data transmission and monitoring traffic

### 1. Encryption and hashing

A test file was created, encrypted with OpenSSL (AES-256-CBC), and its SHA-256 hash recorded as an integrity baseline:

```bash
echo "This is confidential test file for the capstone project." > file.txt
openssl enc -aes-256-cbc -in file.txt -out file.enc
sha256sum file.txt
# d9a9b67d84d3631dcdc278a9bdab2d3aba84c7d9e670bab218afc001e5418ef3  file.txt
```

![OpenSSL encryption and SHA-256 hash](images/07-openssl-encrypt-hash.jpg)

- **Encryption protects confidentiality:** `file.enc` is unreadable without the password.
- **Hashing detects tampering:** changing even one character produces a completely different SHA-256 value, so comparing hashes before and after a transfer confirms integrity.

### 2. Transfer over the network

Two protocols were used so the captures could be compared:

- `file.enc` over **SCP** (runs over SSH): `scp file.enc <user>@192.168.56.103:/home/<user>/`
- `file.txt` over **FTP** (vsftpd on the Ubuntu VM): `ftp 192.168.56.103`, then `put file.txt`

![SCP transfer followed by an FTP login and upload](images/08-scp-and-ftp-transfer.jpg)

### 3. What Wireshark saw

**Encrypted transfer (SCP/SSH), filter `tcp.port==22`.** After the TCP handshake and SSH key exchange, every packet carries an encrypted payload. No file content, filenames or credentials are visible.

![Wireshark capture of the SCP transfer](images/09-wireshark-scp-encrypted.jpg)

**Unencrypted transfer (FTP), filter `ftp`.** The whole session is readable, including the login commands and the `STOR` command. The FTP data packet shows the file's contents in ASCII. *(The password that appeared in the capture has been blacked out in this screenshot.)*

![Wireshark capture of the FTP transfer](images/10-wireshark-ftp-plaintext.jpg)

### Comparison

| | SCP over SSH | FTP |
|---|---|---|
| File content in capture | Encrypted | Readable in ASCII |
| Credentials in capture | Encrypted | Sent in cleartext |
| What an eavesdropper learns | Connection metadata only | Username, password and file contents |

**Conclusion.** Sensitive data should always move over encrypted protocols such as SCP, SFTP or FTPS, especially on shared, wireless or otherwise untrusted networks.

## Tools

Kali Linux, Ubuntu, VirtualBox, Nmap, Wireshark, OpenSSH, OpenSSL, vsftpd
