# Network Security – Project Domain Mapper

A Bash-based network scanning and Active Directory assessment tool developed as part of my cybersecurity studies at John Bryce.

## Features

- Network range scanning using Nmap.
- Basic, Intermediate, and Advanced scanning modes.
- Domain Controller and DHCP server discovery.
- Service and SMB share enumeration.
- Active Directory user, group, and share enumeration.
- Password policy analysis.
- Password spraying and AS-REP Roasting.
- Vulnerability scanning.
- Automated text and PDF report generation.

## Requirements

- Linux environment (Kali Linux recommended)
- Root privileges
- Nmap
- CrackMapExec
- Impacket
- John the Ripper
- Enscript
- ps2pdf

## Usage

Run the script with root privileges:

```bash
sudo bash "Network Security Project.sh"
```

Follow the prompts to enter the target network, domain information, optional credentials, password list, and scan level.

## Disclaimer

This project is intended for educational purposes and authorized security assessments only. Only test networks and systems you own or have explicit permission to assess.
