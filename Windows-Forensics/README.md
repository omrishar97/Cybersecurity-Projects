# Windows Forensics

A Bash-based Windows memory and file forensics tool developed as part of my cybersecurity studies at John Bryce.

## Features
- MD5 and SHA256 hash calculation.
- File integrity verification.
- File carving and extraction using forensic tools.
- String analysis for potentially sensitive information.
- Memory analysis using Volatility.
- Process, network connection, and registry hive analysis.
- Automated report generation and ZIP archiving.

## Requirements
- Linux environment
- Root privileges
- bulk_extractor
- Binwalk
- Foremost
- Strings
- Volatility 2.5

## Usage
Run the script with root privileges:

```bash
sudo bash windows forensics project.sh
```

**Disclaimer:** This project is intended for educational purposes and authorized forensic investigations only.
