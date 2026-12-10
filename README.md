# SSH Authentication-Failure Monitoring and Response

A hands-on defensive cybersecurity lab project based on the ABES project brief.

## What it does
- Parses SSH authentication logs (`sample_auth.log` or `/var/log/auth.log`).
- Detects failed-password attempts, invalid-user probes, and accepted logins.
- Classifies source IPs using the lab policy: **BLOCKED >= 5**, **WATCHLIST 3-4**, **LOW 1-2**.
- Preserves trusted addresses in an allowlist.
- Creates `reports/incident_summary.csv`, `reports/incident_summary.json`, and `reports/response_actions.log`.
- Supports safe **dry-run** by default. It does not change firewall rules unless explicitly run with `--apply` on a Linux lab host.

> The sample IPs are RFC 5737 documentation/test addresses, not real attacker addresses. Use only logs and systems you own or are authorized to administer.

## Requirements
- Python 3.10+
- No third-party Python packages required for log analysis.
- Optional Linux lab tools for enforcement: `fail2ban`, `ufw`, and OpenSSH.

## Run on Windows (recommended for demo)
1. Extract the ZIP.
2. Open the folder in VS Code or Antigravity.
3. Open Terminal in the project folder.
4. Run:
   ```bash
   python --version
   python ssh_monitor.py --log sample_auth.log
   ```
5. Open the `reports/` folder to show the generated CSV, JSON and action log.
6. Try changing `--threshold 5` or inspect the allowlist in `config.json`.

Windows demo uses dry-run only; Linux firewall commands are not executed.

## Run on Ubuntu Linux
1. Copy the project to an Ubuntu VM (VirtualBox/VMware recommended).
2. Install Python and optional controls:
   ```bash
   sudo apt update
   sudo apt install -y python3 fail2ban ufw openssh-server
   ```
3. First run safely:
   ```bash
   python3 ssh_monitor.py --log sample_auth.log
   ```
4. Review the generated report and commands.
5. Only in a disposable/authorized VM, after confirming console access and SSH configuration, you may test:
   ```bash
   sudo python3 ssh_monitor.py --log sample_auth.log --apply
   ```
   `--apply` invokes UFW deny rules for BLOCKED addresses. Do not use on a production server or over the only SSH connection.

## Analyze the real auth log
On Ubuntu:
```bash
sudo python3 ssh_monitor.py --log /var/log/auth.log
```
Some systems use `/var/log/secure` or systemd journal instead. Ensure your account has permission to read the log.

## Project structure
```text
ssh-auth-monitor/
├── ssh_monitor.py
├── config.json
├── sample_auth.log
├── requirements.txt
├── README.md
├── .gitignore
├── configs/
│   ├── fail2ban-jail.local.example
│   └── sshd-hardening.conf.example
├── reports/                 # generated output
└── docs/
    └── DEMO_AND_VIVA.md
```

## Important safety notes
- The program validates IPv4 addresses and ignores allowlisted sources for enforcement.
- Default mode only writes a report and suggested commands.
- `--apply` is an explicit opt-in and requires Linux + root privileges.
- SSH hardening can lock you out if public-key access is not tested first. Keep a VM console open and validate configuration before restarting SSH.
