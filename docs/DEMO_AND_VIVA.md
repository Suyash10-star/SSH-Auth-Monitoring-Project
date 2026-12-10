# Classroom Demo and Viva Notes

## 3-minute demonstration
1. Explain the problem: repeated SSH password failures may indicate brute-force attempts.
2. Show `sample_auth.log`: it contains failed passwords, invalid-user probes and accepted logins.
3. Run `python ssh_monitor.py --log sample_auth.log`.
4. Open `reports/incident_summary.csv` and explain the action labels:
   - BLOCKED: failures >= 5
   - WATCHLIST: 3-4
   - LOW: 1-2
   - ALLOWLISTED: source is explicitly trusted
5. Open `reports/incident_summary.json` for totals and `reports/response_actions.log` for suggested UFW commands.
6. Explain that default execution is dry-run and does not modify the firewall.

## Viva questions
**1. What is SSH?** Secure Shell is an encrypted protocol used to administer systems remotely.

**2. What is a brute-force attack?** Repeatedly trying credentials until a valid one is found.

**3. What is `/var/log/auth.log`?** On many Debian/Ubuntu systems it records authentication and authorization events.

**4. Why use a threshold?** It turns repeated events into a consistent alert/response decision and reduces noise.

**5. Why allowlist trusted IPs?** To reduce the chance of blocking known administrative sources.

**6. What is Fail2ban?** A host-based intrusion-prevention tool that reads logs and applies temporary bans when filters and thresholds match.

**7. What is UFW?** Uncomplicated Firewall, a front end for managing Linux firewall rules.

**8. Why is dry-run the default?** To let an analyst review proposed actions before changing network access.

**9. What does `Accepted publickey` mean?** SSH accepted a public-key authentication attempt.

**10. What is SSH hardening?** Reducing SSH exposure through settings such as disabling root/password login after key-based access is verified.

## Important explanation
This is a controlled simulation using documentation-only test IP ranges. It demonstrates log analysis and response logic; it does not represent a live attack or real threat intelligence.
