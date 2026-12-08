# Hyperion-Veloce SIEM: UFW Firewall Log Integration Guide

## Overview
This guide covers setting up UFW firewall log forwarding to the Hyperion-Veloce SIEM dashboard at `http://127.0.0.1:8001`.

---

## 1. Verify UFW Logging Configuration

### Check Current Status
```bash
sudo ufw status verbose
```

### Enable Logging (if disabled)
```bash
sudo ufw logging on
sudo ufw logging medium  # Options: low, medium, high, full
```

### Verify Log Locations
```bash
# Check kernel journal (systemd) - PRIMARY SOURCE
journalctl -k -n 20 --grep=UFW

# Check traditional log files (if rsyslog configured)
ls -la /var/log/ufw* /var/log/kern.log 2>/dev/null
```

**Expected locations:**
- **Primary:** `journalctl -k --grep=UFW` (kernel ring buffer via systemd)
- **Secondary:** `/var/log/kern.log` (if rsyslog installed)
- **Optional:** `/var/log/ufw.log` (if specifically configured)

---

## 2. Fixed Forwarder Script

### Key Fix: UFW Journal Tailer
The original `apache2_shipper.py` used `journalctl -u kern` which is **incorrect**.

**Correct command for UFW:**
```bash
journalctl -k -f --grep=UFW -n 0 -o short --no-pager
```

### Updated Forwarder: `ufw_shipper.py`
```python
# Key changes:
# 1. New journal_mode: "ufw_kernel"
# 2. Uses journalctl -k --grep=UFW filter
# 3. Properly handles kernel firewall logs
```

**Run the fixed forwarder:**
```bash
cd /home/kali/Desktop/siem_tool/hyperion2
sudo python3 forwarder/ufw_shipper.py
```

---

## 3. Generate Test Traffic

### From Localhost (Kali)
```bash
# Block a test port
sudo ufw deny 9999

# Trigger firewall logs
nc -zv localhost 9999          # TCP connection attempt
nmap -sS -p 9999 localhost     # SYN scan
hping3 -S -p 9999 -c 5 localhost  # SYN packets

# Test UDP
nc -zuv localhost 53

# Test ICMP
ping -c 3 localhost

# Cleanup
sudo ufw allow 9999
```

### From Another VM (Attacker)
```bash
# Replace 192.168.1.X with your Kali IP

# Port scan
nmap -sS -p 22,80,443,8080,3306 192.168.1.X

# SSH brute force simulation
for i in {1..5}; do ssh invalid@192.168.1.X; done

# Service enumeration
nmap -sV -p 80,443,8080 192.168.1.X

# UDP scan
nmap -sU -p 53,123,161 192.168.1.X
```

---

## 4. Verify Logs Are Generated

### Real-time Monitoring
```bash
# Best method - kernel journal with UFW filter
sudo journalctl -k -f --grep=UFW

# Recent logs
sudo journalctl -k -n 50 --grep=UFW --since "10 minutes ago"

# Traditional log file (if available)
sudo tail -f /var/log/kern.log | grep UFW
```

### Expected UFW Log Format
```
[UFW BLOCK] IN=eth0 OUT= MAC=aa:bb:cc:dd:ee:ff SRC=192.168.1.50 DST=10.0.0.1 LEN=60 PROTO=TCP SPT=44122 DPT=80 WINDOW=65535 SYN
[UFW ALLOW] IN=eth0 OUT= MAC=aa:bb:cc:dd:ee:ff SRC=192.168.1.50 DST=10.0.0.1 PROTO=TCP SPT=44122 DPT=443
```

---

## 5. Confirm Dashboard Reception

### API Endpoints
```bash
# Check recent logs received
curl http://127.0.0.1:8001/api/v1/logs

# Check parsed events from firewall
curl "http://127.0.0.1:8001/api/v1/events?source=network_firewall&limit=20"

# Check generated alerts
curl http://127.0.0.1:8001/api/v1/alerts

# Health check
curl http://127.0.0.1:8001/health
```

### Web Dashboard
Open browser: **http://127.0.0.1:8001**

Navigate to:
- **Logs** tab → Filter by `network_firewall`
- **Events** tab → Filter by source `network_firewall`
- **Alerts** tab → Look for brute force, port scan alerts

---

## 6. Complete Test Workflow

```bash
# 1. Enable UFW logging
sudo ufw logging medium

# 2. Start fixed forwarder (Terminal 1)
cd /home/kali/Desktop/siem_tool/hyperion2
sudo python3 forwarder/ufw_shipper.py

# 3. Generate test traffic (Terminal 2)
sudo ufw deny 9999
nc -zv localhost 9999
nmap -sS -p 22,80,443 localhost
sudo ufw allow 9999

# 4. Verify in journal (Terminal 3)
sudo journalctl -k -f --grep=UFW

# 5. Check dashboard (Terminal 4 or browser)
curl "http://127.0.0.1:8001/api/v1/events?source=network_firewall"
# Open http://127.0.0.1:8001
```

---

## 7. Troubleshooting

| Issue | Solution |
|-------|----------|
| No UFW logs in journal | `sudo ufw logging on && sudo ufw logging medium` |
| Permission denied reading logs | Run forwarder with `sudo` |
| Forwarder not sending to API | Check SIEM_ENDPOINT (port 8001), ensure API is running |
| Parser not extracting fields | Update `firewall_parser.py` for `[UFW BLOCK]` format |
| No alerts generated | Check detection engine thresholds in `backend/detection/` |

---

## 8. Parser Note

Current `firewall_parser.py` expects `IPTables-Dropped:` format. For UFW `[UFW BLOCK]` format, you may need to update the regex pattern in `backend/parser/firewall_parser.py` to handle the UFW prefix.

---

## Files Created
- `forwarder/ufw_shipper.py` - Fixed forwarder with UFW kernel journal support
- This guide: `UFW_SIEM_Setup_Guide.md`

---

*Generated for Hyperion-Veloce SIEM Project*