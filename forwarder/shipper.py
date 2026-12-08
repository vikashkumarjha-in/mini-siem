import os
import subprocess
import time
import threading
import requests

# SIEM server endpoint
SIEM_ENDPOINT = "http://127.0.0.1:8001/api/v1/logs"

BATCH_SIZE = 10
BATCH_TIMEOUT = 3.0  # seconds

# List of log files to monitor along with their corresponding source tags
# FIREWALL REMOVED - sirf apache aur ssh rahega
LOG_SOURCES = [
    {
        "path": "/var/log/apache2/access.log",
        "source_tag": "apache_server"
    },
    {
        "path": "/var/log/auth.log",  # For SSH logins and brute-force attempts
        "source_tag": "ssh_auth",
        # Fallback when rsyslog is not installed / auth.log is missing.
        "journal_unit": "ssh"
    }
]

def tail_journal(journal_unit, source_tag):
    """
    Tail systemd journal for a unit when the log file is not available
    (for example when rsyslog is not installed and /var/log/auth.log
    does not exist).
    """

    print(f"[*] Starting journal tailer for [{source_tag}] -> journalctl -u {journal_unit}")

    command = [
        "journalctl",
        "-u", journal_unit,
        "-f",
        "-n", "0",
        "-o", "short",
        "--no-pager"
    ]

    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1
        )
    except Exception as e:
        print(f"[-] Cannot start journalctl for [{source_tag}]: {e}")
        return

    try:
        for line in process.stdout:
            cleaned_line = line.strip()

            if cleaned_line:
                flush_batch(source_tag, [cleaned_line])
    except Exception as e:
        print(f"[-] Error in journal tailer [{source_tag}]: {e}")
    finally:
        process.terminate()

def tail_file(log_path, source_tag, journal_unit=None):
    # Use journald when the log file is missing or unreadable.
    if journal_unit and (
        not os.path.exists(log_path)
        or not os.access(log_path, os.R_OK)
    ):
        tail_journal(journal_unit, source_tag)
        return

    print(f"[*] Starting tailer for [{source_tag}] -> {log_path}")
    buffer = []
    last_flush = time.time()

    while True:
        try:
            with open(log_path, "r") as f:
                # Seek to the end of the file to skip historical logs
                f.seek(0, 2)
                while True:
                    line = f.readline()
                    current_time = time.time()
                    
                    if line:
                        cleaned_line = line.strip()
                        if cleaned_line:
                            buffer.append(cleaned_line)
                            
                        # Flush if batch size is reached
                        if len(buffer) >= BATCH_SIZE:
                            flush_batch(source_tag, buffer)
                            buffer = []
                            last_flush = current_time
                    else:
                        # Flush if timeout is reached and buffer has items
                        if buffer and (current_time - last_flush) >= BATCH_TIMEOUT:
                            flush_batch(source_tag, buffer)
                            buffer = []
                            last_flush = current_time
                        time.sleep(0.1)
                        
        except FileNotFoundError:
            time.sleep(5)
        except PermissionError:
            print(f"[-] Permission Denied: Cannot read {log_path}. Run this script with sudo!")
            time.sleep(10)
        except Exception as e:
            print(f"[-] Error in tailer [{source_tag}]: {e}")
            time.sleep(3)

def flush_batch(source_tag, lines):
    if not lines:
        return
    payload = {
        "source": source_tag,
        "log": "\n".join(lines)
    }
    try:
        response = requests.post(SIEM_ENDPOINT, json=payload, timeout=2.0)
        print(f"[+] [{source_tag}] Batch sent: {len(lines)} lines (status {response.status_code})")
    except Exception as e:
        print(f"[-] [{source_tag}] Error sending batch: {e}")

if __name__ == "__main__":
    print("[*] Starting Hyperion-Veloce Multi-Source Log Shipper...")
    
    # Start a separate background thread for each log file
    threads = []
    for src in LOG_SOURCES:
        t = threading.Thread(
            target=tail_file,
            args=(src["path"], src["source_tag"]),
            kwargs={"journal_unit": src.get("journal_unit")},
            daemon=True
        )
        t.start()
        threads.append(t)

    # Keep the main thread alive
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Stopping shipper gracefully...")