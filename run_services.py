import subprocess
import time
import sys
import signal

def stop_services(sig, frame):
    print("\n\n[!] Ctrl+C pressed! Safely stopping Apache and SSH services...")
    try:
        # Stop Apache and SSH using systemctl
        subprocess.run(["sudo", "systemctl", "stop", "apache2"], check=False)
        subprocess.run(["sudo", "systemctl", "stop", "ssh"], check=False)
        print("[+] Apache and SSH have been successfully stopped.")
    except Exception as e:
        print(f"[-] Error while stopping services: {e}")
    sys.exit(0)

# Register the Ctrl+C (SIGINT) signal handler
signal.signal(signal.SIGINT, stop_services)

def start_services():
    print("[*] Starting Apache and SSH services...")
    try:
        subprocess.run(["sudo", "systemctl", "start", "apache2"], check=True)
        subprocess.run(["sudo", "systemctl", "start", "ssh"], check=True)
        print("[+] Apache and SSH successfully started!")
        print("[*] Services are active. Press 'Ctrl+C' in the terminal to stop them.\n")
    except subprocess.CalledProcessError as e:
        print(f"[-] Failed to start services: {e}")
        sys.exit(1)

if __name__ == "__main__":
    start_services()
    
    # Keeps the script alive in the background to listen for Ctrl+C
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        stop_services(None, None)
