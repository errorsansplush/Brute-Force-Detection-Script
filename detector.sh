#!/bin/bash

LOG_FILE="/var/log/auth.log"

if [ ! -f "$LOG_FILE" ] && [ -f "/var/log/secure" ]; then
    LOG_FILE="/var/log/secure"
fi

if [ ! -r "$LOG_FILE" ]; then
    echo "[-] Error: '$LOG_FILE' is not readable or root privileges are missing."
    echo "[*] Please run the script as: sudo ./detector.sh"
    exit 1
fi

echo "=================================================="
echo "   REAL-TIME SSH BRUTE-FORCE DETECTOR"
echo "   Analyzing File: $LOG_FILE"
echo "=================================================="
echo ""

awk '
/Failed password/ {
    for(i=1; i<=NF; i++) {
        if($i == "from") {
            ip = $(i+1)
            failed_attempts[ip]++
            
            user = $(i-1)
            target_users[user]++
        }
    }
}
END {
    printf "%-20s | %s\n", "Suspicious IP", "Failed Attempts"
    print "--------------------------------------------------"
    
    has_data = 0
    for(ip in failed_attempts) {
        printf "%-20s | %d times\n", ip, failed_attempts[ip]
        has_data = 1
    }
    
    if (has_data == 0) {
        print "[+] Clean! No suspicious brute-force activity detected in system logs."
    }
    
    print "\n--------------------------------------------------"
    print "   Most Targeted Usernames:"
    print "--------------------------------------------------"
    for(user in target_users) {
        printf "User: %-15s | Target count: %d\n", user, target_users[user]
    }
}' "$LOG_FILE"