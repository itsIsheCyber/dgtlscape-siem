#!/bin/bash

# Setup cron job for periodic threat detection
# Run this script as root or with sudo

# Add cron job to run threat detection every 5 minutes
CRON_JOB="*/5 * * * * cd /path/to/siem_dashboard && python manage.py process_threats_periodic"

# Check if cron job already exists
if crontab -l | grep -q "process_threats_periodic"; then
    echo "Cron job already exists"
else
    # Add the cron job
    (crontab -l ; echo "$CRON_JOB") | crontab -
    echo "Cron job added successfully"
fi

echo "Current cron jobs:"
crontab -l
