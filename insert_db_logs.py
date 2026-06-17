#!/usr/bin/env python
"""
Script to insert sample logs directly into Django database for testing fallback mechanism
"""
import os
import sys
import django
from datetime import datetime, timezone
import json

# Add the project directory to the Python path
sys.path.append('siem_dashboard')
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'siem_dashboard.settings')

# Setup Django
django.setup()

from monitoring.models import LogEntry

def insert_sample_logs():
    """Insert sample logs into Django database"""

    # Sample logs in Django LogEntry format
    sample_logs = [
        {
            'event_type': 'web_access',
            'source_ip': '192.168.1.100',
            'dest_ip': '10.0.0.1',
            'user': 'admin',
            'endpoint': '/admin/login.php',
            'request_body': 'user=admin&pass=admin123',
            'response_code': 200,
            'action': 'login_attempt',
            'raw_log': '192.168.1.100 - - [12/Dec/2023:10:15:30 +0000] "GET /admin/login.php?user=admin&pass=admin123 HTTP/1.1" 200 1234',
            'user_agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        },
        {
            'event_type': 'failed_login',
            'source_ip': '10.0.0.5',
            'dest_ip': '10.0.0.1',
            'user': 'admin',
            'endpoint': '/api/user/login',
            'request_body': 'username=admin&password=wrongpass',
            'response_code': 401,
            'action': 'login_attempt',
            'raw_log': '10.0.0.5 - - [12/Dec/2023:10:16:45 +0000] "POST /api/user/login HTTP/1.1" 401 234 "username=admin&password=wrongpass"',
            'user_agent': 'Python-urllib/3.8'
        },
        {
            'event_type': 'xss_attempt',
            'source_ip': '192.168.1.50',
            'dest_ip': '10.0.0.1',
            'user': 'anonymous',
            'endpoint': '/search',
            'request_body': 'q=<script>alert(\'xss\')</script>',
            'response_code': 200,
            'action': 'search',
            'raw_log': '192.168.1.50 - - [12/Dec/2023:10:17:12 +0000] "GET /search?q=<script>alert(\'xss\')</script> HTTP/1.1" 200 567',
            'user_agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36'
        },
        {
            'event_type': 'path_traversal',
            'source_ip': '10.0.0.10',
            'dest_ip': '10.0.0.1',
            'user': 'anonymous',
            'endpoint': '/wp-admin/admin-ajax.php',
            'request_body': 'action=revslider_show_image&img=../wp-config.php',
            'response_code': 200,
            'action': 'file_access',
            'raw_log': '10.0.0.10 - - [12/Dec/2023:10:18:33 +0000] "GET /wp-admin/admin-ajax.php?action=revslider_show_image&img=../wp-config.php HTTP/1.1" 200 890',
            'user_agent': 'Mozilla/5.0 (compatible; Googlebot/2.1)'
        },
        {
            'event_type': 'sql_injection',
            'source_ip': '192.168.1.75',
            'dest_ip': '10.0.0.1',
            'user': 'anonymous',
            'endpoint': '/contact',
            'request_body': 'name=John&email=test@example.com&message=SELECT * FROM users',
            'response_code': 200,
            'action': 'form_submission',
            'raw_log': '192.168.1.75 - - [12/Dec/2023:10:19:55 +0000] "POST /contact HTTP/1.1" 200 345 "name=John&email=test@example.com&message=SELECT * FROM users"',
            'user_agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        },
        {
            'event_type': 'suspicious_access',
            'source_ip': '10.0.0.20',
            'dest_ip': '10.0.0.1',
            'user': 'anonymous',
            'endpoint': '/admin/backup.sql',
            'request_body': '',
            'response_code': 404,
            'action': 'file_access',
            'raw_log': '10.0.0.20 - - [12/Dec/2023:10:20:18 +0000] "GET /admin/backup.sql HTTP/1.1" 404 123',
            'user_agent': 'sqlmap/1.5.2#stable'
        }
    ]

    print("Inserting sample logs into Django database...")

    for i, log_data in enumerate(sample_logs, 1):
        try:
            log_entry = LogEntry.objects.create(
                timestamp=datetime.now(timezone.utc),
                event_type=log_data['event_type'],
                source_ip=log_data['source_ip'],
                dest_ip=log_data['dest_ip'],
                user=log_data['user'],
                endpoint=log_data['endpoint'],
                request_body=log_data['request_body'],
                response_code=log_data['response_code'],
                action=log_data['action'],
                raw_log=log_data['raw_log'],
                user_agent=log_data['user_agent']
            )
            print(f"✓ Inserted log {i}: {log_data['event_type']} from {log_data['source_ip']}")
        except Exception as e:
            print(f"✗ Failed to insert log {i}: {e}")

    print("\nSample logs insertion completed!")
    print(f"Total logs in database: {LogEntry.objects.count()}")

if __name__ == '__main__':
    insert_sample_logs()
