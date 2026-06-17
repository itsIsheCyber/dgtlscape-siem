from django.core.management.base import BaseCommand
from elasticsearch import Elasticsearch
from datetime import datetime, timezone
import json

class Command(BaseCommand):
    help = 'Insert sample malicious logs into Elasticsearch for testing threat detection'

    def handle(self, *args, **options):
        es = Elasticsearch([{'host': 'localhost', 'port': 9200, 'scheme': 'http'}])

        # Sample malicious logs mimicking filebeat format
        sample_logs = [
            {
                "@timestamp": datetime.now(timezone.utc).isoformat(),
                "message": "192.168.1.100 - - [12/Dec/2023:10:15:30 +0000] \"GET /admin/login.php?user=admin&pass=admin123 HTTP/1.1\" 200 1234",
                "source": {"ip": "192.168.1.100"},
                "url": {"path": "/admin/login.php", "query": "user=admin&pass=admin123"},
                "user_agent": {"original": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
                "event": {"category": "web", "type": "access"},
                "http": {"request": {"method": "GET", "body": ""}},
                "host": {"name": "web-server-01"}
            },
            {
                "@timestamp": datetime.now(timezone.utc).isoformat(),
                "message": "10.0.0.5 - - [12/Dec/2023:10:16:45 +0000] \"POST /api/user/login HTTP/1.1\" 401 234 \"username=admin&password=wrongpass\"",
                "source": {"ip": "10.0.0.5"},
                "url": {"path": "/api/user/login"},
                "user_agent": {"original": "Python-urllib/3.8"},
                "event": {"category": "web", "type": "access"},
                "http": {"request": {"method": "POST", "body": "username=admin&password=wrongpass"}},
                "host": {"name": "api-server-01"}
            },
            {
                "@timestamp": datetime.now(timezone.utc).isoformat(),
                "message": "192.168.1.50 - - [12/Dec/2023:10:17:12 +0000] \"GET /search?q=<script>alert('xss')</script> HTTP/1.1\" 200 567",
                "source": {"ip": "192.168.1.50"},
                "url": {"path": "/search", "query": "q=<script>alert('xss')</script>"},
                "user_agent": {"original": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"},
                "event": {"category": "web", "type": "access"},
                "http": {"request": {"method": "GET", "body": ""}},
                "host": {"name": "web-server-01"}
            },
            {
                "@timestamp": datetime.now(timezone.utc).isoformat(),
                "message": "10.0.0.10 - - [12/Dec/2023:10:18:33 +0000] \"GET /wp-admin/admin-ajax.php?action=revslider_show_image&img=../wp-config.php HTTP/1.1\" 200 890",
                "source": {"ip": "10.0.0.10"},
                "url": {"path": "/wp-admin/admin-ajax.php", "query": "action=revslider_show_image&img=../wp-config.php"},
                "user_agent": {"original": "Mozilla/5.0 (compatible; Googlebot/2.1)"},
                "event": {"category": "web", "type": "access"},
                "http": {"request": {"method": "GET", "body": ""}},
                "host": {"name": "web-server-01"}
            },
            {
                "@timestamp": datetime.now(timezone.utc).isoformat(),
                "message": "192.168.1.75 - - [12/Dec/2023:10:19:55 +0000] \"POST /contact HTTP/1.1\" 200 345 \"name=John&email=test@example.com&message=SELECT * FROM users\"",
                "source": {"ip": "192.168.1.75"},
                "url": {"path": "/contact"},
                "user_agent": {"original": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
                "event": {"category": "web", "type": "access"},
                "http": {"request": {"method": "POST", "body": "name=John&email=test@example.com&message=SELECT * FROM users"}},
                "host": {"name": "web-server-01"}
            },
            {
                "@timestamp": datetime.now(timezone.utc).isoformat(),
                "message": "10.0.0.20 - - [12/Dec/2023:10:20:18 +0000] \"GET /admin/backup.sql HTTP/1.1\" 404 123",
                "source": {"ip": "10.0.0.20"},
                "url": {"path": "/admin/backup.sql"},
                "user_agent": {"original": "sqlmap/1.5.2#stable"},
                "event": {"category": "web", "type": "access"},
                "http": {"request": {"method": "GET", "body": ""}},
                "host": {"name": "web-server-01"}
            }
        ]

        self.stdout.write("Inserting sample malicious logs into Elasticsearch...")

        for i, log in enumerate(sample_logs):
            try:
                response = es.index(index='filebeat-*', document=log)
                self.stdout.write(f"Inserted log {i+1}: {response['_id']}")
            except Exception as e:
                self.stdout.write(self.style.ERROR(f"Failed to insert log {i+1}: {e}"))

        self.stdout.write(self.style.SUCCESS("Sample logs insertion completed."))
        self.stdout.write("You can now run the threat detection command to process these logs.")
