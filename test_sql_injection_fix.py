#!/usr/bin/env python
"""
Script to test threat detection on a specific log entry with URL decoding fix
"""
import os
import sys
import django
from datetime import datetime
import json
import re
from urllib.parse import unquote

# Add the project directory to the Python path
sys.path.append('siem_dashboard')
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'siem_dashboard.settings')

# Setup Django
django.setup()

from monitoring.alerts.threat_detection_rules import ThreatDetector
from monitoring.models import LogEntry, ThreatAlert
from django.utils import timezone

def parse_log_entry(log_json):
    """Parse the provided log entry into the expected format"""
    log_data = json.loads(log_json)

    # Extract the message (Apache access log)
    message = log_data.get('message', '')

    # Parse the Apache log format
    # Format: IP - - [timestamp] "METHOD /path HTTP/1.1" status size "referer" "user_agent"
    apache_pattern = r'(\S+) - - \[([^\]]+)\] "([^"]+)" (\d+) (\d+) "([^"]*)" "([^"]*)"'
    match = re.match(apache_pattern, message)

    if match:
        source_ip = match.group(1)
        timestamp_str = match.group(2)
        request_line = match.group(3)
        response_code = int(match.group(4))
        size = int(match.group(5))
        referer = match.group(6)
        user_agent = match.group(7)

        # Parse request line
        request_parts = request_line.split(' ')
        if len(request_parts) >= 2:
            method = request_parts[0]
            full_path = request_parts[1]

            # Extract path and query parameters
            if '?' in full_path:
                path, query_params = full_path.split('?', 1)
            else:
                path = full_path
                query_params = ''

            # Convert timestamp to datetime
            # Format: 23/Sep/2025:00:02:09 +0200
            try:
                timestamp = datetime.strptime(timestamp_str, '%d/%b/%Y:%H:%M:%S %z')
            except ValueError:
                timestamp = timezone.now()

            return {
                'timestamp': timestamp.timestamp(),
                'event_type': 'web_request',
                'source_ip': source_ip,
                'endpoint': path,
                'request_body': '',
                'query_params': query_params,
                'user_agent': user_agent,
                'response_code': response_code,
                'bytes_transferred': size,
                'message': message
            }

    return None

def test_sql_injection_detection():
    """Test SQL injection detection with URL decoding"""

    # The log entry provided by the user
    log_json = '''{
  "@timestamp": "2025-09-22T22:02:09.278Z",
  "log": {
    "file": {
      "idxhi": "1245184",
      "idxlo": "444064",
      "vol": "1087070074",
      "fingerprint": "84239fc4e5ae613493e466a727ab8fd0102fd57789f0d02d89a91e3b92dffa7e",
      "path": "C:\\\\xampp\\\\apache\\\\logs\\\\access.log"
    },
    "offset": 201385
  },
  "message": "::1 - - [23/Sep/2025:00:02:09 +0200] \\"GET /DVWA/DVWA-master/vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271&Submit=Submit&user_token=50c5ede8deb291166b6b6d5eb94059bd HTTP/1.1\\" 200 4665 \\"http://localhost/DVWA/DVWA-master/vulnerabilities/sqli/\\" \\"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36\\"",
  "input": {
    "type": "filestream"
  },
  "ecs": {
    "version": "8.0.0"
  },
  "host": {
    "architecture": "x86_64",
    "name": "its-ishe",
    "os": {
      "kernel": "10.0.26100.6584 (WinBuild.160101.0800)",
      "build": "26100.6584",
      "type": "windows",
      "platform": "windows",
      "version": "10.0",
      "family": "windows",
      "name": "Windows 11 Pro"
    },
    "id": "8b80839b-00a8-4c94-ae06-9cdcb0a14cc9",
    "ip": [
      "fe80::64f2:4d77:471e:69b6",
      "169.254.172.173",
      "fe80::ae44:1772:eba1:2b3a",
      "192.168.56.1",
      "fe80::433e:3416:2525:153d",
      "169.254.229.68",
      "fe80::1c8f:a1f7:68a4:cfa1",
      "169.254.43.88",
      "fe80::9cc5:4d73:e94:aa8f",
      "192.168.100.169",
      "fe80::efd7:929e:ac6c:5fe9",
      "169.254.3.51"
    ],
    "mac": [
      "0A-00-27-00-00-07",
      "34-48-ED-5F-B8-2D",
      "74-D8-3E-B5-6D-0A",
      "74-D8-3E-B5-6D-0B",
      "74-D8-3E-B5-6D-0E",
      "76-D8-3E-B5-6D-0A"
    ],
    "hostname": "ITS-ISHE"
  },
  "agent": {
    "id": "e08e6851-f769-4959-ad45-23f3444a24d3",
    "name": "ITS-ISHE",
    "type": "filebeat",
    "version": "9.1.3",
    "ephemeral_id": "4bfb0eaf-aea2-4b06-abfd-0ddc1620deb1"
  }
}'''

    print("🔍 Testing threat detection on the provided log entry...")
    print("=" * 60)

    # Parse the log entry
    parsed_event = parse_log_entry(log_json)

    if not parsed_event:
        print("❌ Failed to parse log entry")
        return

    print("📋 Parsed Log Details:")
    print(f"   Source IP: {parsed_event['source_ip']}")
    print(f"   Endpoint: {parsed_event['endpoint']}")
    print(f"   Query Params: {parsed_event['query_params']}")
    print(f"   User Agent: {parsed_event['user_agent']}")
    print(f"   Response Code: {parsed_event['response_code']}")
    print()

    # URL decode the query parameters for pattern matching
    decoded_query = unquote(parsed_event['query_params'])
    print(f"🔓 URL Decoded Query: {decoded_query}")
    print()

    # Test the SQL injection patterns directly
    sql_patterns = [
        r"(\s*(union|select|insert|delete|update|drop|create|alter)\s+)",
        r"(\s*or\s+\d+\s*=\s*\d+)",
        r"(\s*and\s+\d+\s*=\s*\d+)",
        r"(\/\*.*\*\/)",
        r"(\s*;\s*(drop|delete|update|insert)\s+)",
        r"(\'\s*or\s*\'\d*\'\s*=\s*\'\d*)",  # Matches '1'='1' or similar
        r"(\"\s*or\s*\"\d*\"\s*=\s*\"\d*)",  # Matches "1"="1" or similar
        r"(\'\s*or\s+\d+\s*=\s*\d+)",       # Matches ' or 1=1
        r"(\s*or\s+\'\w*\'\s*=\s*\'\w*)",   # Matches or 'a'='a'
        r"(\'\s*or\s*\'\w*\'\s*=\s*\'\w*)", # Matches '1' or '1'='1'
    ]

    print("🔍 Testing SQL Injection Patterns:")
    print("-" * 40)

    for i, pattern in enumerate(sql_patterns, 1):
        match = re.search(pattern, decoded_query, re.IGNORECASE)
        if match:
            print(f"✅ Pattern {i} MATCHED: {pattern}")
            print(f"   Found: '{match.group()}'")
            print(f"   Full match: {match.group(0)}")
            break
    else:
        print("❌ No SQL injection patterns matched")

    print()

    # Now test with the actual threat detector
    detector = ThreatDetector()
    events = [parsed_event]
    threats = detector.analyze_events(events)

    print(f"🚨 Threat Detection Results: {len(threats)} threats found")
    print("=" * 60)

    if threats:
        for i, threat in enumerate(threats, 1):
            print(f"Threat #{i}:")
            print(f"   Type: {threat.get('type', 'Unknown')}")
            print(f"   Severity: {threat.get('severity', 'Unknown')}")
            print(f"   Description: {threat.get('description', 'No description')}")
            print(f"   Source IP: {threat.get('source_ip', 'Unknown')}")
            print(f"   Target Endpoint: {threat.get('target_endpoint', 'Unknown')}")
            print()

            # Show the alert that would be created
            if 'alert' in threat:
                alert = threat['alert']
                print(f"   📊 Alert Created:")
                print(f"      Title: {alert.title}")
                print(f"      Status: {alert.status}")
                print(f"      Event Count: {alert.event_count}")
                print(f"      Created: {alert.created_at}")
                print()
    else:
        print("✅ No threats detected in this log entry")
        print("   This could mean:")
        print("   - The log doesn't match any threat patterns")
        print("   - The threat rules are not enabled")
        print("   - The log format doesn't match expected patterns")

    # Check existing rules
    from monitoring.models import ThreatRule
    sql_rules = ThreatRule.objects.filter(rule_type='sql_injection', enabled=True)

    print(f"\n📋 SQL Injection Rules Status: {sql_rules.count()} active rules")
    for rule in sql_rules:
        print(f"   - {rule.name}: {rule.severity} (threshold: {rule.threshold})")

if __name__ == '__main__':
    test_sql_injection_detection()
