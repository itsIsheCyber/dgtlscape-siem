#!/usr/bin/env python
"""
Debug script to trace through the threat detection process step by step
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
from monitoring.models import ThreatRule

def debug_sql_injection_detection():
    """Debug the SQL injection detection process step by step"""

    print("🔍 Debugging SQL Injection Detection")
    print("=" * 50)

    # Get the SQL injection rule
    sql_rules = ThreatRule.objects.filter(rule_type='sql_injection', enabled=True)
    print(f"Found {sql_rules.count()} SQL injection rules")

    for rule in sql_rules:
        print(f"Rule: {rule.name}")
        print(f"  Severity: {rule.severity}")
        print(f"  Threshold: {rule.threshold}")
        print(f"  Time Window: {rule.time_window}")
        print(f"  Conditions: {rule.conditions}")
        print()

    # Test the specific log entry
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

    # Parse the log entry
    message = json.loads(log_json).get('message', '')

    # Parse Apache log format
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

            print("📋 Parsed Log Details:")
            print(f"   Source IP: {source_ip}")
            print(f"   Method: {method}")
            print(f"   Path: {path}")
            print(f"   Query Params: {query_params}")
            print(f"   User Agent: {user_agent}")
            print(f"   Response Code: {response_code}")
            print()

            # URL decode the query parameters
            decoded_query = unquote(query_params)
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

            # Now test with the actual threat detector
            print("\n" + "=" * 50)
            print("🧪 Testing with ThreatDetector...")

            # Create the event in the expected format
            event = {
                'timestamp': datetime.now().timestamp(),
                'event_type': 'web_request',
                'source_ip': source_ip,
                'endpoint': path,
                'request_body': '',
                'query_params': query_params,  # Keep original for threat detector
                'user_agent': user_agent,
                'response_code': response_code,
                'bytes_transferred': size,
                'message': message,
            }

            # Create threat detector and test
            detector = ThreatDetector()

            # Test the _detect_sql_injection method directly
            grouped_events = {
                'by_ip': {source_ip: [event]},
                'by_user': {},
                'by_endpoint': {path: [event]},
                'by_time': {int(event['timestamp']) // 300: [event]},
                'all': [event]
            }

            for rule in sql_rules:
                print(f"\nTesting rule: {rule.name}")
                threats = detector._detect_sql_injection(grouped_events, rule)

                if threats:
                    print(f"✅ SUCCESS: Found {len(threats)} threats!")
                    for threat in threats:
                        print(f"   Type: {threat.get('type')}")
                        print(f"   Severity: {threat.get('severity')}")
                        print(f"   Description: {threat.get('description')}")
                else:
                    print("❌ No threats detected by this rule")

if __name__ == '__main__':
    debug_sql_injection_detection()
