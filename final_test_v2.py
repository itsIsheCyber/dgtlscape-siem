#!/usr/bin/env python
"""
Final test to verify the SQL injection detection fix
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

def test_exact_pattern():
    """Test the exact pattern that should match"""

    # The exact decoded query from the log
    decoded_query = "id=1'+OR+'1'='1&Submit=Submit&user_token=50c5ede8deb291166b6b6d5eb94059bd"

    print("🔍 Final Pattern Test")
    print("=" * 50)
    print(f"Test String: {decoded_query}")
    print()

    # Test the exact pattern that should work
    exact_pattern = r"\'\s*\+\s*OR\s*\+\s*\'\w*\'\s*\+\s*=\s*\+\s*\'\w*"
    match = re.search(exact_pattern, decoded_query, re.IGNORECASE)
    if match:
        print(f"✅ Exact pattern matched: {exact_pattern}")
        print(f"   Found: '{match.group()}'")
        print(f"   Start-End: {match.span()}")
    else:
        print(f"❌ Exact pattern failed: {exact_pattern}")

    # Test a simpler pattern
    simple_pattern = r"\'\s*\+\s*OR\s*\+\s*\'"
    match = re.search(simple_pattern, decoded_query, re.IGNORECASE)
    if match:
        print(f"✅ Simple pattern matched: {simple_pattern}")
        print(f"   Found: '{match.group()}'")
    else:
        print(f"❌ Simple pattern failed: {simple_pattern}")

def test_threat_detector_directly():
    """Test the threat detector directly with the exact event data"""

    print("\n" + "=" * 50)
    print("🧪 Testing Threat Detector Directly")
    print("=" * 50)

    # Create the exact event that should trigger detection
    event = {
        'timestamp': datetime.now().timestamp(),
        'event_type': 'web_request',
        'source_ip': '::1',
        'endpoint': '/DVWA/DVWA-master/vulnerabilities/sqli/',
        'request_body': '',
        'query_params': "id=1%27+OR+%271%27%3D%271&Submit=Submit&user_token=50c5ede8deb291166b6b6d5eb94059bd",
        'user_agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36',
        'response_code': 200,
        'bytes_transferred': 4665,
        'message': "::1 - - [23/Sep/2025:00:02:09 +0200] \"GET /DVWA/DVWA-master/vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271&Submit=Submit&user_token=50c5ede8deb291166b6b6d5eb94059bd HTTP/1.1\" 200 4665 \"http://localhost/DVWA/DVWA-master/vulnerabilities/sqli/\" \"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36\""
    }

    print("📋 Event Data:")
    print(f"   Query Params: {event['query_params']}")
    print(f"   Decoded Query: {unquote(event['query_params'])}")
    print()

    # Get the SQL injection rule
    sql_rules = ThreatRule.objects.filter(rule_type='sql_injection', enabled=True)
    print(f"Found {sql_rules.count()} SQL injection rules")

    for rule in sql_rules:
        print(f"\nTesting rule: {rule.name}")

        # Create threat detector
        detector = ThreatDetector()

        # Create grouped events structure
        grouped_events = {
            'by_ip': {'::1': [event]},
            'by_user': {},
            'by_endpoint': {'/DVWA/DVWA-master/vulnerabilities/sqli/': [event]},
            'by_time': {int(event['timestamp']) // 300: [event]},
            'all': [event]
        }

        # Test the _detect_sql_injection method directly
        threats = detector._detect_sql_injection(grouped_events, rule)

        if threats:
            print(f"✅ SUCCESS: Found {len(threats)} threats!")
            for threat in threats:
                print(f"   Type: {threat.get('type')}")
                print(f"   Severity: {threat.get('severity')}")
                print(f"   Description: {threat.get('description')}")
        else:
            print("❌ No threats detected by this rule")

        # Also test the full analyze_events method
        print("\nTesting full analyze_events method...")
        all_threats = detector.analyze_events([event])

        if all_threats:
            print(f"✅ Full method found {len(all_threats)} threats!")
            for threat in all_threats:
                print(f"   Type: {threat.get('type')}")
                print(f"   Severity: {threat.get('severity')}")
                print(f"   Description: {threat.get('description')}")
        else:
            print("❌ Full method found no threats")

if __name__ == '__main__':
    test_exact_pattern()
    test_threat_detector_directly()
