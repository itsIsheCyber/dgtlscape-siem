#!/usr/bin/env python3
"""
Test script to verify SQL injection detection is working correctly
"""
import os
import sys
import django
from datetime import datetime

# Add the project directory to Python path
sys.path.append(os.path.join(os.path.dirname(__file__), 'siem_dashboard'))

# Setup Django
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'siem_dashboard.settings')
django.setup()

from monitoring.alerts.threat_detection_rules import ThreatDetector
from monitoring.models import ThreatRule

def test_sql_injection_detection():
    """Test SQL injection detection with the DVWA payload"""
    
    # Create a test SQL injection rule if it doesn't exist
    rule, created = ThreatRule.objects.get_or_create(
        rule_type='sql_injection',
        defaults={
            'name': 'SQL Injection Detection',
            'description': 'Detects SQL injection attempts',
            'severity': 'high',
            'enabled': True,
            'threshold': 1,
            'time_window': 300,
            'conditions': {}
        }
    )
    
    if created:
        print("✓ Created SQL injection rule")
    else:
        print("✓ Using existing SQL injection rule")
    
    # Test events with various SQL injection payloads
    test_events = [
        {
            'timestamp': int(datetime.now().timestamp()),
            'event_type': 'web_request',
            'source_ip': '192.168.1.100',
            'endpoint': '/vulnerabilities/sqli/',
            'request_body': '',
            'query_params': "id=1' OR '1'='1&Submit=Submit",
            'user_agent': 'Mozilla/5.0',
            'message': "GET /vulnerabilities/sqli/?id=1' OR '1'='1&Submit=Submit HTTP/1.1"
        },
        {
            'timestamp': int(datetime.now().timestamp()),
            'event_type': 'web_request',
            'source_ip': '192.168.1.101',
            'endpoint': '/login',
            'request_body': "username=admin' OR 1=1--&password=test",
            'query_params': '',
            'user_agent': 'Mozilla/5.0',
            'message': "POST /login HTTP/1.1"
        },
        {
            'timestamp': int(datetime.now().timestamp()),
            'event_type': 'web_request',
            'source_ip': '192.168.1.102',
            'endpoint': '/search',
            'request_body': '',
            'query_params': "q=' UNION SELECT * FROM users--",
            'user_agent': 'Mozilla/5.0',
            'message': "GET /search?q=' UNION SELECT * FROM users-- HTTP/1.1"
        },
        {
            'timestamp': int(datetime.now().timestamp()),
            'event_type': 'web_request',
            'source_ip': '192.168.1.103',
            'endpoint': '/normal',
            'request_body': '',
            'query_params': "search=legitimate query",
            'user_agent': 'Mozilla/5.0',
            'message': "GET /normal?search=legitimate query HTTP/1.1"
        }
    ]
    
    print(f"\n🔍 Testing SQL injection detection with {len(test_events)} events...")
    
    # Initialize detector and analyze events
    detector = ThreatDetector()
    threats = detector.analyze_events(test_events)
    
    print(f"\n📊 Detection Results:")
    print(f"   Total events analyzed: {len(test_events)}")
    print(f"   Threats detected: {len(threats)}")
    
    if threats:
        print(f"\n🚨 Detected Threats:")
        for i, threat in enumerate(threats, 1):
            print(f"   {i}. {threat['type']}: {threat['description']}")
            print(f"      Source IP: {threat.get('source_ip', 'N/A')}")
            print(f"      Severity: {threat.get('severity', 'N/A')}")
            print(f"      Endpoint: {threat.get('target_endpoint', 'N/A')}")
            print()
    else:
        print("❌ No SQL injection threats detected!")
        print("\nDebugging information:")
        for i, event in enumerate(test_events, 1):
            payload = event.get('request_body', '') + event.get('query_params', '')
            print(f"   Event {i}: {event['event_type']} - Payload: '{payload}'")
    
    return len(threats) > 0

if __name__ == "__main__":
    print("🧪 SQL Injection Detection Test")
    print("=" * 40)
    
    success = test_sql_injection_detection()
    
    if success:
        print("✅ SQL injection detection is working!")
    else:
        print("❌ SQL injection detection needs fixing!")
    
    print("\n" + "=" * 40)
