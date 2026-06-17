#!/usr/bin/env python3
"""
Test script to verify threat patterns can recognize SQL injection from actual log data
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
from monitoring.elasticsearch_client import ElasticsearchClient

def test_current_log_structure():
    """Test what the current log structure looks like"""
    print("🔍 Testing Current Log Structure from Elasticsearch")
    print("=" * 50)
    
    try:
        es_client = ElasticsearchClient()
        logs = es_client.get_recent_logs(hours=1, size=5)  # Get last 5 logs
        
        print(f"Found {len(logs)} recent logs")
        
        for i, log in enumerate(logs, 1):
            source = log.get('_source', {})
            print(f"\n📋 Log {i}:")
            print(f"  @timestamp: {source.get('@timestamp')}")
            print(f"  message: {source.get('message', '')[:200]}...")
            print(f"  client.ip: {source.get('client', {}).get('ip')}")
            print(f"  url.path: {source.get('url', {}).get('path')}")
            print(f"  url.query: {source.get('url', {}).get('query')}")
            print(f"  http.request.body: {source.get('http', {}).get('request', {}).get('body')}")
            
            # Show all top-level fields
            print(f"  Available fields: {list(source.keys())}")
            
    except Exception as e:
        print(f"❌ Error fetching logs: {e}")

def test_threat_detection_on_sample():
    """Test threat detection with sample SQL injection payloads"""
    print("\n🧪 Testing Threat Detection Patterns")
    print("=" * 50)
    
    # Create SQL injection rule if it doesn't exist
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
    
    # Test with various log formats that might come from DVWA/Apache
    test_logs = [
        # Apache access log format
        {
            'message': '192.168.1.100 - - [29/Aug/2025:15:20:00 +0200] "GET /vulnerabilities/sqli/?id=1\' OR \'1\'=\'1&Submit=Submit HTTP/1.1" 200 1234',
            'client': {'ip': '192.168.1.100'},
            'url': {'path': '/vulnerabilities/sqli/', 'query': 'id=1\' OR \'1\'=\'1&Submit=Submit'},
            '@timestamp': '2025-08-29T15:20:00.000Z'
        },
        # Structured log format
        {
            'message': 'GET request to /dvwa/vulnerabilities/sqli/',
            'client': {'ip': '192.168.1.101'},
            'url': {'path': '/dvwa/vulnerabilities/sqli/', 'query': 'id=1 UNION SELECT * FROM users--'},
            'http': {'request': {'body': ''}},
            '@timestamp': '2025-08-29T15:21:00.000Z'
        },
        # Message-only format (common with Filebeat)
        {
            'message': 'POST /login HTTP/1.1 - username=admin\' OR 1=1-- password=test',
            'client': {'ip': '192.168.1.102'},
            '@timestamp': '2025-08-29T15:22:00.000Z'
        }
    ]
    
    print(f"Testing {len(test_logs)} sample log formats...")
    
    es_client = ElasticsearchClient()
    events = []
    
    # Process logs through the same logic as elasticsearch_client
    for log_data in test_logs:
        source = log_data
        request_body = source.get('http', {}).get('request', {}).get('body', '')
        query_params = source.get('url', {}).get('query', '')
        message = source.get('message', '')
        
        # Also check for request data in message field (common in web server logs)
        if not request_body and not query_params:
            # Look for request data in the message field
            if '?' in message:
                query_params = message.split('?', 1)[1].split(' ')[0]
            # Look for POST data patterns
            if 'POST' in message and '=' in message:
                request_body = message
        
        event = {
            'timestamp': int(datetime.now().timestamp()),
            'event_type': 'web_request',  # Force web_request for testing
            'source_ip': source.get('client', {}).get('ip', 'unknown'),
            'user': source.get('user', {}).get('name', ''),
            'endpoint': source.get('url', {}).get('path', ''),
            'request_body': request_body,
            'query_params': query_params,
            'user_agent': source.get('user_agent', {}).get('original', ''),
            'dest_ip': source.get('destination', {}).get('ip', ''),
            'dest_port': source.get('destination', {}).get('port', ''),
            'bytes_transferred': source.get('network', {}).get('bytes', 0),
            'message': message,
        }
        events.append(event)
        
        print(f"\n📝 Processed Event:")
        print(f"  event_type: {event['event_type']}")
        print(f"  source_ip: {event['source_ip']}")
        print(f"  endpoint: {event['endpoint']}")
        print(f"  query_params: '{event['query_params']}'")
        print(f"  request_body: '{event['request_body']}'")
        print(f"  Combined payload: '{event['request_body'] + event['query_params']}'")
    
    # Run threat detection
    detector = ThreatDetector()
    threats = detector.analyze_events(events)
    
    print(f"\n🚨 Detection Results:")
    print(f"  Events processed: {len(events)}")
    print(f"  Threats detected: {len(threats)}")
    
    if threats:
        for i, threat in enumerate(threats, 1):
            print(f"  {i}. {threat['type']}: {threat['description']}")
            print(f"     Source: {threat.get('source_ip')}")
            print(f"     Severity: {threat.get('severity')}")
    else:
        print("  ❌ No threats detected - patterns may need adjustment")
    
    return len(threats) > 0

if __name__ == "__main__":
    print("🔬 Log Pattern Matching Test")
    print("=" * 60)
    
    # Test 1: Check current log structure
    test_current_log_structure()
    
    # Test 2: Test threat detection patterns
    success = test_threat_detection_on_sample()
    
    print("\n" + "=" * 60)
    if success:
        print("✅ Threat patterns are working correctly!")
    else:
        print("❌ Threat patterns need adjustment for current log format")
        print("\n💡 Recommendations:")
        print("   1. Check if logs contain SQL injection payloads in expected fields")
        print("   2. Verify event_type is being set to 'web_request'")
        print("   3. Ensure query parameters are being extracted properly")
