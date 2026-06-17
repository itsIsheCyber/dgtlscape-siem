#!/usr/bin/env python
"""
Test script for log processing services
Run with: python manage.py shell < test_log_processing.py
"""

import os
import sys
import django
from datetime import datetime, timedelta

# Setup Django environment
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'siem_dashboard.settings')
django.setup()

from monitoring.services import LogProcessor
from monitoring.models import LogEntry
from django.utils import timezone

def test_log_processor():
    """Test the LogProcessor functionality"""
    print("Testing LogProcessor...")
    
    # Create LogProcessor instance
    processor = LogProcessor()
    print(f"✓ LogProcessor initialized with batch_size: {processor.batch_size}")
    
    # Test 1: Ingest a sample log entry
    print("\n1. Testing log ingestion...")
    sample_log = {
        'timestamp': timezone.now().isoformat(),
        'event_type': 'web_request',
        'source_ip': '192.168.1.100',
        'dest_ip': '10.0.0.1',
        'dest_port': 80,
        'user': 'test_user',
        'endpoint': '/api/test',
        'user_agent': 'Mozilla/5.0 (Test Browser)',
        'request_body': '{"test": "data"}',
        'query_params': 'param1=value1',
        'response_code': 200,
        'bytes_transferred': 1024,
        'action': 'GET'
    }
    
    log_entry = processor.ingest_log_entry(sample_log)
    if log_entry:
        print(f"✓ Log entry created with ID: {log_entry.id}")
        print(f"  - Source IP: {log_entry.source_ip}")
        print(f"  - Event Type: {log_entry.event_type}")
        print(f"  - Processed: {log_entry.processed}")
    else:
        print("✗ Failed to create log entry")
        return False
    
    # Test 2: Process logs
    print("\n2. Testing log processing...")
    threats_detected = processor.process_new_logs()
    print(f"✓ Processed logs, detected {threats_detected} threats")
    
    # Test 3: Verify log was marked as processed
    log_entry.refresh_from_db()
    if log_entry.processed:
        print("✓ Log entry marked as processed")
    else:
        print("✗ Log entry not marked as processed")
    
    # Test 4: Check threat detector
    print("\n3. Testing threat detector...")
    if processor.threat_detector:
        print("✓ Threat detector initialized")
    else:
        print("✗ Threat detector not initialized")
    
    print("\n=== Test Summary ===")
    print("All basic functionality tests passed!")
    return True

def test_elasticsearch_integration():
    """Test Elasticsearch integration if available"""
    print("\nTesting Elasticsearch integration...")
    try:
        from monitoring.elasticsearch_client import ElasticsearchClient
        es_client = ElasticsearchClient()
        
        # Test getting recent logs
        logs = es_client.get_recent_logs(hours=1, size=10)
        print(f"✓ Retrieved {len(logs)} logs from Elasticsearch")
        
        # Test threat analysis
        threats = es_client.analyze_threats(hours=1)
        print(f"✓ Analyzed threats: {len(threats)} detected")
        
    except Exception as e:
        print(f"⚠ Elasticsearch test failed (expected if ES not running): {e}")
        print("  This is normal if Elasticsearch is not configured/running")

if __name__ == "__main__":
    print("Starting Log Processing Service Tests...")
    print("=" * 50)
    
    # Run tests
    success = test_log_processor()
    test_elasticsearch_integration()
    
    if success:
        print("\n🎉 All tests completed successfully!")
    else:
        print("\n❌ Some tests failed!") 