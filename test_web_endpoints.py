#!/usr/bin/env python3
"""
Test web endpoints for alert reports
"""

import requests
from datetime import datetime, timedelta

def test_web_endpoints():
    """Test the web endpoints"""
    base_url = "http://localhost:8000"  # Adjust if different
    
    endpoints = [
        "/reports/alerts/",
        "/reports/alerts/daily/",
        "/reports/alerts/?start_date=2025-01-01&end_date=2025-01-31",
        "/reports/alerts/?severity=high",
        "/reports/alerts/?status=open",
        "/reports/alerts/?severity=critical&status=open"
    ]
    
    print("🌐 Testing Web Endpoints")
    print("=" * 40)
    
    for endpoint in endpoints:
        try:
            url = base_url + endpoint
            print(f"Testing: {url}")
            
            response = requests.get(url, timeout=30)
            
            if response.status_code == 200:
                print(f"  ✅ Status: {response.status_code}")
                print(f"  📄 Content-Type: {response.headers.get('Content-Type')}")
                print(f"  📊 Size: {len(response.content)} bytes")
                
                # Save PDF if it's a PDF response
                if 'application/pdf' in response.headers.get('Content-Type', ''):
                    filename = f"web_test_{endpoint.replace('/', '_').replace('?', '_').replace('&', '_')}.pdf"
                    with open(filename, 'wb') as f:
                        f.write(response.content)
                    print(f"  💾 Saved: {filename}")
            else:
                print(f"  ❌ Status: {response.status_code}")
                print(f"  📝 Response: {response.text[:200]}...")
                
        except Exception as e:
            print(f"  ❌ Error: {e}")
        
        print()

if __name__ == "__main__":
    test_web_endpoints()
