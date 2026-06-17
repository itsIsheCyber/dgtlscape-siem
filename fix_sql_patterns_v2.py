#!/usr/bin/env python
"""
Script to fix SQL injection patterns to handle URL-encoded parameters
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

def test_improved_patterns():
    """Test improved SQL injection patterns"""

    # Test string from the log
    test_string = "id=1%27+OR+%271%27%3D%271&Submit=Submit&user_token=50c5ede8deb291166b6b6d5eb94059bd"
    decoded_test = unquote(test_string)

    print("🔍 Testing Improved SQL Injection Patterns")
    print("=" * 50)
    print(f"Original: {test_string}")
    print(f"Decoded:  {decoded_test}")
    print()

    # Original patterns from the threat detection
    original_patterns = [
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

    # Improved patterns that handle parameter values
    improved_patterns = [
        # Basic SQL injection patterns
        r"(\s*(union|select|insert|delete|update|drop|create|alter)\s+)",
        r"(\s*or\s+\d+\s*=\s*\d+)",
        r"(\s*and\s+\d+\s*=\s*\d+)",
        r"(\/\*.*\*\/)",
        r"(\s*;\s*(drop|delete|update|insert)\s+)",

        # Single quote patterns (improved)
        r"(\'\s*or\s*\'\d*\'\s*=\s*\'\d*)",  # Matches '1'='1' or similar
        r"(\"\s*or\s*\"\d*\"\s*=\s*\"\d*)",  # Matches "1"="1" or similar
        r"(\'\s*or\s+\d+\s*=\s*\d+)",       # Matches ' or 1=1
        r"(\s*or\s+\'\w*\'\s*=\s*\'\w*)",   # Matches or 'a'='a'
        r"(\'\s*or\s*\'\w*\'\s*=\s*\'\w*)", # Matches '1' or '1'='1'

        # New patterns for parameter-embedded injections
        r"=\s*\'\s*or\s*\'\w*\'\s*=\s*\'\w*",  # = ' or '1'='1
        r"=\s*\'\s*or\s+\d+\s*=\s*\d+",        # = ' or 1=1
        r"=\s*\d+\s*\'\s*or\s*\'\w*\'\s*=\s*\'\w*", # =1' or '1'='1
        r"\'\s*or\s*\'\w*\'\s*=\s*\'\w*\s*&",  # ' or '1'='1&
        r"\'\s*or\s+\d+\s*=\s*\d+\s*&",        # ' or 1=1&
    ]

    print("📋 Testing Original Patterns:")
    print("-" * 30)

    for i, pattern in enumerate(original_patterns, 1):
        match = re.search(pattern, decoded_test, re.IGNORECASE)
        if match:
            print(f"✅ Pattern {i}: {pattern}")
            print(f"   Found: '{match.group()}'")
        else:
            print(f"❌ Pattern {i}: {pattern}")

    print("\n" + "=" * 50)
    print("📋 Testing Improved Patterns:")
    print("-" * 30)

    for i, pattern in enumerate(improved_patterns, 1):
        match = re.search(pattern, decoded_test, re.IGNORECASE)
        if match:
            print(f"✅ Pattern {i}: {pattern}")
            print(f"   Found: '{match.group()}'")
        else:
            print(f"❌ Pattern {i}: {pattern}")

    # Test the most likely pattern that should work
    print("\n" + "=" * 50)
    print("🎯 Testing Most Likely Pattern:")
    print("-" * 30)

    # The pattern that should match ' or '1'='1
    test_pattern = r"\'\s*or\s*\'\w*\'\s*=\s*\'\w*"
    match = re.search(test_pattern, decoded_test, re.IGNORECASE)
    if match:
        print(f"✅ SUCCESS: {test_pattern}")
        print(f"   Found: '{match.group()}'")
    else:
        print(f"❌ FAILED: {test_pattern}")

    # Let's also test if the issue is with the word boundaries
    print("\n" + "=" * 50)
    print("🔧 Testing Character-by-Character:")
    print("-" * 30)

    # Let's examine the exact characters in the decoded string
    print("Character analysis:")
    for i, char in enumerate(decoded_test):
        if i < 50:  # First 50 characters
            print(f"  {i:2d}: '{char}' ({ord(char)})")

    # Test a very specific pattern
    specific_pattern = r"\'\s*or\s*\'1\'\s*=\s*\'1"
    match = re.search(specific_pattern, decoded_test, re.IGNORECASE)
    if match:
        print(f"\n✅ Specific pattern matched: {specific_pattern}")
        print(f"   Found: '{match.group()}'")
    else:
        print(f"\n❌ Specific pattern failed: {specific_pattern}")

if __name__ == '__main__':
    test_improved_patterns()
