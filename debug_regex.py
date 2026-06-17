#!/usr/bin/env python
"""
Debug script to test regex patterns against the SQL injection string
"""
import re

# Test the exact patterns from the threat detection code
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

# Test strings
test_strings = [
    "id=1'+OR+'1'='1&Submit=Submit&user_token=50c5ede8deb291166b6b6d5eb94059bd",
    "' OR '1'='1",
    "' OR 1=1",
    "1' OR '1'='1",
    "' OR ''='",
]

print("🔍 Testing SQL Injection Patterns:")
print("=" * 50)

for i, pattern in enumerate(sql_patterns, 1):
    print(f"\nPattern {i}: {pattern}")

    for test_str in test_strings:
        match = re.search(pattern, test_str, re.IGNORECASE)
        if match:
            print(f"  ✅ MATCH: '{test_str}' -> '{match.group()}'")
        else:
            print(f"  ❌ NO MATCH: '{test_str}'")

print("\n" + "=" * 50)
print("Testing specific pattern that should match...")

# Test the exact pattern that should work
specific_pattern = r"(\'\s*or\s*\'\w*\'\s*=\s*\'\w*)"
test_str = "' OR '1'='1"

match = re.search(specific_pattern, test_str, re.IGNORECASE)
if match:
    print(f"✅ Specific pattern MATCHED: '{test_str}' -> '{match.group()}'")
else:
    print(f"❌ Specific pattern failed: '{test_str}'")

# Let's also test with the exact decoded string
exact_decoded = "id=1'+OR+'1'='1&Submit=Submit&user_token=50c5ede8deb291166b6b6d5eb94059bd"
print(f"\nTesting exact decoded string: {exact_decoded}")

for i, pattern in enumerate(sql_patterns, 1):
    match = re.search(pattern, exact_decoded, re.IGNORECASE)
    if match:
        print(f"  ✅ Pattern {i} MATCHED: '{match.group()}'")
        break
else:
    print("  ❌ No patterns matched the exact decoded string")
