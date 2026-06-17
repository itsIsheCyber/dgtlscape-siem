#!/usr/bin/env python
"""
Direct test of the SQL injection pattern matching
"""
import re
from urllib.parse import unquote

def test_direct_pattern():
    """Test pattern matching directly"""

    # The exact decoded query from the log
    decoded_query = "id=1'+OR+'1'='1&Submit=Submit&user_token=50c5ede8deb291166b6b6d5eb94059bd"

    print("🔍 Direct Pattern Testing")
    print("=" * 50)
    print(f"Test String: {decoded_query}")
    print()

    # Test the exact pattern that should match
    test_patterns = [
        r"\'\s*or\s*\'\w*\'\s*=\s*\'\w*",      # Original pattern
        r"\'\s*or\s*\'1\'\s*=\s*\'1",          # More specific
        r"\'\s*or\s*\'\d*\'\s*=\s*\'\d*",     # With digits
        r"\'\s*or\s*\'\w*\'\s*=\s*\'\w*",     # Without boundaries
        r"\'\+OR\+\'\w*\'\+\=\+\'\w*",         # With + characters
        r"\'\+OR\+.*\'\+\=\+",                  # More flexible
        r"OR.*=.*\'",                          # Very flexible
    ]

    print("📋 Testing Patterns:")
    print("-" * 30)

    for i, pattern in enumerate(test_patterns, 1):
        match = re.search(pattern, decoded_query, re.IGNORECASE)
        if match:
            print(f"✅ Pattern {i}: {pattern}")
            print(f"   Found: '{match.group()}'")
            print(f"   Start-End: {match.span()}")
        else:
            print(f"❌ Pattern {i}: {pattern}")

    print("\n" + "=" * 50)
    print("🎯 Testing Character-by-Character Analysis:")
    print("-" * 30)

    # Let's look at the exact characters around the injection
    start_pos = decoded_query.find("'")
    if start_pos != -1:
        print(f"Found ' at position {start_pos}")
        # Show 10 characters before and after
        context_start = max(0, start_pos - 10)
        context_end = min(len(decoded_query), start_pos + 20)
        context = decoded_query[context_start:context_end]
        print(f"Context: '...{context}...'")

        # Show character codes
        print("Character codes in context:")
        for i, char in enumerate(context):
            abs_pos = context_start + i
            marker = " <-- HERE" if abs_pos == start_pos else ""
            print(f"  {abs_pos"3d"}: '{char}' ({ord(char)}){marker}")

    # Test a pattern that should definitely work
    print("\n" + "=" * 50)
    print("🧪 Testing Guaranteed Match Pattern:")
    print("-" * 30)

    # This pattern should match the literal string
    literal_pattern = r"1'\+OR\+'1'='1"
    match = re.search(literal_pattern, decoded_query, re.IGNORECASE)
    if match:
        print(f"✅ Literal pattern matched: {literal_pattern}")
        print(f"   Found: '{match.group()}'")
    else:
        print(f"❌ Even literal pattern failed: {literal_pattern}")

    # Test with escaped version
    escaped_pattern = r"1'\+OR\+'1'='1"
    match = re.search(escaped_pattern, decoded_query)
    if match:
        print(f"✅ Escaped pattern matched: {escaped_pattern}")
        print(f"   Found: '{match.group()}'")
    else:
        print(f"❌ Escaped pattern failed: {escaped_pattern}")

if __name__ == '__main__':
    test_direct_pattern()
