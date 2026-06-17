#!/usr/bin/env python
import os
import sys
import django

# Add the project directory to the Python path
sys.path.append(r'c:\DgtlScape SIEM\siem_dashboard')
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'siem_dashboard.settings')

# Setup Django
django.setup()

from django.core.mail import send_mail
from django.conf import settings
from django.utils import timezone

def test_email():
    print("Testing email configuration...")
    print(f"Email backend: {settings.EMAIL_BACKEND}")
    print(f"Email host: {settings.EMAIL_HOST}")
    print(f"Email user: {settings.EMAIL_HOST_USER}")
    print(f"Recipients: {settings.SECURITY_ALERT_RECIPIENTS}")
    
    try:
        subject = "[SIEM TEST] Email Configuration Test"
        message = f"""
This is a test email from your SIEM system.

If you receive this email, your email configuration is working correctly.

Timestamp: {timezone.now()}
        """
        
        send_mail(
            subject=subject,
            message=message,
            from_email=settings.DEFAULT_FROM_EMAIL,
            recipient_list=settings.SECURITY_ALERT_RECIPIENTS,
            fail_silently=False
        )
        
        print("✅ Test email sent successfully!")
        print("Check your inbox at:", settings.SECURITY_ALERT_RECIPIENTS[0])
        return True
        
    except Exception as e:
        print(f"❌ Email test failed: {str(e)}")
        print("\nPossible issues:")
        print("1. Gmail App Password might be incorrect")
        print("2. 2-Factor Authentication not enabled on Gmail")
        print("3. 'Less secure app access' might need to be enabled")
        print("4. Network/firewall blocking SMTP")
        return False

if __name__ == "__main__":
    test_email()
