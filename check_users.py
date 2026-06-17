#!/usr/bin/env python
import os
import sys
import django

# Add the siem_dashboard directory to the Python path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'siem_dashboard'))
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'siem_dashboard.settings')

# Setup Django
django.setup()

from django.contrib.auth.models import User
from monitoring.models import UserProfile, UserRole

def main():
    users = User.objects.all()
    print('All users and their profiles:')
    for user in users:
        print(f'User: {user.username}, active: {user.is_active}')
        try:
            profile = user.profile
            print(f'  Profile exists: role = {profile.role}')
        except UserProfile.DoesNotExist:
            print('  No profile found!')

if __name__ == '__main__':
    main()
