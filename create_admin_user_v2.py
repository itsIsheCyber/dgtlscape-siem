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
    # Check existing users
    users = User.objects.all()
    print('Existing users:')
    for u in users:
        print(f'{u.username}: active={u.is_active}, superuser={u.is_superuser}')
        try:
            profile = u.profile
            print(f'  Profile: role={profile.role}')
        except UserProfile.DoesNotExist:
            print('  No profile found - creating one')
            UserProfile.objects.create(user=u, role=UserRole.ADMIN)
            print('  Profile created with ADMIN role')

    # Create or update admin user
    username = 'admin'
    password = 'admin123'

    user, created = User.objects.get_or_create(username=username, defaults={'is_active': True})
    user.set_password(password)
    user.is_active = True
    user.save()

    # Ensure profile exists and is admin
    profile, created = UserProfile.objects.get_or_create(user=user, defaults={'role': UserRole.ADMIN})
    if not created:
        profile.role = UserRole.ADMIN
        profile.save()

    print(f'User {username} created/updated with password {password} and admin role.')

if __name__ == '__main__':
    main()
