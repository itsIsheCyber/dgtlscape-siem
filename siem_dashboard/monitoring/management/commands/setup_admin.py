from django.core.management.base import BaseCommand
from django.contrib.auth.models import User
from monitoring.models import UserProfile, UserRole


class Command(BaseCommand):
    help = 'Set up the first admin user or update existing user role'

    def add_arguments(self, parser):
        parser.add_argument('username', type=str, help='Username to make admin')
        parser.add_argument('--force', action='store_true', help='Force update even if user already has a role')

    def handle(self, *args, **options):
        username = options['username']
        force = options['force']
        
        try:
            user = User.objects.get(username=username)
        except User.DoesNotExist:
            self.stdout.write(
                self.style.ERROR(f'User "{username}" does not exist. Please create the user first.')
            )
            return
        
        # Check if user already has a profile
        try:
            profile = user.profile
            if profile.role == UserRole.ADMIN and not force:
                self.stdout.write(
                    self.style.WARNING(f'User "{username}" is already an admin.')
                )
                return
            profile.role = UserRole.ADMIN
            profile.save()
            self.stdout.write(
                self.style.SUCCESS(f'Updated user "{username}" role to Admin.')
            )
        except UserProfile.DoesNotExist:
            # Create new profile
            profile = UserProfile.objects.create(user=user, role=UserRole.ADMIN)
            self.stdout.write(
                self.style.SUCCESS(f'Created Admin profile for user "{username}".')
            )
        
        self.stdout.write(
            self.style.SUCCESS(f'User "{username}" is now an Admin and can manage users.')
        )
