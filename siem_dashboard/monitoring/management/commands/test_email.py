from django.core.management.base import BaseCommand
from monitoring.email_alerts import EmailAlertService

class Command(BaseCommand):
    help = 'Test email configuration for SIEM alerts'

    def handle(self, *args, **options):
        self.stdout.write('Testing email configuration...')
        
        success = EmailAlertService.test_email_configuration()
        
        if success:
            self.stdout.write(
                self.style.SUCCESS('Email test sent successfully! Check your inbox.')
            )
        else:
            self.stdout.write(
                self.style.ERROR('Email test failed. Check your email configuration in settings.py')
            )
