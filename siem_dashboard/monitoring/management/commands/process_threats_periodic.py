from django.core.management.base import BaseCommand
from django.utils import timezone
from datetime import timedelta
from monitoring.elasticsearch_client import ElasticsearchClient
import logging

logger = logging.getLogger(__name__)

class Command(BaseCommand):
    help = 'Periodically process recent logs for threat detection and create alerts.'

    def handle(self, *args, **options):
        self.stdout.write("Starting periodic threat detection...")

        es_client = ElasticsearchClient()
        # Analyze threats from the last hour to avoid duplicates on repeated runs
        threats = es_client.analyze_threats(hours=1)

        if not threats:
            self.stdout.write(self.style.SUCCESS("No new threats found in the last hour."))
            return

        self.stdout.write(f"Found {len(threats)} potential threats.")

        # Threats are already saved as ThreatAlert in analyze_threats method
        self.stdout.write(self.style.SUCCESS("Threat detection completed and alerts created."))

        self.stdout.write("Finished periodic threat detection.")
