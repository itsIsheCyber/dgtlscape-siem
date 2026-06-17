import requests
from django.core.management.base import BaseCommand
from django.core.validators import validate_ipv46_address
from django.core.exceptions import ValidationError
from monitoring.elastic import ElasticsearchClient

class Command(BaseCommand):
    help = 'Analyzes Elasticsearch logs for threats and creates incidents via the API.'

    def handle(self, *args, **options):
        self.stdout.write("Starting threat analysis from Elasticsearch logs...")
        es_client = ElasticsearchClient()
        
        # Analyze threats from the last hour to avoid duplicates on repeated runs
        threats = es_client.analyze_threats(hours=1)

        if not threats:
            self.stdout.write(self.style.SUCCESS("No new threats found in the last hour."))
            return

        self.stdout.write(f"Found {len(threats)} potential threats. Attempting to create incidents...")

        # This is the API endpoint you already built in siem_incident_response.py
        api_url = "http://127.0.0.1:8000/api/create-incident/"

        for threat in threats:
            source_ip = threat.get('source_ip')
            try:
                validate_ipv46_address(source_ip)
            except (ValidationError, TypeError):
                self.stdout.write(self.style.WARNING(f"Skipping threat due to invalid source_ip: '{source_ip}'"))
                continue

            # Map the threat data to what your API expects
            alert_data = {
                'threat_type': threat.get('type').lower().replace(' ', '_'),
                'description': threat.get('details'),
                'source_ip': source_ip,
                'target_url': threat.get('target_url', ''),
                'user_agent': threat.get('user_agent', ''),
                'raw_data': threat,
            }

            self.stdout.write(f"  - Creating incident for {alert_data['threat_type']} from {alert_data['source_ip']}...")
            try:
                response = requests.post(api_url, json=alert_data)
                response.raise_for_status()
                self.stdout.write(self.style.SUCCESS(f"  - Successfully created incident. Response: {response.json()}"))
            except requests.exceptions.RequestException as e:
                self.stdout.write(self.style.ERROR(f"  - Failed to create incident: {e}"))
                if e.response:
                    self.stdout.write(f"  - API Response: {e.response.text}")

        self.stdout.write("Finished processing threats.")