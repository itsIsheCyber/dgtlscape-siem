from django.core.management.base import BaseCommand
from monitoring.models import ThreatRule

class Command(BaseCommand):
    help = 'Create default threat detection rules'

    def handle(self, *args, **options):
        rules_data = [
            {
                'name': 'Brute Force Login Detection',
                'description': 'Detects multiple failed login attempts from the same IP',
                'rule_type': 'brute_force_login',
                'severity': 'medium',
                'enabled': True,
                'conditions': {'failed_attempts': 5},
                'threshold': 5,
                'time_window': 300,  # 5 minutes
            },
            {
                'name': 'SQL Injection Detection',
                'description': 'Detects SQL injection patterns in requests',
                'rule_type': 'sql_injection',
                'severity': 'high',
                'enabled': True,
                'conditions': {},
                'threshold': 1,
                'time_window': 60,
            },
            {
                'name': 'XSS Attack Detection',
                'description': 'Detects cross-site scripting attempts',
                'rule_type': 'xss_attack',
                'severity': 'high',
                'enabled': True,
                'conditions': {},
                'threshold': 1,
                'time_window': 60,
            },
            {
                'name': 'Port Scan Detection',
                'description': 'Detects port scanning activity',
                'rule_type': 'port_scan',
                'severity': 'medium',
                'enabled': True,
                'conditions': {},
                'threshold': 10,
                'time_window': 300,
            },
            {
                'name': 'Suspicious User Agent Detection',
                'description': 'Detects requests with suspicious user agents',
                'rule_type': 'suspicious_user_agent',
                'severity': 'low',
                'enabled': True,
                'conditions': {},
                'threshold': 1,
                'time_window': 60,
            },
            {
                'name': 'Data Exfiltration Detection',
                'description': 'Detects large data transfers that may indicate exfiltration',
                'rule_type': 'data_exfiltration',
                'severity': 'high',
                'enabled': True,
                'conditions': {'data_threshold': 10000000},  # 10MB
                'threshold': 1,
                'time_window': 3600,
            },
            {
                'name': 'Malware Communication Detection',
                'description': 'Detects communication with known malicious IPs',
                'rule_type': 'malware_communication',
                'severity': 'critical',
                'enabled': True,
                'conditions': {},
                'threshold': 1,
                'time_window': 60,
            },
            {
                'name': 'DDoS Attack Detection',
                'description': 'Detects distributed denial of service attacks',
                'rule_type': 'ddos_attack',
                'severity': 'critical',
                'enabled': True,
                'conditions': {},
                'threshold': 100,
                'time_window': 60,
            },
        ]

        created_count = 0
        updated_count = 0

        for rule_data in rules_data:
            # Check if rule already exists
            existing_rules = ThreatRule.objects.filter(rule_type=rule_data['rule_type'])

            if existing_rules.exists():
                # Update the first existing rule
                rule = existing_rules.first()
                for key, value in rule_data.items():
                    setattr(rule, key, value)
                rule.save()
                updated_count += 1
                self.stdout.write(
                    self.style.WARNING(f'Updated rule: {rule.name}')
                )

                # Delete any duplicates
                if existing_rules.count() > 1:
                    duplicates = existing_rules[1:]
                    for duplicate in duplicates:
                        duplicate.delete()
                    self.stdout.write(
                        self.style.WARNING(f'Deleted {len(duplicates)} duplicate rules for {rule_data["rule_type"]}')
                    )
            else:
                # Create new rule
                rule = ThreatRule.objects.create(**rule_data)
                created_count += 1
                self.stdout.write(
                    self.style.SUCCESS(f'Created rule: {rule.name}')
                )

        self.stdout.write(
            self.style.SUCCESS(
                f'Successfully processed {created_count} new rules and updated {updated_count} existing rules'
            )
        )
