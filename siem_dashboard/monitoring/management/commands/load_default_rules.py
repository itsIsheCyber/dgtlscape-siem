from django.core.management.base import BaseCommand
from ...models import ThreatRule


class Command(BaseCommand):
    help = 'Load default threat detection rules'

    def handle(self, *args, **options):
        default_rules = [
            {
                'name': 'Brute Force Login Detection',
                'description': 'Detects multiple failed login attempts from the same IP',
                'rule_type': 'brute_force_login',
                'severity': 'high',
                'threshold': 5,
                'time_window': 300,
                'conditions': {'event_type': 'login_failed'}
            },
            {
                'name': 'SQL Injection Detection',
                'description': 'Detects SQL injection attempts in requests',
                'rule_type': 'sql_injection',
                'severity': 'critical',
                'threshold': 1,
                'time_window': 60,
                'conditions': {'event_type': ['web_request', 'api_request']}
            },
            {
                'name': 'XSS Attack Detection',
                'description': 'Detects cross-site scripting attempts',
                'rule_type': 'xss_attack',
                'severity': 'high',
                'threshold': 1,
                'time_window': 60,
                'conditions': {'event_type': ['web_request', 'api_request']}
            },
            {
                'name': 'Port Scan Detection',
                'description': 'Detects port scanning activity',
                'rule_type': 'port_scan',
                'severity': 'medium',
                'threshold': 10,
                'time_window': 300,
                'conditions': {'unique_ports': True}
            },
            {
                'name': 'Suspicious User Agent',
                'description': 'Detects suspicious user agents used by attack tools',
                'rule_type': 'suspicious_user_agent',
                'severity': 'medium',
                'threshold': 1,
                'time_window': 60,
                'conditions': {'check_user_agent': True}
            },
            {
                'name': 'Data Exfiltration Detection',
                'description': 'Detects large data transfers',
                'rule_type': 'data_exfiltration',
                'severity': 'high',
                'threshold': 1,
                'time_window': 3600,
                'conditions': {'data_threshold': 10000000}  # 10MB
            },
        ]

        for rule_data in default_rules:
            rule, created = ThreatRule.objects.get_or_create( # type: ignore
                name=rule_data['name'],
                defaults=rule_data
            )
            if created:
                self.stdout.write(f"Created rule: {rule.name}")
            else:
                self.stdout.write(f"Rule already exists: {rule.name}")

