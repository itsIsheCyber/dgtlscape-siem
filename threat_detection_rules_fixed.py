import re
import ipaddress
from datetime import datetime, timedelta
from collections import defaultdict, Counter
from django.utils import timezone
from django.db import transaction
from django.core.cache import cache
from urllib.parse import unquote
import logging
from ..models import ThreatRule, ThreatAlert, ThreatIntelligence, AlertTimelineEvent
from ..email_alerts import EmailAlertService

logger = logging.getLogger(__name__)


class ThreatDetector:
    def __init__(self):
        self.detection_rules = {
            'brute_force_login': self._detect_brute_force,
            'sql_injection': self._detect_sql_injection,
            'xss_attack': self._detect_xss,
            'port_scan': self._detect_port_scan,
            'suspicious_user_agent': self._detect_suspicious_ua,
            'geo_anomaly': self._detect_geo_anomaly,
            'privilege_escalation': self._detect_privilege_escalation,
            'data_exfiltration': self._detect_data_exfiltration,
            'malware_communication': self._detect_malware_comm,
            'ddos_attack': self._detect_ddos,
        }

    def analyze_events(self, events):
        """
        Main entry point for threat analysis
        events: list of log event dictionaries
        """
        threats_detected = []

        # Group events for batch analysis
        grouped_events = self._group_events(events)

        # Get active rules from database
        active_rules = ThreatRule.objects.filter(enabled=True) # type: ignore

        for rule in active_rules:
            if rule.rule_type in self.detection_rules:
                detector = self.detection_rules[rule.rule_type]
                threats = detector(grouped_events, rule)
                threats_detected.extend(threats)

        # Create threat alerts
        for threat in threats_detected:
            self._create_alert(threat)

        return threats_detected

    def _group_events(self, events):
        """Group events by various attributes for efficient analysis"""
        grouped = {
            'by_ip': defaultdict(list),
            'by_user': defaultdict(list),
            'by_endpoint': defaultdict(list),
            'by_time': defaultdict(list),
            'all': events
        }

        for event in events:
            if 'source_ip' in event:
                grouped['by_ip'][event['source_ip']].append(event)
            if 'user' in event:
                grouped['by_user'][event['user']].append(event)
            if 'endpoint' in event:
                grouped['by_endpoint'][event['endpoint']].append(event)

            # Group by 5-minute time windows
            time_key = int(event.get('timestamp', 0)) // 300
            grouped['by_time'][time_key].append(event)

        return grouped

    def _detect_brute_force(self, grouped_events, rule):
        """Detect brute force login attempts"""
        threats = []
        threshold = rule.threshold
        time_window = rule.time_window

        for ip, events in grouped_events['by_ip'].items():
            failed_logins = [e for e in events if
                           e.get('event_type') == 'login_failed']

            if len(failed_logins) >= threshold:
                # Check if within time window
                timestamps = [e['timestamp'] for e in failed_logins]
                if max(timestamps) - min(timestamps) <= time_window:
                    threats.append({
                        'rule': rule,
                        'type': 'brute_force_login',
                        'severity': rule.severity,
                        'source_ip': ip,
                        'event_count': len(failed_logins),
                        'events': failed_logins,
                        'description': f'Brute force login detected from {ip}: {len(failed_logins)} failed attempts'
                    })

        return threats

    def _detect_sql_injection(self, grouped_events, rule):
        """Detect SQL injection attempts"""
        threats = []

        # Basic SQL injection patterns
        sql_patterns = [
            r"(\s*(union|select|insert|delete|update|drop|create|alter)\s+)",
            r"(\s*or\s+\d+\s*=\s*\d+)",
            r"(\s*and\s+\d+\s*=\s*\d+)",
            r"(\/\*.*\*\/)",
            r"(\s*;\s*(drop|delete|update|insert)\s+)",
            r"(\'\s*or\s*\'\d*\'\s*=\s*\'\d*)",  # Matches '1'='1' or similar
            r"(\"\s*or\s*\"\d*\"\s*=\s*\"\d*)",  # Matches "1"="1" or similar
            r"(\'\s*or\s+\d+\s*=\s*\d+)",       # Matches ' or 1=1
            r"(\s*or\s+\'\w*\'\s*=\s*\'\w*)",   # Matches or 'a'='a'
            r"(\'\s*or\s*\'\w*\'\s*=\s*\'\w*)", # Matches '1' or '1'='1'
        ]

        # Additional patterns for parameter-embedded SQL injection
        param_patterns = [
            r"=\s*\'\s*or\s*\'\w*\'\s*=\s*\'\w*",  # = ' or '1'='1
            r"=\s*\'\s*or\s+\d+\s*=\s*\d+",        # = ' or 1=1
            r"=\s*\d+\s*\'\s*or\s*\'\w*\'\s*=\s*\'\w*", # =1' or '1'='1
            r"\'\s*or\s*\'\w*\'\s*=\s*\'\w*\s*&",  # ' or '1'='1&
            r"\'\s*or\s+\d+\s*=\s*\d+\s*&",        # ' or 1=1&
            r"\'\s*or\s*\'\w*\'\s*=\s*\'\w*",      # ' or '1'='1 (no boundaries)
            r"\'\s*or\s+\d+\s*=\s*\d+",            # ' or 1=1 (no boundaries)

            # Patterns for URL-encoded spaces (like +OR+)
            r"\'\s*\+\s*OR\s*\+\s*\'\w*\'\s*=\s*\'\w*",  # ' + OR + '1' = '1
            r"\'\s*\+\s*OR\s*\+\s*\'\w*\'\s*=\s*\'\w*\s*&",  # ' + OR + '1' = '1&
            r"\'\s*\+\s*OR\s*\+\s*\'\w*\'\s*=\s*\'\w*",  # ' + OR + '1' = '1 (no boundaries)
            r"\'\s*\+\s*OR\s*\+\s*\d+\s*=\s*\d+",  # ' + OR + 1 = 1
        ]

        all_patterns = sql_patterns + param_patterns

        for events in grouped_events['all']:
            if events.get('event_type') in ['web_request', 'api_request']:
                # URL decode query parameters before pattern matching
                query_params = events.get('query_params', '')
                decoded_query = unquote(query_params) if query_params else ''

                payload = events.get('request_body', '') + decoded_query

                for pattern in all_patterns:
                    if re.search(pattern, payload, re.IGNORECASE):
                        threats.append({
                            'rule': rule,
                            'type': 'sql_injection',
                            'severity': rule.severity,
                            'source_ip': events.get('source_ip'),
                            'target_endpoint': events.get('endpoint'),
                            'events': [events],
                            'description': f'SQL injection attempt detected from {events.get("source_ip")}: {decoded_query}'
                        })
                        break
        return threats

    def _detect_xss(self, grouped_events, rule):
        """Detect XSS attacks"""
        threats = []
        xss_patterns = [
            r"<script[^>]*>.*?</script>",
            r"javascript:",
            r"onload\s*=",
            r"onerror\s*=",
            r"<iframe[^>]*>",
            r"eval\s*\(",
        ]

        for events in grouped_events['all']:
            if events.get('event_type') in ['web_request', 'api_request']:
                payload = events.get('request_body', '') + events.get('query_params', '')

                for pattern in xss_patterns:
                    if re.search(pattern, payload, re.IGNORECASE):
                        threats.append({
                            'rule': rule,
                            'type': 'xss_attack',
                            'severity': rule.severity,
                            'source_ip': events.get('source_ip'),
                            'events': [events],
                            'description': f'XSS attack detected from {events.get("source_ip")}'
                        })
                        break

        return threats

    def _detect_port_scan(self, grouped_events, rule):
        """Detect port scanning activity"""
        threats = []
        threshold = rule.threshold

        for ip, events in grouped_events['by_ip'].items():
            # Count unique ports accessed
            ports = set()
            connection_events = []

            for event in events:
                if event.get('event_type') == 'network_connection':
                    ports.add(event.get('dest_port'))
                    connection_events.append(event)

            if len(ports) >= threshold:
                threats.append({
                    'rule': rule,
                    'type': 'port_scan',
                    'severity': rule.severity,
                    'source_ip': ip,
                    'event_count': len(connection_events),
                    'ports_scanned': list(ports),
                    'events': connection_events,
                    'description': f'Port scan detected from {ip}: {len(ports)} unique ports accessed'
                })

        return threats

    def _detect_suspicious_ua(self, grouped_events, rule):
        """Detect suspicious user agents"""
        threats = []
        suspicious_patterns = [
            r'sqlmap',
            r'nikto',
            r'burpsuite',
            r'nessus',
            r'openvas',
            r'masscan',
            r'nmap',
            r'curl.*bot',
            r'python-requests',
        ]

        for event in grouped_events['all']:
            ua = event.get('user_agent', '').lower()
            if ua:
                for pattern in suspicious_patterns:
                    if re.search(pattern, ua, re.IGNORECASE):
                        threats.append({
                            'rule': rule,
                            'type': 'suspicious_user_agent',
                            'severity': rule.severity,
                            'source_ip': event.get('source_ip'),
                            'user_agent': event.get('user_agent'),
                            'events': [event],
                            'description': f'Suspicious user agent detected: {ua}'
                        })
                        break

        return threats

    def _detect_geo_anomaly(self, grouped_events, rule):
        """Detect geographical anomalies"""
        threats = []
        # This would require GeoIP integration
        # For now, return empty list
        return threats

    def _detect_privilege_escalation(self, grouped_events, rule):
        """Detect privilege escalation attempts"""
        threats = []

        for user, events in grouped_events['by_user'].items():
            admin_actions = []
            for event in events:
                if event.get('event_type') == 'admin_action' or \
                   event.get('action', '').lower() in ['sudo', 'su', 'runas']:
                    admin_actions.append(event)

            if len(admin_actions) >= rule.threshold:
                threats.append({
                    'rule': rule,
                    'type': 'privilege_escalation',
                    'severity': rule.severity,
                    'affected_user': user,
                    'event_count': len(admin_actions),
                    'events': admin_actions,
                    'description': f'Privilege escalation detected for user {user}'
                })

        return threats

    def _detect_data_exfiltration(self, grouped_events, rule):
        """Detect data exfiltration attempts"""
        threats = []
        threshold = rule.conditions.get('data_threshold', 10000000)  # 10MB default

        for ip, events in grouped_events['by_ip'].items():
            total_bytes = sum(event.get('bytes_transferred', 0) for event in events)

            if total_bytes >= threshold:
                threats.append({
                    'rule': rule,
                    'type': 'data_exfiltration',
                    'severity': rule.severity,
                    'source_ip': ip,
                    'bytes_transferred': total_bytes,
                    'events': events,
                    'description': f'Large data transfer detected from {ip}: {total_bytes} bytes'
                })

        return threats

    def _detect_malware_comm(self, grouped_events, rule):
        """Detect malware communication using threat intelligence"""
        threats = []

        # Get known malicious IPs from threat intelligence
        malicious_ips = set(ThreatIntelligence.objects.filter( # type: ignore
            ioc_type='ip',
            is_active=True
        ).values_list('value', flat=True))

        for event in grouped_events['all']:
            dest_ip = event.get('dest_ip')
            if dest_ip in malicious_ips:
                threats.append({
                    'rule': rule,
                    'type': 'malware_communication',
                    'severity': rule.severity,
                    'source_ip': event.get('source_ip'),
                    'target_ip': dest_ip,
                    'events': [event],
                    'description': f'Communication with known malicious IP: {dest_ip}'
                })

        return threats

    def _detect_ddos(self, grouped_events, rule):
        """Detect DDoS attacks"""
        threats = []
        threshold = rule.threshold

        # Analyze requests per IP
        for ip, events in grouped_events['by_ip'].items():
            request_count = len([e for e in events if e.get('event_type') == 'web_request'])

            if request_count >= threshold:
                threats.append({
                    'rule': rule,
                    'type': 'ddos_attack',
                    'severity': rule.severity,
                    'source_ip': ip,
                    'request_count': request_count,
                    'events': events,
                    'description': f'DDoS attack detected from {ip}: {request_count} requests'
                })

        return threats

    def _create_alert(self, threat_data):
        """Create a threat alert in the database"""
        try:
            with transaction.atomic(): # type: ignore
                # Check if similar alert exists (deduplication)
                existing_alert = ThreatAlert.objects.filter( # type: ignore
                    rule=threat_data['rule'],
                    source_ip=threat_data.get('source_ip'),
                    status__in=['open', 'investigating'],
                    first_seen__gte=timezone.now() - timedelta(hours=1)
                ).first()

                if existing_alert:
                    # Update existing alert
                    existing_alert.event_count += threat_data.get('event_count', 1)
                    existing_alert.last_seen = timezone.now()
                    existing_alert.save()
                    return existing_alert
                else:
                    # Create new alert
                    alert = ThreatAlert.objects.create( # type: ignore
                        rule=threat_data['rule'],
                        title=f"{threat_data['type'].replace('_', ' ').title()} Detected",
                        description=threat_data['description'],
                        severity=threat_data['severity'],
                        source_ip=threat_data.get('source_ip'),
                        target_ip=threat_data.get('target_ip'),
                        affected_user=threat_data.get('affected_user'),
                        event_count=threat_data.get('event_count', 1),
                        first_seen=timezone.now(),
                        last_seen=timezone.now(),
                        raw_data=threat_data.get('events', [])
                    )
                    logger.info(f"Created threat alert: {alert.title}")

                    # Send email notification for high/critical alerts
                    if alert.severity in ['high', 'critical']:
                        EmailAlertService.send_threat_alert(alert)
                        logger.info(f"Email alert sent for: {alert.title}")

                    return alert

        except Exception as e:
            logger.error(f"Error creating threat alert: {str(e)}")
            return None

# ================================
# FILE: Enhanced Threat Detector (continuation of existing detector)
# ================================
# Enhanced threat detector with timeline generation
class EnhancedThreatDetector(ThreatDetector):
    """Enhanced threat detector that generates timeline data"""

    def analyze_events(self, events):
        """Override to include timeline generation"""
        threats_detected = super().analyze_events(events)

        # Generate timeline data for each threat
        for threat in threats_detected:
            if 'alert' in threat:  # If alert was created
                self._generate_timeline_events(threat['alert'], threat.get('events', []))

        return threats_detected

    def _create_alert(self, threat_data):
        """Override to store timeline data"""
        alert = super()._create_alert(threat_data)

        if alert:
            # Generate timeline events
            self._generate_timeline_events(alert, threat_data.get('events', []))
            threat_data['alert'] = alert

        return alert

    def _generate_timeline_events(self, alert, log_events):
        """Generate timeline events from log entries"""
        try:
            # Group events by time windows (5-minute intervals)
            time_groups = defaultdict(lambda: defaultdict(int))

            for event in log_events:
                # Round timestamp to 5-minute intervals
                timestamp = datetime.fromtimestamp(event.get('timestamp', 0))
                time_key = timestamp.replace(minute=(timestamp.minute // 5) * 5, second=0, microsecond=0)
                event_type = self._classify_event_type(event)

                time_groups[time_key][event_type] += 1

            # Create timeline events
            for time_key, event_types in time_groups.items():
                for event_type, count in event_types.items():
                    AlertTimelineEvent.objects.create(
                        alert=alert,
                        timestamp=time_key,
                        event_type=event_type,
                        event_count=count,
                        description=f"{count} {event_type.lower()} events at {time_key.strftime('%H:%M')}"
                    )

            logger.info(f"Generated {len(time_groups)} timeline events for alert {alert.id}")

        except Exception as e:
            logger.error(f"Error generating timeline events: {str(e)}")

    def _classify_event_type(self, event):
        """Classify event type for timeline display"""
        event_type = event.get('event_type', 'unknown')

        type_mapping = {
            'login_failed': 'Login Failed',
            'login_success': 'Login Success',
            'web_request': 'Web Request',
            'api_request': 'API Request',
            'network_connection': 'Network Connection',
            'admin_action': 'Admin Access',
            'file_access': 'File Access',
            'system_event': 'System Event',
            'error': 'Error Response',
        }

        # Special classifications based on content
        if 'sql' in event.get('request_body', '').lower():
            return 'SQL Pattern'
        elif 'script' in event.get('request_body', '').lower():
            return 'XSS Pattern'
        elif event.get('response_code') in [403, 401]:
            return 'Access Denied'
        elif event.get('response_code') in [500, 502, 503]:
            return 'Error Response'

        return type_mapping.get(event_type, 'Unknown Event')

# ================================
# END OF Enhanced Threat Detector
# ================================
