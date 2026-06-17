import json
import logging
from datetime import datetime, timedelta
from django.utils import timezone
from django.db import transaction
from django.core.cache import cache
from collections import defaultdict, OrderedDict
from typing import List, Dict, Any, Optional
from .models import Incident, ThreatAlert, ThreatIntelligence
from .elasticsearch_client import ElasticsearchClient

logger = logging.getLogger(__name__)


class TimelineAnalyzer:
    """Analyzes event timelines for incident investigation"""
    
    def __init__(self):
        self.es_client = ElasticsearchClient()
    
    def build_incident_timeline(self, incident_id: int, hours_before: int = 24, hours_after: int = 2) -> Dict[str, Any]:
        """Build a comprehensive timeline for an incident"""
        try:
            incident = Incident.objects.get(id=incident_id)
            
            # Get time range
            incident_time = incident.created_at
            start_time = incident_time - timedelta(hours=hours_before)
            end_time = incident_time + timedelta(hours=hours_after)
            
            # Collect all related events
            timeline_events = []
            
            # Get logs from Elasticsearch
            logs = self.es_client.get_logs_in_timerange(start_time, end_time, incident.source_ip)
            for log in logs:
                timeline_events.append({
                    'timestamp': log.get('@timestamp'),
                    'type': 'log',
                    'source': 'elasticsearch',
                    'description': log.get('message', ''),
                    'details': log,
                    'severity': self._determine_log_severity(log)
                })
            
            # Get related threat alerts
            related_alerts = ThreatAlert.objects.filter(
                source_ip=incident.source_ip,
                created_at__range=(start_time, end_time)
            )
            for alert in related_alerts:
                timeline_events.append({
                    'timestamp': alert.created_at,
                    'type': 'alert',
                    'source': 'threat_detection',
                    'description': f"Threat Alert: {alert.title}",
                    'details': {
                        'alert_id': alert.id,
                        'severity': alert.severity,
                        'status': alert.status
                    },
                    'severity': alert.severity
                })
            
            # Get threat intelligence hits
            intel_hits = self._get_threat_intelligence_hits(incident.source_ip, start_time, end_time)
            for hit in intel_hits:
                timeline_events.append({
                    'timestamp': hit['timestamp'],
                    'type': 'intelligence',
                    'source': 'threat_intelligence',
                    'description': f"Threat Intelligence Match: {hit['description']}",
                    'details': hit,
                    'severity': 'high'
                })
            
            # Sort by timestamp
            timeline_events.sort(key=lambda x: x['timestamp'])
            
            # Group by time windows
            grouped_timeline = self._group_timeline_events(timeline_events)
            
            return {
                'incident_id': incident_id,
                'incident_title': incident.title,
                'timeline_start': start_time,
                'timeline_end': end_time,
                'events': timeline_events,
                'grouped_events': grouped_timeline,
                'summary': self._generate_timeline_summary(timeline_events)
            }
            
        except Incident.DoesNotExist:
            logger.error(f"Incident {incident_id} not found")
            return {}
    
    def _determine_log_severity(self, log: Dict[str, Any]) -> str:
        """Determine severity of a log entry"""
        log_level = log.get('log', {}).get('level', 'info').lower()
        severity_map = {
            'error': 'high',
            'critical': 'critical',
            'warning': 'medium',
            'info': 'low',
            'debug': 'low'
        }
        return severity_map.get(log_level, 'low')
    
    def _get_threat_intelligence_hits(self, source_ip: str, start_time: datetime, end_time: datetime) -> List[Dict[str, Any]]:
        """Get threat intelligence hits for an IP in a time range"""
        intel_hits = []
        
        # Check if IP is in threat intelligence
        intel_records = ThreatIntelligence.objects.filter(
            ioc_type='ip',
            value=source_ip,
            is_active=True
        )
        
        for record in intel_records:
            intel_hits.append({
                'timestamp': start_time,  # Use start time as reference
                'description': f"IP {source_ip} matches threat intelligence: {record.threat_type}",
                'confidence': record.confidence,
                'source': record.source,
                'threat_type': record.threat_type
            })
        
        return intel_hits
    
    def _group_timeline_events(self, events: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
        """Group timeline events by time windows"""
        grouped = defaultdict(list)
        
        for event in events:
            # Group by hour
            hour_key = event['timestamp'].strftime('%Y-%m-%d %H:00')
            grouped[hour_key].append(event)
        
        return dict(grouped)
    
    def _generate_timeline_summary(self, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate a summary of timeline events"""
        event_types = defaultdict(int)
        severity_counts = defaultdict(int)
        
        for event in events:
            event_types[event['type']] += 1
            severity_counts[event['severity']] += 1
        
        return {
            'total_events': len(events),
            'event_type_breakdown': dict(event_types),
            'severity_breakdown': dict(severity_counts),
            'time_span_hours': (events[-1]['timestamp'] - events[0]['timestamp']).total_seconds() / 3600 if events else 0
        }


class CaseManager:
    """Manages investigation cases and evidence"""
    
    def __init__(self):
        self.es_client = ElasticsearchClient()
    
    def create_case(self, incident_id: int, assigned_analyst: str, case_title: str = None) -> Dict[str, Any]:
        """Create a new investigation case"""
        try:
            incident = Incident.objects.get(id=incident_id)
            
            case_data = {
                'incident_id': incident_id,
                'case_title': case_title or f"Investigation Case - {incident.title}",
                'assigned_analyst': assigned_analyst,
                'created_at': timezone.now(),
                'status': 'open',
                'evidence_collected': [],
                'notes': [],
                'tags': []
            }
            
            # Store case in cache for now (could be moved to database)
            case_key = f"case_{incident_id}"
            cache.set(case_key, case_data, timeout=86400)  # 24 hours
            
            logger.info(f"Created investigation case for incident {incident_id}")
            return case_data
            
        except Incident.DoesNotExist:
            logger.error(f"Incident {incident_id} not found")
            return {}
    
    def add_case_note(self, incident_id: int, note: str, analyst: str) -> bool:
        """Add a note to an investigation case"""
        case_key = f"case_{incident_id}"
        case_data = cache.get(case_key)
        
        if case_data:
            case_data['notes'].append({
                'timestamp': timezone.now(),
                'analyst': analyst,
                'note': note
            })
            cache.set(case_key, case_data, timeout=86400)
            return True
        
        return False
    
    def collect_evidence(self, incident_id: int, evidence_type: str, evidence_data: Dict[str, Any]) -> bool:
        """Collect evidence for an investigation case"""
        case_key = f"case_{incident_id}"
        case_data = cache.get(case_key)
        
        if case_data:
            evidence = {
                'timestamp': timezone.now(),
                'type': evidence_type,
                'data': evidence_data,
                'collected_by': evidence_data.get('collected_by', 'system')
            }
            
            case_data['evidence_collected'].append(evidence)
            cache.set(case_key, case_data, timeout=86400)
            return True
        
        return False
    
    def get_case_details(self, incident_id: int) -> Dict[str, Any]:
        """Get complete case details"""
        case_key = f"case_{incident_id}"
        case_data = cache.get(case_key)
        
        if case_data:
            # Add timeline analysis
            timeline_analyzer = TimelineAnalyzer()
            timeline = timeline_analyzer.build_incident_timeline(incident_id)
            case_data['timeline'] = timeline
        
        return case_data or {}


class ForensicCollector:
    """Collects forensic data for incident investigation"""
    
    def __init__(self):
        self.es_client = ElasticsearchClient()
    
    def collect_network_evidence(self, source_ip: str, hours: int = 24) -> Dict[str, Any]:
        """Collect network-related evidence"""
        end_time = timezone.now()
        start_time = end_time - timedelta(hours=hours)
        
        # Get network logs
        network_logs = self.es_client.get_logs_in_timerange(start_time, end_time, source_ip)
        
        # Analyze network patterns
        connection_patterns = self._analyze_connection_patterns(network_logs)
        port_scan_analysis = self._analyze_port_scanning(network_logs)
        
        return {
            'collection_time': timezone.now(),
            'source_ip': source_ip,
            'time_range': {
                'start': start_time,
                'end': end_time
            },
            'total_connections': len(network_logs),
            'connection_patterns': connection_patterns,
            'port_scan_analysis': port_scan_analysis,
            'raw_logs': network_logs[:100]  # Limit raw logs
        }
    
    def collect_user_activity_evidence(self, user: str, hours: int = 24) -> Dict[str, Any]:
        """Collect user activity evidence"""
        end_time = timezone.now()
        start_time = end_time - timedelta(hours=hours)
        
        # Get user activity logs
        user_logs = self.es_client.get_user_activity_logs(user, start_time, end_time)
        
        # Analyze user behavior
        login_patterns = self._analyze_login_patterns(user_logs)
        privilege_analysis = self._analyze_privilege_usage(user_logs)
        
        return {
            'collection_time': timezone.now(),
            'user': user,
            'time_range': {
                'start': start_time,
                'end': end_time
            },
            'total_activities': len(user_logs),
            'login_patterns': login_patterns,
            'privilege_analysis': privilege_analysis,
            'raw_logs': user_logs[:100]  # Limit raw logs
        }
    
    def _analyze_connection_patterns(self, logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Analyze network connection patterns"""
        dest_ips = defaultdict(int)
        dest_ports = defaultdict(int)
        protocols = defaultdict(int)
        
        for log in logs:
            dest_ip = log.get('dest_ip')
            dest_port = log.get('dest_port')
            protocol = log.get('protocol')
            
            if dest_ip:
                dest_ips[dest_ip] += 1
            if dest_port:
                dest_ports[dest_port] += 1
            if protocol:
                protocols[protocol] += 1
        
        return {
            'unique_destinations': len(dest_ips),
            'top_destinations': sorted(dest_ips.items(), key=lambda x: x[1], reverse=True)[:10],
            'top_ports': sorted(dest_ports.items(), key=lambda x: x[1], reverse=True)[:10],
            'protocol_breakdown': dict(protocols)
        }
    
    def _analyze_port_scanning(self, logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Analyze potential port scanning activity"""
        port_scan_indicators = []
        
        # Group by destination IP
        by_dest_ip = defaultdict(list)
        for log in logs:
            dest_ip = log.get('dest_ip')
            if dest_ip:
                by_dest_ip[dest_ip].append(log)
        
        # Check for port scanning patterns
        for dest_ip, ip_logs in by_dest_ip.items():
            unique_ports = set()
            for log in ip_logs:
                dest_port = log.get('dest_port')
                if dest_port:
                    unique_ports.add(dest_port)
            
            if len(unique_ports) > 10:  # Threshold for port scanning
                port_scan_indicators.append({
                    'destination_ip': dest_ip,
                    'ports_scanned': len(unique_ports),
                    'ports': list(unique_ports)[:20]  # Limit to first 20
                })
        
        return {
            'potential_port_scans': len(port_scan_indicators),
            'scan_indicators': port_scan_indicators
        }
    
    def _analyze_login_patterns(self, logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Analyze login patterns"""
        login_attempts = [log for log in logs if log.get('event_type') == 'login']
        failed_logins = [log for log in logs if log.get('event_type') == 'login_failed']
        
        return {
            'total_login_attempts': len(login_attempts),
            'failed_login_attempts': len(failed_logins),
            'success_rate': len(login_attempts) / (len(login_attempts) + len(failed_logins)) if (len(login_attempts) + len(failed_logins)) > 0 else 0
        }
    
    def _analyze_privilege_usage(self, logs: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Analyze privilege escalation patterns"""
        privilege_events = [log for log in logs if 'privilege' in log.get('event_type', '').lower()]
        
        return {
            'privilege_events': len(privilege_events),
            'privilege_event_types': list(set([log.get('event_type') for log in privilege_events]))
        }


class ThreatIntelligenceAnalyzer:
    """Analyzes threat intelligence for incident context"""
    
    def __init__(self):
        self.es_client = ElasticsearchClient()
    
    def enrich_incident_with_intel(self, incident_id: int) -> Dict[str, Any]:
        """Enrich incident with threat intelligence data"""
        try:
            incident = Incident.objects.get(id=incident_id)
            
            # Get threat intelligence for the source IP
            intel_data = self._get_ip_intelligence(incident.source_ip)
            
            # Get related threat intelligence
            related_intel = self._get_related_intelligence(incident)
            
            # Get historical context
            historical_context = self._get_historical_context(incident.source_ip)
            
            return {
                'incident_id': incident_id,
                'source_ip_intelligence': intel_data,
                'related_intelligence': related_intel,
                'historical_context': historical_context,
                'risk_score': self._calculate_risk_score(intel_data, historical_context)
            }
            
        except Incident.DoesNotExist:
            return {}
    
    def _get_ip_intelligence(self, ip_address: str) -> Dict[str, Any]:
        """Get threat intelligence for an IP address"""
        intel_records = ThreatIntelligence.objects.filter(
            ioc_type='ip',
            value=ip_address,
            is_active=True
        )
        
        intel_data = []
        for record in intel_records:
            intel_data.append({
                'threat_type': record.threat_type,
                'confidence': record.confidence,
                'source': record.source,
                'description': record.description,
                'first_seen': record.first_seen,
                'last_updated': record.last_updated
            })
        
        return {
            'ip_address': ip_address,
            'intel_records': intel_data,
            'total_records': len(intel_data),
            'highest_confidence': max([r['confidence'] for r in intel_data]) if intel_data else 0
        }
    
    def _get_related_intelligence(self, incident: Incident) -> Dict[str, Any]:
        """Get intelligence related to the incident type"""
        related_intel = ThreatIntelligence.objects.filter(
            threat_type__icontains=incident.threat_type.replace('_', ' '),
            is_active=True
        )[:10]  # Limit to 10 records
        
        return {
            'related_threats': list(related_intel.values('threat_type', 'value', 'confidence', 'source'))
        }
    
    def _get_historical_context(self, ip_address: str) -> Dict[str, Any]:
        """Get historical context for an IP address"""
        # Get historical incidents
        historical_incidents = Incident.objects.filter(
            source_ip=ip_address
        ).exclude(id=incident.id).order_by('-created_at')[:5]
        
        # Get historical alerts
        historical_alerts = ThreatAlert.objects.filter(
            source_ip=ip_address
        ).order_by('-created_at')[:10]
        
        return {
            'previous_incidents': list(historical_incidents.values('id', 'title', 'threat_type', 'severity', 'created_at')),
            'previous_alerts': list(historical_alerts.values('id', 'title', 'severity', 'created_at')),
            'total_historical_incidents': historical_incidents.count(),
            'total_historical_alerts': historical_alerts.count()
        }
    
    def _calculate_risk_score(self, intel_data: Dict[str, Any], historical_context: Dict[str, Any]) -> int:
        """Calculate a risk score based on intelligence and history"""
        score = 0
        
        # Intelligence score
        if intel_data['total_records'] > 0:
            score += intel_data['highest_confidence'] * 0.5
        
        # Historical score
        score += historical_context['total_historical_incidents'] * 10
        score += historical_context['total_historical_alerts'] * 5
        
        return min(score, 100)  # Cap at 100 