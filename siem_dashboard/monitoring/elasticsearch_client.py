from elasticsearch import Elasticsearch
from datetime import datetime, timedelta
import json
import re
from urllib.parse import unquote
from .alerts.threat_detection_rules import ThreatDetector

class ElasticsearchClient:
    def __init__(self):
        self.es = Elasticsearch([{'host': 'localhost', 'port': 9200, 'scheme': 'http'}])
    
    def get_recent_logs(self, hours=24, size=100):
        """Fetch recent logs from Elasticsearch"""
        try:
            query = {
                'query': {
                    'range': {
                        '@timestamp': {
                            'gte': f'now-{hours}h',
                            'lte': 'now'
                        }
                    }
                },
                'sort': [
                    {'@timestamp': {'order': 'desc'}}
                ],
                'size': size
            }
            
            response = self.es.search(index='filebeat-*', body=query)
            return response['hits']['hits']
        except Exception as e:
            print(f"Error fetching logs: {e}")
            return []
    
    def analyze_threats(self, hours=24):
        """Analyze logs for potential threats using the ThreatDetector engine"""
        logs = self.get_recent_logs(hours, 1000)
        events = []

        for log in logs:
            source = log.get('_source', {})
            # Map Elasticsearch log fields to the expected event format
            # Extract request data from various possible fields
            request_body = source.get('http', {}).get('request', {}).get('body', '')
            query_params = source.get('url', {}).get('query', '')
            message = source.get('message', '')
            
            # Also check for request data in message field (common in web server logs)
            if not request_body and not query_params:
                # Look for request data in the message field
                if '?' in message:
                    query_params = message.split('?', 1)[1].split(' ')[0]
                # Look for POST data patterns
                if 'POST' in message and '=' in message:
                    request_body = message
            
            event = {
                'timestamp': self._parse_timestamp(source.get('@timestamp')),
                'event_type': self._infer_event_type(source),
                'source_ip': self._get_best_source_ip(source),
                'user': source.get('user', {}).get('name', ''),
                'endpoint': source.get('url', {}).get('path', ''),
                'request_body': request_body,
                'query_params': query_params,
                'user_agent': source.get('user_agent', {}).get('original', ''),
                'dest_ip': source.get('destination', {}).get('ip', ''),
                'dest_port': source.get('destination', {}).get('port', ''),
                'bytes_transferred': source.get('network', {}).get('bytes', 0),
                'message': message,
                # Add more mappings as needed
            }
            events.append(event)

        detector = ThreatDetector()
        threats = detector.analyze_events(events)

        # Store logs in LogEntry model for persistence and further processing
        from .models import LogEntry
        from django.utils import timezone
        from datetime import datetime
        for event in events:
            try:
                timestamp = datetime.fromtimestamp(event['timestamp'], tz=timezone.utc)
                LogEntry.objects.get_or_create(
                    timestamp=timestamp,
                    event_type=event.get('event_type', 'system_event'),
                    source_ip=event.get('source_ip'),
                    dest_ip=event.get('dest_ip'),
                    dest_port=event.get('dest_port'),
                    user=event.get('user'),
                    endpoint=event.get('endpoint'),
                    user_agent=event.get('user_agent'),
                    request_body=event.get('request_body'),
                    query_params=event.get('query_params'),
                    response_code=event.get('response_code', None),
                    bytes_transferred=event.get('bytes_transferred', 0),
                    action=event.get('action', ''),
                    raw_log='',
                    processed=False
                )
            except Exception as e:
                # Log error but continue
                import logging
                logging.getLogger(__name__).error(f"Error saving log entry: {e}")

        # Optionally, format threats for your API/UI here
        return threats

    def _parse_timestamp(self, ts):
        # Convert ISO timestamp to epoch seconds (int), as expected by the engine
        if not ts:
            return 0
        try:
            dt = datetime.fromisoformat(ts.replace('Z', '+00:00'))
            return int(dt.timestamp())
        except Exception:
            return 0

    def _get_best_source_ip(self, source):
        """Get the best source IP, preferring IPv4 addresses over IPv6, especially 192.x"""
        # Try client IP first
        client_ip = source.get('client', {}).get('ip')
        if client_ip and not client_ip.startswith('::'):
            return client_ip

        # Try source IP
        source_ip = source.get('source', {}).get('ip')
        if source_ip and not source_ip.startswith('::'):
            return source_ip

        # Check host IPs for IPv4 addresses, preferring 192.x
        host_ips = source.get('host', {}).get('ip', [])
        if isinstance(host_ips, list):
            # First priority: 192.x addresses
            for ip in host_ips:
                if isinstance(ip, str) and ip.startswith('192.'):
                    return ip
            # Second priority: any IPv4 address
            for ip in host_ips:
                if isinstance(ip, str) and not ip.startswith('fe80::') and not ip.startswith('169.254.'):
                    return ip

        # Fallback to any available IP
        return client_ip or source_ip or 'unknown'

    def _infer_event_type(self, source):
        # Simple heuristic to infer event type from log content
        msg = source.get('message', '').lower()

        # Check for HTTP requests (common in web logs)
        if source.get('http') or source.get('url') or 'GET' in msg or 'POST' in msg:
            return 'web_request'

        if 'login failed' in msg or 'authentication failed' in msg:
            return 'login_failed'
        if 'login' in msg or 'authentication' in msg:
            return 'login'
        if 'web' in source.get('event', {}).get('category', ''):
            return 'web_request'
        if 'api' in source.get('event', {}).get('category', ''):
            return 'api_request'
        if 'network' in source.get('event', {}).get('category', ''):
            return 'network_connection'
        if 'admin' in msg:
            return 'admin_action'

        # Default to web_request for most logs that might contain HTTP data
        return 'web_request'
    
    def get_log_statistics(self, hours=24):
        """Get log statistics for dashboard"""
        try:
            # Total logs count
            total_query = {
                'query': {
                    'range': {
                        '@timestamp': {
                            'gte': f'now-{hours}h',
                            'lte': 'now'
                        }
                    }
                }
            }
            
            total_response = self.es.count(index='filebeat-*', body=total_query)
            total_logs = total_response['count']
            
            # Error logs count
            error_query = {
                'query': {
                    'bool': {
                        'must': [
                            {
                                'range': {
                                    '@timestamp': {
                                        'gte': f'now-{hours}h',
                                        'lte': 'now'
                                    }
                                }
                            },
                            {
                                'multi_match': {
                                    'query': 'error failed 404 500',
                                    'fields': ['message']
                                }
                            }
                        ]
                    }
                }
            }
            
            error_response = self.es.count(index='filebeat-*', body=error_query)
            error_logs = error_response['count']
            
            # Hourly distribution
            hourly_query = {
                'query': {
                    'range': {
                        '@timestamp': {
                            'gte': f'now-{hours}h',
                            'lte': 'now'
                        }
                    }
                },
                'aggs': {
                    'logs_over_time': {
                        'date_histogram': {
                            'field': '@timestamp',
                            'calendar_interval': '1h'
                        }
                    }
                }
            }
            
            hourly_response = self.es.search(index='filebeat-*', body=hourly_query, size=0)
            hourly_data = []
            
            if 'aggregations' in hourly_response:
                for bucket in hourly_response['aggregations']['logs_over_time']['buckets']:
                    hourly_data.append({
                        'timestamp': bucket['key_as_string'],
                        'count': bucket['doc_count']
                    })
            
            return {
                'total_logs': total_logs,
                'error_logs': error_logs,
                'success_rate': round(((total_logs - error_logs) / total_logs * 100), 2) if total_logs > 0 else 0,
                'hourly_distribution': hourly_data
            }
            
        except Exception as e:
            print(f"Error getting statistics: {e}")
            return {
                'total_logs': 0,
                'error_logs': 0,
                'success_rate': 0,
                'hourly_distribution': []
            }
    

