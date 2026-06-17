from elasticsearch import Elasticsearch
from datetime import datetime
import re
import logging

logger = logging.getLogger(__name__)

class ElasticsearchClient:
    """
    A dedicated client to query Elasticsearch for security threats,
    designed to integrate with the 'monitoring' app.
    """
    def __init__(self):
        try:
            self.es = Elasticsearch([{'host': 'localhost', 'port': 9200, 'scheme': 'http'}])
            if not self.es.ping():
                raise ConnectionError("Could not connect to Elasticsearch")
        except Exception as e:
            logger.error(f"Elasticsearch connection error: {e}")
            self.es = None

    def analyze_threats(self, hours=24):
        if not self.es:
            logger.warning("Cannot analyze threats, Elasticsearch client is not available.")
            return []

        try:
            query = {
                'query': {
                    'range': {
                        '@timestamp': { 'gte': f'now-{hours}h', 'lte': 'now' }
                    }
                },
                'size': 1000, # Analyze up to 1000 recent logs
                'sort': [{ '@timestamp': {'order': 'desc'} }]
            }
            response = self.es.search(index='filebeat-*', body=query)
            logs = response['hits']['hits']
        except Exception as e:
            logger.error(f"Error fetching logs from Elasticsearch for threat analysis: {e}")
            return []

        threats = []
        threat_patterns = {
            'SQL Injection': r'(union|select|insert|delete|drop|--|;)',
            'XSS Attack': r'(<script|javascript:|onload=|onerror=|alert\()',
            'Directory Traversal': r'(\.\./|\.\.\\)',
        }

        for log in logs:
            source = log.get('_source', {})
            message = source.get('message', '')

            # Important: Find the correct source IP field.
            # Filebeat's Apache/Nginx modules often use 'source.ip' or 'client.ip'.
            client_ip = source.get('source', {}).get('ip') or \
                        source.get('client', {}).get('ip') or \
                        source.get('remote_addr', '127.0.0.1') # Fallback

            for threat_type, pattern in threat_patterns.items():
                if re.search(pattern, message, re.IGNORECASE):
                    # Found a potential threat
                    threats.append({
                        'type': threat_type,
                        'source_ip': client_ip,
                        'target_url': source.get('url', {}).get('original', 'N/A'),
                        'user_agent': source.get('user_agent', {}).get('original', 'N/A'),
                        'details': f"{threat_type} pattern '{pattern}' matched in log message.",
                        'raw_log': message,
                        'timestamp': source.get('@timestamp'),
                    })
                    # Stop after finding the first threat in a single log message
                    break

        return threats