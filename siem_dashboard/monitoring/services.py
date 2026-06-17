# FILE: siem_dashboard/monitoring/services.py

import json
import logging
from datetime import datetime
from django.utils import timezone
from .models import LogEntry
# Ensure threat_detection_rules.py exists in the same directory or update the import path accordingly
from .alerts.threat_detection_rules import EnhancedThreatDetector

logger = logging.getLogger(__name__)

class LogProcessor:
    """Service to process and analyze logs in real-time"""

    def __init__(self):
        self.threat_detector = EnhancedThreatDetector()
        self.batch_size = 1000
        self.processing_interval = 60  # seconds

    def process_new_logs(self):
        """Process unprocessed log entries"""
        try:
            unprocessed_logs = LogEntry.objects.filter(
                processed=False
            ).order_by('timestamp')[:self.batch_size]

            if not unprocessed_logs:
                return 0

            events = []
            for log in unprocessed_logs:
                event = {
                    'timestamp': log.timestamp.timestamp(),
                    'event_type': log.event_type,
                    'source_ip': log.source_ip,
                    'dest_ip': log.dest_ip,
                    'dest_port': log.dest_port,
                    'user': log.user,
                    'endpoint': log.endpoint,
                    'user_agent': log.user_agent,
                    'request_body': log.request_body or '',
                    'query_params': log.query_params or '',
                    'response_code': log.response_code,
                    'bytes_transferred': log.bytes_transferred or 0,
                    'action': log.action,
                    'log_id': log.id,
                }
                events.append(event)

            threats = self.threat_detector.analyze_events(events)

            LogEntry.objects.filter(
                id__in=[log.id for log in unprocessed_logs]
            ).update(processed=True)

            logger.info(f"Processed {len(unprocessed_logs)} logs, detected {len(threats)} threats")
            return len(threats)

        except Exception as e:
            logger.error(f"Error processing logs: {str(e)}")
            return 0

    def ingest_log_entry(self, log_data):
        """Ingest a single log entry"""
        try:
            if isinstance(log_data.get('timestamp'), str):
                timestamp = datetime.fromisoformat(log_data['timestamp'].replace('Z', '+00:00'))
            else:
                timestamp = timezone.now()

            log_entry = LogEntry.objects.create(
                timestamp=timestamp,
                event_type=log_data.get('event_type', 'system_event'),
                source_ip=log_data.get('source_ip'),
                dest_ip=log_data.get('dest_ip'),
                dest_port=log_data.get('dest_port'),
                user=log_data.get('user'),
                endpoint=log_data.get('endpoint'),
                user_agent=log_data.get('user_agent'),
                request_body=log_data.get('request_body'),
                query_params=log_data.get('query_params'),
                response_code=log_data.get('response_code'),
                bytes_transferred=log_data.get('bytes_transferred'),
                action=log_data.get('action'),
                raw_log=json.dumps(log_data),
                processed=False
            )

            return log_entry

        except Exception as e:
            logger.error(f"Error ingesting log entry: {str(e)}")
            return None