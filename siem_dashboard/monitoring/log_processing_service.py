from .alerts.threat_detection_rules import EnhancedThreatDetector
from .models import LogEntry
from django.utils import timezone
from datetime import datetime
import json
import logging
from django.db.models import Q
from django.utils import timezone
from datetime import datetime

logger = logging.getLogger(__name__)


# ================================
# FILE: services.py (or inside existing file) - Log processing service
# ================================
# Log processing service

class LogProcessor:
    """Service to process and analyze logs in real-time"""
    
    def __init__(self):
        self.threat_detector = EnhancedThreatDetector()
        self.batch_size = 1000
        self.processing_interval = 60  # seconds
    
    def process_new_logs(self):
        """Process unprocessed log entries"""
        try:
            # Get unprocessed logs
            unprocessed_logs = LogEntry.objects.filter(
                processed=False
            ).order_by('timestamp')[:self.batch_size]
            
            if not unprocessed_logs:
                return 0
            
            # Convert to event format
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
            
            # Analyze for threats
            threats = self.threat_detector.analyze_events(events)
            
            # Mark logs as processed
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
            # Parse timestamp
            if isinstance(log_data.get('timestamp'), str):
                timestamp = datetime.fromisoformat(log_data['timestamp'].replace('Z', '+00:00'))
            else:
                timestamp = timezone.now()
            
            # Create log entry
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

# ================================
# END OF services.py
# ================================