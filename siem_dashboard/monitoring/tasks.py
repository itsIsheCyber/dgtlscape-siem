from celery import shared_task
from .alerts.threat_detection_rules import ThreatDetector
from .models import ThreatAlert
import logging

logger = logging.getLogger(__name__)


@shared_task
def analyze_threats_batch(events_data):
    """
    Celery task to analyze threats in background
    events_data: list of event dictionaries
    """
    try:
        detector = ThreatDetector()
        threats = detector.analyze_events(events_data)
        logger.info(f"Analyzed {len(events_data)} events, found {len(threats)} threats")
        return len(threats)
    except Exception as e:
        logger.error(f"Error in threat analysis: {str(e)}")
        raise


@shared_task
def cleanup_old_alerts():
    """Clean up old resolved alerts"""
    from django.utils import timezone
    from datetime import timedelta
    
    cutoff_date = timezone.now() - timedelta(days=30)
    deleted_count = ThreatAlert.objects.filter( # type: ignore
        status='resolved',
        updated_at__lt=cutoff_date
    ).delete()[0]
    
    logger.info(f"Cleaned up {deleted_count} old alerts")
    return deleted_count