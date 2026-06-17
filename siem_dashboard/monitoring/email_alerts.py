from django.core.mail import send_mail
from django.conf import settings
from django.template.loader import render_to_string
from django.utils import timezone
import logging

logger = logging.getLogger(__name__)

class EmailAlertService:
    """Service for sending email alerts for security incidents"""
    
    @staticmethod
    def send_threat_alert(alert):
        """Send email notification for a new threat alert"""
        try:
            subject = f"[SIEM ALERT] {alert.severity.upper()}: {alert.title}"
            
            # Create email content
            context = {
                'alert': alert,
                'timestamp': timezone.now(),
                'dashboard_url': 'http://localhost:8000/monitoring/alerts/',
            }
            
            # Plain text message
            message = f"""
SECURITY ALERT DETECTED

Alert: {alert.title}
Severity: {alert.severity.upper()}
Status: {alert.status}
Source IP: {alert.source_ip or 'Unknown'}
Target IP: {alert.target_ip or 'Unknown'}
Affected User: {alert.affected_user or 'Unknown'}
Event Count: {alert.event_count}
First Seen: {alert.first_seen}
Last Seen: {alert.last_seen}

Description:
{alert.description}

View details: http://localhost:8000/monitoring/alerts/?alert_id={alert.id}

This is an automated alert from your SIEM system.
            """
            
            recipients = getattr(settings, 'SECURITY_ALERT_RECIPIENTS', ['admin@example.com'])
            
            send_mail(
                subject=subject,
                message=message,
                from_email=settings.DEFAULT_FROM_EMAIL,
                recipient_list=recipients,
                fail_silently=False
            )
            
            logger.info(f"Email alert sent for threat: {alert.title}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to send email alert: {str(e)}")
            return False
    
    @staticmethod
    def send_incident_alert(incident, urgent=False):
        """Send email notification for security incidents"""
        try:
            subject_prefix = "[URGENT] " if urgent else ""
            subject = f"{subject_prefix}[SIEM INCIDENT] {incident.severity.upper()}: {incident.title}"
            
            message = f"""
SECURITY INCIDENT

Incident: {incident.title}
Severity: {incident.severity.upper()}
Status: {incident.status}
Threat Type: {incident.get_threat_type_display()}
Source IP: {incident.source_ip}
Target URL: {incident.target_url or 'N/A'}
Created: {incident.created_at}
Assigned To: {incident.assigned_to.username if incident.assigned_to else 'Unassigned'}

Description:
{incident.description}

View incident: http://localhost:8000/monitoring/incidents/{incident.id}/

This is an automated alert from your SIEM system.
            """
            
            recipients = getattr(settings, 'SECURITY_ALERT_RECIPIENTS', ['admin@example.com'])
            
            send_mail(
                subject=subject,
                message=message,
                from_email=settings.DEFAULT_FROM_EMAIL,
                recipient_list=recipients,
                fail_silently=False
            )
            
            logger.info(f"Email incident alert sent: {incident.title}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to send incident email: {str(e)}")
            return False
    
    @staticmethod
    def test_email_configuration():
        """Test email configuration by sending a test email"""
        try:
            subject = "[SIEM TEST] Email Configuration Test"
            message = f"""
This is a test email from your SIEM system.

If you receive this email, your email configuration is working correctly.

Timestamp: {timezone.now()}
            """
            
            recipients = getattr(settings, 'SECURITY_ALERT_RECIPIENTS', ['admin@example.com'])
            
            send_mail(
                subject=subject,
                message=message,
                from_email=settings.DEFAULT_FROM_EMAIL,
                recipient_list=recipients,
                fail_silently=False
            )
            
            logger.info("Test email sent successfully")
            return True
            
        except Exception as e:
            logger.error(f"Test email failed: {str(e)}")
            return False
