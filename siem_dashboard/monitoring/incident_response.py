import logging
# import requests
from datetime import timedelta
from django.utils import timezone
from django.conf import settings
from django.core.mail import send_mail
from .models import Incident, IncidentResponse, BlockedIP, IncidentSeverity, ThreatType
from .email_alerts import EmailAlertService

logger = logging.getLogger(__name__)

class IncidentResponseEngine:
    """Main engine for handling incident responses"""
    
    def __init__(self):
        self.response_map = {
            ThreatType.BRUTE_FORCE: self._handle_brute_force,
            ThreatType.SQL_INJECTION: self._handle_sql_injection,
            ThreatType.XSS: self._handle_xss,
            ThreatType.PORT_SCAN: self._handle_port_scan,
            ThreatType.SUSPICIOUS_USER_AGENT: self._handle_suspicious_user_agent,
            ThreatType.GEO_ANOMALY: self._handle_geo_anomaly,
            ThreatType.PRIVILEGE_ESCALATION: self._handle_privilege_escalation,
            ThreatType.DATA_EXFILTRATION: self._handle_data_exfiltration,
            ThreatType.MALWARE_COMMUNICATION: self._handle_malware_communication,
            ThreatType.DDOS_ATTACK: self._handle_ddos_attack,
        }
    
    def create_incident_from_alert(self, alert_data):
        """Create an incident from alert data"""
        incident = Incident.objects.create(
            title=f"{alert_data.get('threat_type', '').replace('_', ' ').title()} Detected",
            description=alert_data.get('description', ''),
            threat_type=alert_data.get('threat_type'),
            severity=self._determine_severity(alert_data),
            source_ip=alert_data.get('source_ip'),
            target_url=alert_data.get('target_url', ''),
            user_agent=alert_data.get('user_agent', ''),
            raw_data=alert_data
        )
        
        # Trigger automated response
        self.respond_to_incident(incident)
        return incident
    
    def respond_to_incident(self, incident):
        """Main method to handle incident response"""
        threat_type = incident.threat_type
        
        if threat_type in self.response_map:
            try:
                self.response_map[threat_type](incident)
                logger.info(f"Automated response executed for incident {incident.id}")
            except Exception as e:
                logger.error(f"Error in automated response for incident {incident.id}: {str(e)}")
        
        # Send notifications
        self._send_notifications(incident)
    
    def _determine_severity(self, alert_data):
        """Determine incident severity based on threat type and context"""
        threat_type = alert_data.get('threat_type')
        
        critical_threats = [ThreatType.SQL_INJECTION, ThreatType.DATA_EXFILTRATION, 
                          ThreatType.PRIVILEGE_ESCALATION, ThreatType.MALWARE_COMMUNICATION]
        high_threats = [ThreatType.XSS, ThreatType.DDOS_ATTACK]
        medium_threats = [ThreatType.BRUTE_FORCE, ThreatType.PORT_SCAN, ThreatType.GEO_ANOMALY]
        
        if threat_type in critical_threats:
            return IncidentSeverity.CRITICAL
        elif threat_type in high_threats:
            return IncidentSeverity.HIGH
        elif threat_type in medium_threats:
            return IncidentSeverity.MEDIUM
        else:
            return IncidentSeverity.LOW
    
    def _handle_brute_force(self, incident):
        """Handle brute force attacks"""
        # Block IP temporarily
        self._block_ip_temporarily(incident.source_ip, "Brute force attack", incident, hours=24)
        
        # Log response
        IncidentResponse.objects.create(
            incident=incident,
            action_taken="IP_BLOCK_TEMPORARY",
            description=f"Blocked IP {incident.source_ip} for 24 hours due to brute force attack",
            automated=True
        )
    
    def _handle_sql_injection(self, incident):
        """Handle SQL injection attempts"""
        # Immediately block IP
        self._block_ip_permanently(incident.source_ip, "SQL injection attempt", incident)
        
        # Alert security team immediately
        self._send_critical_alert(incident)
        
        IncidentResponse.objects.create(
            incident=incident,
            action_taken="IP_BLOCK_PERMANENT",
            description=f"Permanently blocked IP {incident.source_ip} for SQL injection attempt",
            automated=True
        )
    
    def _handle_xss(self, incident):
        """Handle XSS attempts"""
        # Block IP temporarily
        self._block_ip_temporarily(incident.source_ip, "XSS attempt", incident, hours=12)
        
        IncidentResponse.objects.create(
            incident=incident,
            action_taken="IP_BLOCK_TEMPORARY",
            description=f"Blocked IP {incident.source_ip} for 12 hours due to XSS attempt",
            automated=True
        )
    
    def _handle_port_scan(self, incident):
        """Handle port scanning"""
        # Block IP temporarily
        self._block_ip_temporarily(incident.source_ip, "Port scanning", incident, hours=6)
        
        IncidentResponse.objects.create(
            incident=incident,
            action_taken="IP_BLOCK_TEMPORARY",
            description=f"Blocked IP {incident.source_ip} for 6 hours due to port scanning",
            automated=True
        )
    
    def _handle_suspicious_user_agent(self, incident):
        """Handle suspicious user agents"""
        # Log for monitoring - less aggressive response
        IncidentResponse.objects.create(
            incident=incident,
            action_taken="LOG_AND_MONITOR",
            description=f"Logging suspicious user agent from IP {incident.source_ip}",
            automated=True
        )
    
    def _handle_geo_anomaly(self, incident):
        """Handle geographic anomalies"""
        # Require additional authentication or temporarily restrict
        IncidentResponse.objects.create(
            incident=incident,
            action_taken="ENHANCED_MONITORING",
            description=f"Enhanced monitoring activated for IP {incident.source_ip} due to geo anomaly",
            automated=True
        )
    
    def _handle_privilege_escalation(self, incident):
        """Handle privilege escalation attempts"""
        # Immediately block and alert
        self._block_ip_permanently(incident.source_ip, "Privilege escalation attempt", incident)
        self._send_critical_alert(incident)
        
        IncidentResponse.objects.create(
            incident=incident,
            action_taken="IP_BLOCK_PERMANENT",
            description=f"Permanently blocked IP {incident.source_ip} for privilege escalation attempt",
            automated=True
        )
    
    def _handle_data_exfiltration(self, incident):
        """Handle data exfiltration attempts"""
        # Immediately block and trigger emergency response
        self._block_ip_permanently(incident.source_ip, "Data exfiltration attempt", incident)
        self._send_critical_alert(incident)
        
        IncidentResponse.objects.create(
            incident=incident,
            action_taken="EMERGENCY_RESPONSE",
            description=f"Emergency response triggered for data exfiltration from IP {incident.source_ip}",
            automated=True
        )
    
    def _handle_malware_communication(self, incident):
        """Handle malware communication"""
        # Block immediately and isolate
        self._block_ip_permanently(incident.source_ip, "Malware communication", incident)
        self._send_critical_alert(incident)
        
        IncidentResponse.objects.create(
            incident=incident,
            action_taken="IP_BLOCK_PERMANENT",
            description=f"Blocked malware communication from IP {incident.source_ip}",
            automated=True
        )
    
    def _handle_ddos_attack(self, incident):
        """Handle DDoS attacks"""
        # Implement rate limiting and blocking
        self._block_ip_temporarily(incident.source_ip, "DDoS attack", incident, hours=48)
        
        # Could integrate with CDN/WAF here
        self._activate_ddos_protection(incident)
        
        IncidentResponse.objects.create(
            incident=incident,
            action_taken="DDOS_MITIGATION",
            description=f"DDoS mitigation activated, blocked IP {incident.source_ip}",
            automated=True
        )
    
    def _block_ip_temporarily(self, ip_address, reason, incident, hours=24):
        """Block IP address temporarily"""
        blocked_until = timezone.now() + timedelta(hours=hours)
        BlockedIP.objects.update_or_create(
            ip_address=ip_address,
            defaults={
                'reason': reason,
                'blocked_until': blocked_until,
                'incident': incident
            }
        )
    
    def _block_ip_permanently(self, ip_address, reason, incident):
        """Block IP address permanently"""
        BlockedIP.objects.update_or_create(
            ip_address=ip_address,
            defaults={
                'reason': reason,
                'blocked_until': None,  # Permanent block
                'incident': incident
            }
        )
    
    def _send_notifications(self, incident):
        """Send notifications based on severity"""
        if incident.severity in [IncidentSeverity.HIGH, IncidentSeverity.CRITICAL]:
            EmailAlertService.send_incident_alert(incident)
    
    def _send_critical_alert(self, incident):
        """Send immediate critical alert"""
        # This could integrate with Slack, PagerDuty, etc.
        EmailAlertService.send_incident_alert(incident, urgent=True)
    
    def _send_email_notification(self, incident, urgent=False):
        """Send email notification"""
        subject_prefix = "[URGENT] " if urgent else ""
        subject = f"{subject_prefix}Security Incident: {incident.title}"
        
        message = f"""
        Security Incident Detected:
        
        Title: {incident.title}
        Severity: {incident.severity}
        Threat Type: {incident.get_threat_type_display()}
        Source IP: {incident.source_ip}
        Target URL: {incident.target_url}
        Created: {incident.created_at}
        
        Description: {incident.description}
        
        Please review this incident in the SIEM dashboard.
        """
        
        # Configure recipient list in settings
        recipients = getattr(settings, 'SECURITY_ALERT_RECIPIENTS', ['admin@example.com'])
        
        try:
            send_mail(subject, message, settings.DEFAULT_FROM_EMAIL, recipients)
        except Exception as e:
            logger.error(f"Failed to send email notification: {str(e)}")
    
    def _activate_ddos_protection(self, incident):
        """Activate DDoS protection measures"""
        # This could integrate with your CDN, load balancer, or WAF
        logger.info(f"DDoS protection activated for incident {incident.id}") 