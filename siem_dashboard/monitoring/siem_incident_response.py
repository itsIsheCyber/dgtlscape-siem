# models.py
from django.db import models
from django.contrib.auth.models import User
from django.utils import timezone
import json

class IncidentSeverity(models.TextChoices):
    LOW = 'low', 'Low'
    MEDIUM = 'medium', 'Medium'
    HIGH = 'high', 'High'
    CRITICAL = 'critical', 'Critical'

class IncidentStatus(models.TextChoices):
    OPEN = 'open', 'Open'
    IN_PROGRESS = 'in_progress', 'In Progress'
    RESOLVED = 'resolved', 'Resolved'
    CLOSED = 'closed', 'Closed'
    FALSE_POSITIVE = 'false_positive', 'False Positive'

class ThreatType(models.TextChoices):
    BRUTE_FORCE = 'brute_force', 'Brute Force'
    SQL_INJECTION = 'sql_injection', 'SQL Injection'
    XSS = 'xss', 'Cross-Site Scripting'
    PORT_SCAN = 'port_scan', 'Port Scan'
    SUSPICIOUS_USER_AGENT = 'suspicious_user_agent', 'Suspicious User Agent'
    GEO_ANOMALY = 'geo_anomaly', 'Geographic Anomaly'
    PRIVILEGE_ESCALATION = 'privilege_escalation', 'Privilege Escalation'
    DATA_EXFILTRATION = 'data_exfiltration', 'Data Exfiltration'
    MALWARE_COMMUNICATION = 'malware_communication', 'Malware Communication'
    DDOS_ATTACK = 'ddos_attack', 'DDoS Attack'

class Incident(models.Model):
    title = models.CharField(max_length=200)
    description = models.TextField()
    threat_type = models.CharField(max_length=50, choices=ThreatType.choices)
    severity = models.CharField(max_length=20, choices=IncidentSeverity.choices)
    status = models.CharField(max_length=20, choices=IncidentStatus.choices, default=IncidentStatus.OPEN)
    source_ip = models.GenericIPAddressField()
    target_url = models.URLField(blank=True)
    user_agent = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    assigned_to = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True)
    raw_data = models.JSONField(default=dict)
    
    def __str__(self):
        return f"{self.title} - {self.severity} - {self.status}"
    
    class Meta:
        ordering = ['-created_at']

class IncidentResponse(models.Model):
    incident = models.ForeignKey(Incident, on_delete=models.CASCADE, related_name='responses')
    action_taken = models.CharField(max_length=100)
    description = models.TextField()
    automated = models.BooleanField(default=False)
    success = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    performed_by = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True)
    
    def __str__(self):
        return f"{self.action_taken} for {self.incident.title}"

class BlockedIP(models.Model):
    ip_address = models.GenericIPAddressField(unique=True)
    reason = models.CharField(max_length=200)
    blocked_at = models.DateTimeField(auto_now_add=True)
    blocked_until = models.DateTimeField(null=True, blank=True)
    incident = models.ForeignKey(Incident, on_delete=models.SET_NULL, null=True, blank=True)
    
    def is_active(self):
        if self.blocked_until:
            return timezone.now() < self.blocked_until
        return True

# incident_response.py
import logging
import requests
from datetime import timedelta
from django.utils import timezone
from django.conf import settings
from django.core.mail import send_mail
from .models import Incident, IncidentResponse, BlockedIP, IncidentSeverity, ThreatType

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
            self._send_email_notification(incident)
    
    def _send_critical_alert(self, incident):
        """Send immediate critical alert"""
        # This could integrate with Slack, PagerDuty, etc.
        self._send_email_notification(incident, urgent=True)
    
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

# views.py
from django.shortcuts import render, get_object_or_404, redirect
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.views.decorators.http import require_http_methods
from django.contrib import messages
from django.core.paginator import Paginator
from .models import Incident, IncidentResponse, BlockedIP
from .incident_response import IncidentResponseEngine

@login_required
def incident_dashboard(request):
    """Main incident response dashboard"""
    incidents = Incident.objects.select_related('assigned_to')
    
    # Filter by status
    status_filter = request.GET.get('status')
    if status_filter:
        incidents = incidents.filter(status=status_filter)
    
    # Filter by severity
    severity_filter = request.GET.get('severity')
    if severity_filter:
        incidents = incidents.filter(severity=severity_filter)
    
    # Pagination
    paginator = Paginator(incidents, 20)
    page_number = request.GET.get('page')
    page_obj = paginator.get_page(page_number)
    
    # Statistics
    stats = {
        'total_incidents': Incident.objects.count(),
        'open_incidents': Incident.objects.filter(status='open').count(),
        'critical_incidents': Incident.objects.filter(severity='critical').count(),
        'blocked_ips': BlockedIP.objects.filter(blocked_until__gt=timezone.now()).count(),
    }
    
    context = {
        'page_obj': page_obj,
        'stats': stats,
        'status_choices': Incident.status.field.choices,
        'severity_choices': Incident.severity.field.choices,
    }
    
    return render(request, 'incident_response/dashboard.html', context)

@login_required
def incident_detail(request, incident_id):
    """Detailed view of a specific incident"""
    incident = get_object_or_404(Incident, id=incident_id)
    responses = incident.responses.all().order_by('-created_at')
    
    context = {
        'incident': incident,
        'responses': responses,
    }
    
    return render(request, 'incident_response/incident_detail.html', context)

@login_required
@require_http_methods(["POST"])
def update_incident_status(request, incident_id):
    """Update incident status"""
    incident = get_object_or_404(Incident, id=incident_id)
    new_status = request.POST.get('status')
    
    if new_status in dict(Incident.status.field.choices):
        incident.status = new_status
        incident.assigned_to = request.user
        incident.save()
        
        # Log the status change
        IncidentResponse.objects.create(
            incident=incident,
            action_taken="STATUS_UPDATE",
            description=f"Status updated to {incident.get_status_display()}",
            performed_by=request.user
        )
        
        messages.success(request, f"Incident status updated to {incident.get_status_display()}")
    
    return redirect('incident_detail', incident_id=incident.id)

@login_required
@require_http_methods(["POST"])
def manual_response(request, incident_id):
    """Add manual response to incident"""
    incident = get_object_or_404(Incident, id=incident_id)
    action = request.POST.get('action')
    description = request.POST.get('description')
    
    if action and description:
        IncidentResponse.objects.create(
            incident=incident,
            action_taken=action,
            description=description,
            performed_by=request.user,
            automated=False
        )
        messages.success(request, "Manual response recorded")
    
    return redirect('incident_detail', incident_id=incident.id)

@login_required
def blocked_ips_view(request):
    """View and manage blocked IPs"""
    blocked_ips = BlockedIP.objects.select_related('incident').order_by('-blocked_at')
    
    # Filter active blocks
    show_active_only = request.GET.get('active_only')
    if show_active_only:
        blocked_ips = [ip for ip in blocked_ips if ip.is_active()]
    
    context = {
        'blocked_ips': blocked_ips,
    }
    
    return render(request, 'incident_response/blocked_ips.html', context)

@login_required
@require_http_methods(["POST"])
def unblock_ip(request, ip_id):
    """Manually unblock an IP address"""
    blocked_ip = get_object_or_404(BlockedIP, id=ip_id)
    blocked_ip.blocked_until = timezone.now()
    blocked_ip.save()
    
    messages.success(request, f"IP {blocked_ip.ip_address} has been unblocked")
    return redirect('blocked_ips')

# API endpoint for creating incidents from alerts
@require_http_methods(["POST"])
def create_incident_api(request):
    """API endpoint to create incident from alert"""
    try:
        import json
        alert_data = json.loads(request.body)
        
        engine = IncidentResponseEngine()
        incident = engine.create_incident_from_alert(alert_data)
        
        return JsonResponse({
            'success': True,
            'incident_id': incident.id,
            'message': 'Incident created and response initiated'
        })
    
    except Exception as e:
        return JsonResponse({
            'success': False,
            'error': str(e)
        }, status=400)

# middleware.py
from django.http import HttpResponseForbidden
from .models import BlockedIP
from django.utils import timezone

class IPBlockingMiddleware:
    """Middleware to block requests from blocked IPs"""
    
    def __init__(self, get_response):
        self.get_response = get_response
    
    def __call__(self, request):
        # Get client IP
        client_ip = self.get_client_ip(request)
        
        # Check if IP is blocked
        try:
            blocked_ip = BlockedIP.objects.get(ip_address=client_ip)
            if blocked_ip.is_active():
                return HttpResponseForbidden("Access denied: IP address is blocked")
        except BlockedIP.DoesNotExist:
            pass
        
        response = self.get_response(request)
        return response
    
    def get_client_ip(self, request):
        """Get the client's IP address"""
        x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
        if x_forwarded_for:
            ip = x_forwarded_for.split(',')[0]
        else:
            ip = request.META.get('REMOTE_ADDR')
        return ip

# urls.py
from django.urls import path
from . import views

urlpatterns = [
    path('dashboard/', views.incident_dashboard, name='incident_dashboard'),
    path('incident/<int:incident_id>/', views.incident_detail, name='incident_detail'),
    path('incident/<int:incident_id>/update-status/', views.update_incident_status, name='update_incident_status'),
    path('incident/<int:incident_id>/manual-response/', views.manual_response, name='manual_response'),
    path('blocked-ips/', views.blocked_ips_view, name='blocked_ips'),
    path('unblock-ip/<int:ip_id>/', views.unblock_ip, name='unblock_ip'),
    path('api/create-incident/', views.create_incident_api, name='create_incident_api'),
]