from django.db import models
from django.utils import timezone
from django.contrib.auth.models import User
from django.db.models.signals import post_save
from django.dispatch import receiver

import json

"""class ThreatAlert(models.Model): 
    SEVERITY_CHOICES = [
        ('LOW', 'Low'),
        ('MEDIUM', 'Medium'),
        ('HIGH', 'High'),
        ('CRITICAL', 'Critical'),
    ]
    
    title = models.CharField(max_length=255)
    description = models.TextField()
    severity = models.CharField(max_length=10, choices=SEVERITY_CHOICES)
    source_ip = models.GenericIPAddressField(null=True, blank=True)
    timestamp = models.DateTimeField(default=timezone.now)
    is_resolved = models.BooleanField(default=False) # type: ignore
    
    class Meta:
        ordering = ['-timestamp']
    
    def __str__(self):
        return f"{self.title} - {self.severity}"

"""

# -------------------------------------THREAT ENGINE MODELS---------------------------------------------


class ThreatRule(models.Model):
    SEVERITY_CHOICES = [
        ('low', 'Low'),
        ('medium', 'Medium'),
        ('high', 'High'),
        ('critical', 'Critical'),
    ]
    
    name = models.CharField(max_length=200)
    description = models.TextField()
    rule_type = models.CharField(max_length=50)  # e.g., 'brute_force', 'sql_injection', etc.
    severity = models.CharField(max_length=10, choices=SEVERITY_CHOICES)
    enabled = models.BooleanField(default=True)  # type: ignore
    conditions = models.JSONField()  # Store rule conditions as JSON
    threshold = models.IntegerField(default=1)  # type: ignore
    time_window = models.IntegerField(default=300)  # type: ignore
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    def __str__(self):
        return f"{self.name} ({self.severity})"


class ThreatAlert(models.Model):
    STATUS_CHOICES = [
        ('open', 'Open'),
        ('investigating', 'Investigating'),
        ('resolved', 'Resolved'),
        ('false_positive', 'False Positive'),
    ]
    
    rule = models.ForeignKey(ThreatRule, on_delete=models.CASCADE)
    title = models.CharField(max_length=200)
    description = models.TextField()
    severity = models.CharField(max_length=10, choices=ThreatRule.SEVERITY_CHOICES)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='open')
    source_ip = models.GenericIPAddressField(null=True, blank=True)
    target_ip = models.GenericIPAddressField(null=True, blank=True)
    affected_user = models.CharField(max_length=200, null=True, blank=True)
    event_count = models.IntegerField(default=1)  # type: ignore
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    raw_data = models.JSONField()  # Store related log entries
    assigned_to = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        ordering = ['-created_at']
    
    def __str__(self):
        return f"{self.title} - {self.severity}"


class ThreatIntelligence(models.Model):
    ioc_type = models.CharField(max_length=50)  # ip, domain, hash, etc.
    value = models.CharField(max_length=500)
    threat_type = models.CharField(max_length=100)  # malware, botnet, etc.
    confidence = models.IntegerField(default=50)  # type: ignore
    source = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    first_seen = models.DateTimeField()
    last_updated = models.DateTimeField(auto_now=True)
    is_active = models.BooleanField(default=True)  # type: ignore
    
    class Meta:
        unique_together = ['ioc_type', 'value']


# Incident Response Models (from siem_incident_response.py)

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
    assigned_to = models.ForeignKey('auth.User', on_delete=models.SET_NULL, null=True, blank=True)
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
    performed_by = models.ForeignKey('auth.User', on_delete=models.SET_NULL, null=True, blank=True)
    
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




class LogEntry(models.Model):
    """Raw log entries from various sources"""
    EVENT_TYPES = [
        ('login_failed', 'Login Failed'),
        ('login_success', 'Login Success'),
        ('web_request', 'Web Request'),
        ('api_request', 'API Request'),
        ('network_connection', 'Network Connection'),
        ('admin_action', 'Admin Action'),
        ('file_access', 'File Access'),
        ('system_event', 'System Event'),
        ('error', 'Error'),
    ]
    
    timestamp = models.DateTimeField()
    event_type = models.CharField(max_length=50, choices=EVENT_TYPES)
    source_ip = models.GenericIPAddressField(null=True, blank=True)
    dest_ip = models.GenericIPAddressField(null=True, blank=True)
    dest_port = models.IntegerField(null=True, blank=True)
    user = models.CharField(max_length=100, null=True, blank=True)
    endpoint = models.CharField(max_length=255, null=True, blank=True)
    user_agent = models.TextField(null=True, blank=True)
    request_body = models.TextField(null=True, blank=True)
    query_params = models.TextField(null=True, blank=True)
    response_code = models.IntegerField(null=True, blank=True)
    bytes_transferred = models.BigIntegerField(null=True, blank=True)
    action = models.CharField(max_length=100, null=True, blank=True)
    raw_log = models.TextField()
    processed = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        ordering = ['-timestamp']
        indexes = [
            models.Index(fields=['timestamp']),
            models.Index(fields=['source_ip']),
            models.Index(fields=['event_type']),
            models.Index(fields=['processed']),
        ]

class ThreatAlert(models.Model):
    """Enhanced threat alerts with timeline data"""
    SEVERITY_CHOICES = [
        ('info', 'Info'),
        ('low', 'Low'),
        ('medium', 'Medium'),
        ('high', 'High'),
        ('critical', 'Critical'),
    ]
    
    STATUS_CHOICES = [
        ('open', 'Open'),
        ('investigating', 'Investigating'),
        ('resolved', 'Resolved'),
        ('false_positive', 'False Positive'),
        ('mitigated', 'Mitigated'),
    ]
    
    rule = models.ForeignKey('ThreatRule', on_delete=models.CASCADE)
    title = models.CharField(max_length=255)
    description = models.TextField()
    severity = models.CharField(max_length=20, choices=SEVERITY_CHOICES)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='open')
    source_ip = models.GenericIPAddressField(null=True, blank=True)
    target_ip = models.GenericIPAddressField(null=True, blank=True)
    affected_user = models.CharField(max_length=100, null=True, blank=True)
    target_endpoint = models.CharField(max_length=255, null=True, blank=True)
    event_count = models.IntegerField(default=1)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    assigned_to = models.ForeignKey(User, on_delete=models.SET_NULL, null=True, blank=True)
    raw_data = models.JSONField(default=list)  # Store related log entries
    timeline_data = models.JSONField(default=list)  # Processed timeline events
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    class Meta:
        ordering = ['-created_at']

class AlertTimelineEvent(models.Model):
    """Timeline events for alerts"""
    alert = models.ForeignKey(ThreatAlert, on_delete=models.CASCADE, related_name='timeline_events')
    timestamp = models.DateTimeField()
    event_type = models.CharField(max_length=100)
    event_count = models.IntegerField(default=1)
    description = models.TextField(null=True, blank=True)
    log_entries = models.ManyToManyField(LogEntry, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        ordering = ['timestamp']


# Create your models here.


# ----------------------USER & ROLE MODELS BELOW THIS LINE--------------------------------
class UserRole(models.TextChoices):
    ADMIN = 'admin', 'Admin'
    ANALYST = 'analyst', 'Analyst'
    READONLY = 'readonly', 'Read Only'


class UserProfile(models.Model):
    """Extends Django User with a role for SIEM access control"""
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name='profile')
    role = models.CharField(max_length=20, choices=UserRole.choices, default=UserRole.READONLY)

    def __str__(self):
        return f"{self.user.username} ({self.get_role_display()})"

    @staticmethod
    def role_rank(role_value: str) -> int:
        """A simple hierarchy: admin (3) > analyst (2) > readonly (1)"""
        order = {
            UserRole.READONLY: 1,
            UserRole.ANALYST: 2,
            UserRole.ADMIN: 3,
        }
        return order.get(role_value, 0)

    def has_at_least(self, role_value: str) -> bool:
        return self.role_rank(self.role) >= self.role_rank(role_value)


@receiver(post_save, sender=User)
def create_or_update_user_profile(sender, instance: User, created: bool, **kwargs):
    """Ensure every user has a profile with a role."""
    if created:
        UserProfile.objects.create(user=instance)
    else:
        # Ensure a profile exists for legacy users
        UserProfile.objects.get_or_create(user=instance)
