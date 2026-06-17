# Multi-Website SIEM Implementation Guide

## Overview
This document outlines the modifications needed to transform your single-website SIEM into a multi-tenant system capable of managing multiple websites with proper data isolation, per-site configuration, and scalable architecture.

## Current Architecture Assessment

### ✅ Strengths
- **Elasticsearch Backend**: Scalable log processing and storage
- **Django Framework**: Built-in multi-tenant capabilities
- **Generic Models**: IP/URL fields work across different sites
- **Configurable Rules**: Threat detection rules can be reused
- **API Architecture**: RESTful endpoints support multiple frontends
- **Robust Incident Response**: Playbook engine works across sites

### ❌ Current Limitations
- **No Data Isolation**: All alerts/incidents mixed together
- **Single Configuration**: Shared settings across all websites
- **No Tenant Model**: Missing website/organization entity
- **Unified Access**: Users see data from all websites
- **No Site-Specific Rules**: Cannot customize detection per website
- **Single Email Config**: Same SMTP settings for all sites

## Implementation Plan

### Phase 1: Core Multi-Tenancy (2-3 weeks)

#### 1.1 Database Schema Changes

**Add Website Model** (`monitoring/models.py`):
```python
class Website(models.Model):
    name = models.CharField(max_length=200, help_text="Display name for the website")
    domain = models.CharField(max_length=255, unique=True, help_text="Primary domain (e.g., example.com)")
    subdomain = models.CharField(max_length=100, blank=True, help_text="Optional subdomain")
    elasticsearch_index_prefix = models.CharField(max_length=100, help_text="ES index prefix (e.g., logs-site1)")
    
    # Site-specific configuration
    email_config = models.JSONField(default=dict, help_text="SMTP settings for this site")
    alert_recipients = models.JSONField(default=list, help_text="Email recipients for alerts")
    timezone = models.CharField(max_length=50, default='UTC')
    
    # Status and metadata
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
    
    # Optional branding
    logo_url = models.URLField(blank=True)
    primary_color = models.CharField(max_length=7, default='#007bff', help_text="Hex color code")
    
    class Meta:
        ordering = ['name']
        
    def __str__(self):
        return f"{self.name} ({self.domain})"
    
    @property
    def full_domain(self):
        if self.subdomain:
            return f"{self.subdomain}.{self.domain}"
        return self.domain
```

**Update Existing Models**:
```python
# Add to ThreatAlert model
class ThreatAlert(models.Model):
    website = models.ForeignKey('Website', on_delete=models.CASCADE, related_name='alerts')
    # ... existing fields ...

# Add to Incident model  
class Incident(models.Model):
    website = models.ForeignKey('Website', on_delete=models.CASCADE, related_name='incidents')
    # ... existing fields ...

# Add to ThreatRule model
class ThreatRule(models.Model):
    website = models.ForeignKey('Website', on_delete=models.CASCADE, related_name='rules', null=True, blank=True)
    is_global = models.BooleanField(default=False, help_text="Apply to all websites")
    # ... existing fields ...

# Add to ThreatIntelligence model
class ThreatIntelligence(models.Model):
    websites = models.ManyToManyField('Website', blank=True, related_name='threat_intel')
    is_global = models.BooleanField(default=True, help_text="Apply to all websites")
    # ... existing fields ...
```

**User-Website Association**:
```python
class UserWebsiteAccess(models.Model):
    ROLE_CHOICES = [
        ('viewer', 'Viewer'),
        ('analyst', 'Security Analyst'), 
        ('admin', 'Site Admin'),
        ('super_admin', 'Super Admin'),
    ]
    
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    website = models.ForeignKey(Website, on_delete=models.CASCADE)
    role = models.CharField(max_length=20, choices=ROLE_CHOICES)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        unique_together = ['user', 'website']
```

#### 1.2 Database Migration Strategy

**Create Migration Files**:
```bash
python manage.py makemigrations monitoring --name add_website_model
python manage.py makemigrations monitoring --name add_website_foreign_keys
python manage.py makemigrations monitoring --name add_user_website_access
```

**Data Migration Script** (`monitoring/migrations/XXXX_populate_default_website.py`):
```python
from django.db import migrations

def create_default_website(apps, schema_editor):
    Website = apps.get_model('monitoring', 'Website')
    ThreatAlert = apps.get_model('monitoring', 'ThreatAlert')
    Incident = apps.get_model('monitoring', 'Incident')
    
    # Create default website for existing data
    default_site = Website.objects.create(
        name="Default Website",
        domain="localhost",
        elasticsearch_index_prefix="logs-default"
    )
    
    # Assign all existing alerts/incidents to default website
    ThreatAlert.objects.update(website=default_site)
    Incident.objects.update(website=default_site)

def reverse_migration(apps, schema_editor):
    Website = apps.get_model('monitoring', 'Website')
    Website.objects.all().delete()

class Migration(migrations.Migration):
    dependencies = [
        ('monitoring', 'XXXX_add_website_foreign_keys'),
    ]
    
    operations = [
        migrations.RunPython(create_default_website, reverse_migration),
    ]
```

#### 1.3 Views and Templates Updates

**Website Selection Middleware** (`monitoring/middleware.py`):
```python
class WebsiteSelectionMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated:
            # Get user's accessible websites
            accessible_websites = Website.objects.filter(
                userwebsiteaccess__user=request.user,
                userwebsiteaccess__is_active=True,
                is_active=True
            )
            
            # Set current website from session or default to first
            current_website_id = request.session.get('current_website_id')
            if current_website_id:
                current_website = accessible_websites.filter(id=current_website_id).first()
            else:
                current_website = accessible_websites.first()
            
            request.current_website = current_website
            request.accessible_websites = accessible_websites
        
        response = self.get_response(request)
        return response
```

**Update Base Template** (`templates/base.html`):
```html
<!-- Add website selector to navigation -->
<div class="website-selector">
    <select id="website-select" class="form-control">
        {% for website in request.accessible_websites %}
            <option value="{{ website.id }}" 
                    {% if website.id == request.current_website.id %}selected{% endif %}>
                {{ website.name }}
            </option>
        {% endfor %}
    </select>
</div>

<script>
document.getElementById('website-select').addEventListener('change', function() {
    fetch('/api/set-current-website/', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json',
            'X-CSRFToken': getCookie('csrftoken')
        },
        body: JSON.stringify({website_id: this.value})
    }).then(() => location.reload());
});
</script>
```

**Update Views** (`monitoring/views.py`):
```python
# Add website filtering to all views
class DashboardView(LoginRequiredMixin, TemplateView):
    template_name = 'monitoring/dashboard.html'
    
    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        website = self.request.current_website
        
        if website:
            context['recent_alerts'] = ThreatAlert.objects.filter(
                website=website
            ).order_by('-created_at')[:10]
            
            context['open_incidents'] = Incident.objects.filter(
                website=website,
                status__in=['open', 'in_progress']
            ).count()
        
        return context

# Add API endpoint for website switching
@require_http_methods(["POST"])
@login_required
def set_current_website(request):
    data = json.loads(request.body)
    website_id = data.get('website_id')
    
    # Verify user has access to this website
    if UserWebsiteAccess.objects.filter(
        user=request.user,
        website_id=website_id,
        is_active=True
    ).exists():
        request.session['current_website_id'] = website_id
        return JsonResponse({'status': 'success'})
    
    return JsonResponse({'status': 'error', 'message': 'Access denied'})
```

#### 1.4 Elasticsearch Multi-Tenancy

**Update Elasticsearch Client** (`monitoring/elasticsearch_client.py`):
```python
class ElasticsearchClient:
    def __init__(self, website=None):
        self.client = Elasticsearch([settings.ELASTICSEARCH_HOST])
        self.website = website
        
    def get_index_pattern(self):
        if self.website:
            return f"{self.website.elasticsearch_index_prefix}-*"
        return "logs-*"  # Fallback for global queries
    
    def fetch_logs(self, query_params=None, website=None):
        index_pattern = self.get_index_pattern()
        
        # Add website-specific filtering if needed
        if website:
            # Add domain/host filtering to query
            pass
            
        # ... rest of implementation
```

**Update Threat Detection** (`monitoring/alerts/threat_detection_rules.py`):
```python
class ThreatDetector:
    def __init__(self, website=None):
        self.website = website
        self.es_client = ElasticsearchClient(website)
    
    def analyze_logs(self):
        # Get website-specific or global rules
        if self.website:
            rules = ThreatRule.objects.filter(
                models.Q(website=self.website) | models.Q(is_global=True),
                enabled=True
            )
        else:
            rules = ThreatRule.objects.filter(enabled=True)
        
        # ... rest of implementation
```

### Phase 2: Advanced Multi-Tenant Features (3-4 weeks)

#### 2.1 Per-Site Configuration Management

**Website Settings Model**:
```python
class WebsiteSettings(models.Model):
    website = models.OneToOneField(Website, on_delete=models.CASCADE, related_name='settings')
    
    # Email configuration
    smtp_host = models.CharField(max_length=255, blank=True)
    smtp_port = models.IntegerField(default=587)
    smtp_use_tls = models.BooleanField(default=True)
    smtp_username = models.CharField(max_length=255, blank=True)
    smtp_password = models.CharField(max_length=255, blank=True)  # Encrypt this!
    
    # Alert thresholds
    brute_force_threshold = models.IntegerField(default=5)
    sql_injection_threshold = models.IntegerField(default=1)
    xss_threshold = models.IntegerField(default=1)
    
    # Response settings
    auto_block_enabled = models.BooleanField(default=True)
    block_duration_minutes = models.IntegerField(default=60)
    
    # Notification preferences
    email_alerts_enabled = models.BooleanField(default=True)
    slack_webhook_url = models.URLField(blank=True)
    
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)
```

#### 2.2 Enhanced User Management

**Role-Based Access Control**:
```python
# Custom permission classes
class WebsitePermissionMixin:
    def has_website_access(self, user, website, required_role='viewer'):
        role_hierarchy = {'viewer': 0, 'analyst': 1, 'admin': 2, 'super_admin': 3}
        
        try:
            access = UserWebsiteAccess.objects.get(
                user=user, 
                website=website, 
                is_active=True
            )
            user_role_level = role_hierarchy.get(access.role, 0)
            required_role_level = role_hierarchy.get(required_role, 0)
            
            return user_role_level >= required_role_level
        except UserWebsiteAccess.DoesNotExist:
            return False

# Custom decorators
def require_website_access(required_role='viewer'):
    def decorator(view_func):
        def wrapper(request, *args, **kwargs):
            if not hasattr(request, 'current_website') or not request.current_website:
                return HttpResponseForbidden("No website selected")
            
            mixin = WebsitePermissionMixin()
            if not mixin.has_website_access(request.user, request.current_website, required_role):
                return HttpResponseForbidden("Insufficient permissions")
            
            return view_func(request, *args, **kwargs)
        return wrapper
    return decorator
```

#### 2.3 Advanced Elasticsearch Strategy

**Index Management**:
```python
class ElasticsearchIndexManager:
    @staticmethod
    def create_website_indices(website):
        """Create Elasticsearch indices for a new website"""
        index_patterns = [
            f"logs-{website.elasticsearch_index_prefix}-access",
            f"logs-{website.elasticsearch_index_prefix}-error", 
            f"logs-{website.elasticsearch_index_prefix}-security"
        ]
        
        for index in index_patterns:
            # Create index with proper mapping
            pass
    
    @staticmethod
    def setup_index_templates():
        """Setup index templates for consistent mapping"""
        pass
```

### Phase 3: Optimization & Enterprise Features (2-3 weeks)

#### 3.1 Performance Optimizations

**Database Optimizations**:
```python
# Add database indices
class Meta:
    indexes = [
        models.Index(fields=['website', '-created_at']),
        models.Index(fields=['website', 'severity', 'status']),
        models.Index(fields=['website', 'source_ip']),
    ]
```

**Caching Strategy**:
```python
# Redis caching for website-specific data
from django.core.cache import cache

def get_website_stats(website_id):
    cache_key = f"website_stats_{website_id}"
    stats = cache.get(cache_key)
    
    if not stats:
        stats = calculate_website_stats(website_id)
        cache.set(cache_key, stats, 300)  # 5 minutes
    
    return stats
```

#### 3.2 Monitoring & Analytics

**Website-Specific Dashboards**:
```python
class WebsiteAnalytics:
    def __init__(self, website):
        self.website = website
    
    def get_threat_trends(self, days=30):
        """Get threat trends for this website"""
        pass
    
    def get_top_attackers(self, limit=10):
        """Get top attacking IPs for this website"""
        pass
    
    def get_vulnerability_summary(self):
        """Get OWASP Top 10 coverage for this website"""
        pass
```

## Implementation Checklist

### Phase 1: Core Multi-Tenancy
- [ ] Create Website model and migrations
- [ ] Update ThreatAlert, Incident, ThreatRule models
- [ ] Create UserWebsiteAccess model
- [ ] Implement website selection middleware
- [ ] Update all views with website filtering
- [ ] Modify Elasticsearch client for multi-tenancy
- [ ] Update threat detection engine
- [ ] Create website management admin interface
- [ ] Test data isolation between websites

### Phase 2: Advanced Features  
- [ ] Implement per-site email configuration
- [ ] Create website-specific settings model
- [ ] Add role-based access control
- [ ] Implement website-specific threat rules
- [ ] Create site branding/customization
- [ ] Add bulk website management tools
- [ ] Implement website-specific playbooks
- [ ] Create multi-tenant API endpoints

### Phase 3: Optimization
- [ ] Add database performance indices
- [ ] Implement Redis caching strategy
- [ ] Create website-specific analytics
- [ ] Add monitoring for multi-tenant performance
- [ ] Implement automated website provisioning
- [ ] Create website backup/restore functionality
- [ ] Add multi-tenant logging and audit trails
- [ ] Performance testing with multiple websites

## Configuration Examples

### Website Creation Script
```python
# management/commands/create_website.py
from django.core.management.base import BaseCommand
from monitoring.models import Website, WebsiteSettings

class Command(BaseCommand):
    def add_arguments(self, parser):
        parser.add_argument('name', type=str)
        parser.add_argument('domain', type=str)
        parser.add_argument('--admin-email', type=str)
    
    def handle(self, *args, **options):
        website = Website.objects.create(
            name=options['name'],
            domain=options['domain'],
            elasticsearch_index_prefix=f"logs-{options['domain'].replace('.', '-')}"
        )
        
        WebsiteSettings.objects.create(
            website=website,
            smtp_host='smtp.gmail.com',
            alert_recipients=[options.get('admin_email', 'admin@example.com')]
        )
        
        self.stdout.write(f"Created website: {website.name}")
```

### Environment Variables
```bash
# Add to .env file
MULTI_TENANT_MODE=True
DEFAULT_WEBSITE_DOMAIN=localhost
ELASTICSEARCH_MULTI_INDEX=True
```

## Testing Strategy

### Unit Tests
```python
class MultiTenantTestCase(TestCase):
    def setUp(self):
        self.website1 = Website.objects.create(name="Site 1", domain="site1.com")
        self.website2 = Website.objects.create(name="Site 2", domain="site2.com")
    
    def test_data_isolation(self):
        # Create alerts for different websites
        alert1 = ThreatAlert.objects.create(website=self.website1, ...)
        alert2 = ThreatAlert.objects.create(website=self.website2, ...)
        
        # Verify isolation
        site1_alerts = ThreatAlert.objects.filter(website=self.website1)
        self.assertEqual(site1_alerts.count(), 1)
        self.assertIn(alert1, site1_alerts)
        self.assertNotIn(alert2, site1_alerts)
```

## Migration Timeline

| Week | Tasks | Deliverables |
|------|-------|-------------|
| 1-2 | Database schema, basic models | Multi-tenant data structure |
| 3-4 | Views, templates, middleware | Website selection UI |
| 5-6 | Elasticsearch, threat detection | Site-specific monitoring |
| 7-8 | Advanced features, permissions | Role-based access |
| 9-10 | Performance, testing | Production-ready system |

## Rollback Plan

1. **Database Rollback**: Keep migration files for easy reversal
2. **Feature Flags**: Use Django settings to enable/disable multi-tenant features
3. **Data Backup**: Full backup before each major migration
4. **Gradual Rollout**: Test with single additional website first

## Security Considerations

- **Data Isolation**: Ensure complete separation between websites
- **Access Control**: Implement proper role-based permissions
- **Configuration Security**: Encrypt sensitive settings (SMTP passwords)
- **Audit Logging**: Track all cross-website access attempts
- **API Security**: Validate website access in all API endpoints

## Performance Impact

- **Database**: Additional JOINs and WHERE clauses (~10-15% overhead)
- **Elasticsearch**: Index separation improves query performance
- **Memory**: Website caching adds ~50MB per active website
- **Network**: Minimal impact with proper caching strategy

## Conclusion

This implementation guide provides a comprehensive roadmap for transforming your SIEM into a multi-website platform. The phased approach ensures minimal disruption while adding powerful multi-tenancy capabilities.

**Estimated Total Effort**: 8-10 weeks for full implementation
**Team Size**: 2-3 developers recommended
**Risk Level**: Medium (well-defined requirements, proven patterns)

The resulting system will support unlimited websites with complete data isolation, per-site configuration, and scalable architecture suitable for enterprise deployments.
