from django.urls import path
from . import views
from django.contrib.auth import views as auth_views
from .views import alerts_view

app_name = 'monitoring'

urlpatterns = [
    # Existing URLs
    path('', views.dashboard, name='dashboard'),
    path('login/', views.login_view, name='login'),
    path('logout/', views.logout_view, name='logout'),
    # Use the AlertsDashboardView which renders monitoring/alerts.html with data
    path('alerts/', views.AlertsDashboardView.as_view(), name='alerts'),
    path('logs/', views.logs, name='logs'),
    path('settings/', views.settings, name='settings'),
    path('settings/users/create/', views.create_user, name='create_user'),
    path('settings/users/<int:user_id>/edit/', views.edit_user, name='edit_user'),
    path('settings/users/<int:user_id>/delete/', views.delete_user, name='delete_user'),
    
    # API endpoints
    path('api/logs/', views.get_logs, name='get_logs'),
    path('api/logs/export/', views.export_logs, name='export_logs'),
    path('api/dashboard/export/', views.export_dashboard, name='export_dashboard'),
    path('api/threats/', views.get_threats, name='get_threats'),
    path('api/stats/', views.get_stats, name='get_stats'),
    path('api/threats/analyze/', views.ThreatAnalysisView.as_view(), name='threat_analysis'),
    path('api/threats/alerts/', views.ThreatAlertsView.as_view(), name='threat_alerts'),
    # APIs used by alerts.html
    path('api/alerts/<int:alert_id>/timeline/', views.AlertTimelineAPIView.as_view(), name='alert_timeline_api'),
    path('api/alerts/<int:alert_id>/update-status/', views.update_alert_status, name='update_alert_status'),
    
    # Incident Response URLs
    path('incidents/', views.alerts_view, name='alerts_view'),
    path('incidents/<int:incident_id>/', views.incident_detail, name='incident_detail'),
    path('incidents/<int:incident_id>/status/', views.update_incident_status, name='update_incident_status'),
    path('incidents/<int:incident_id>/response/', views.manual_response, name='manual_response'),
    path('blocked-ips/', views.blocked_ips_view, name='blocked_ips'),
    path('blocked-ips/<int:ip_id>/unblock/', views.unblock_ip, name='unblock_ip'),
    path('api/incidents/create/', views.create_incident_api, name='create_incident_api'),
    
    # Investigation URLs
    path('investigation/', views.investigation_dashboard, name='investigation_dashboard'),
    path('incidents/<int:incident_id>/timeline/', views.incident_timeline, name='incident_timeline'),
    path('incidents/<int:incident_id>/case/', views.case_management, name='case_management'),
    path('incidents/<int:incident_id>/forensics/', views.forensic_collection, name='forensic_collection'),
    path('incidents/<int:incident_id>/playbook/', views.playbook_execution, name='playbook_execution'),
    path('incidents/<int:incident_id>/intelligence/', views.threat_intelligence_enrichment, name='threat_intelligence'),
    
    # Investigation API endpoints
    path('api/incidents/<int:incident_id>/timeline/', views.api_timeline_data, name='api_timeline_data'),
    path('api/incidents/<int:incident_id>/evidence/', views.api_forensic_evidence, name='api_forensic_evidence'),
    path('api/incidents/<int:incident_id>/intel/', views.api_intel_enrichment, name='api_intel_enrichment'),
    
    # Report generation endpoints
    # path('reports/', views.reports_dashboard, name='reports_dashboard'),
    # path('reports/generate/', views.generate_alert_report, name='generate_alert_report'),
    # path('reports/stats/', views.alert_report_stats, name='alert_report_stats'),
]


