from django.shortcuts import render, get_object_or_404, redirect
from django.http import JsonResponse, HttpResponseForbidden
from django.views.decorators.csrf import csrf_exempt
from django.utils import timezone
from datetime import datetime, timedelta
from elasticsearch import Elasticsearch
from .elasticsearch_client import ElasticsearchClient
from .models import ThreatAlert, UserProfile, UserRole, ThreatRule, Incident, IncidentResponse, BlockedIP
from .permissions import role_required, is_admin, is_analyst_or_higher
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.contrib import messages
from django.http import JsonResponse, HttpResponseRedirect
from django.urls import reverse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_http_methods
from django.utils.decorators import method_decorator
from django.views.generic import TemplateView
from django.views import View
from django.core.paginator import Paginator
from django.db.models import Count, Q
from django.utils import timezone
from datetime import datetime, timedelta
import json
import logging

from .alerts.threat_detection_rules import ThreatDetector
from .incident_response import IncidentResponseEngine
from .investigation import TimelineAnalyzer, CaseManager, ForensicCollector, ThreatIntelligenceAnalyzer
from .playbook_engine import PlaybookEngine
from .forms import LoginForm, UserCreateForm, UserUpdateForm

# Initialise Elasticsearch client (adjust host/port if needed)
es = Elasticsearch("http://localhost:9200")  #WHY DO I NEED TO INITIALISE IT IN VIEWS


def get_logs_with_fallback(hours=24, size=50, query=""):
    """
    Get logs from Elasticsearch (primary source only)
    Returns: (logs, source, error_message)
    """
    from .models import LogEntry
    from datetime import timedelta

    # Try Elasticsearch first to check availability
    try:
        es_client = ElasticsearchClient()
        es_logs = es_client.get_recent_logs(hours, size)

        # Format Elasticsearch logs for "readability"
        formatted_logs = []
        for log in es_logs:
            source = log.get('_source', {})
            formatted_logs.append({
                'timestamp': source.get('@timestamp'),
                'message': source.get('event', {}).get('original', source.get('message', '')),
                'host': source.get('host', {}).get('name', 'unknown'),
                'source_ip': source.get('source', {}).get('ip', source.get('client', {}).get('ip', 'unknown')),
                'log_level': source.get('log', {}).get('level', 'info'),
                'user_agent': source.get('user_agent', {}).get('original', ''),
                'endpoint': source.get('url', {}).get('path', ''),
                'raw': json.dumps(source, indent=2),
                'data_source': 'elasticsearch'
            })

        return formatted_logs, 'elasticsearch', None

    except Exception as e:
        # Elasticsearch failed, return empty results
        return [], 'elasticsearch', f"Elasticsearch unavailable: {str(e)}"


@login_required(login_url='monitoring:login')
def dashboard(request):
    """Main dashboard view"""
    return render(request, 'monitoring/dashboard.html')




# ----------------------LOGS VIEWS BELOW THIS LINE--------------------------------
@login_required(login_url='monitoring:login')
def get_logs(request):
    """API endpoint to fetch logs with fallback mechanism"""
    hours = int(request.GET.get('hours', 24))
    size = int(request.GET.get('size', 50))

    # Use fallback mechanism
    logs, source, error_message = get_logs_with_fallback(hours, size)

    # Add source information to response
    response_data = {
        'logs': logs,
        'source': source,
        'total_count': len(logs)
    }

    # Add error message if there was a fallback
    if error_message:
        response_data['warning'] = error_message
        response_data['fallback_used'] = True

    return JsonResponse(response_data)

# ----------------------LOGS VIEWS ABOVE THIS LINE--------------------------------




# ----------------------THREATS VIEWS BELOW THIS LINE--------------------------------
@login_required(login_url='monitoring:login')
def get_threats(request):
    """API endpoint to get threat alerts from database"""
    try:
        hours = int(request.GET.get('hours', 24))
        since = timezone.now() - timedelta(hours=hours)

        # Get threat alerts from database
        alerts = ThreatAlert.objects.filter(
            created_at__gte=since
        ).select_related('rule').order_by('-created_at')

        # Format alerts for frontend
        threats_data = []
        for alert in alerts:
            threats_data.append({
                'id': alert.id,
                'title': alert.title,
                'description': alert.description,
                'severity': alert.severity,
                'source_ip': alert.source_ip,
                'target_ip': alert.target_ip,
                'affected_user': alert.affected_user,
                'target_endpoint': alert.target_endpoint,
                'event_count': alert.event_count,
                'status': alert.status,
                'first_seen': alert.first_seen.isoformat(),
                'last_seen': alert.last_seen.isoformat(),
                'created_at': alert.created_at.isoformat(),
                'rule_name': alert.rule.name if alert.rule else 'Unknown',
                'assigned_to': alert.assigned_to.username if alert.assigned_to else None,
            })

        return JsonResponse({'threats': threats_data})
    except Exception as e:
        logger.error(f"Error fetching threat alerts: {str(e)}")
        return JsonResponse({'threats': [], 'error': str(e)})

# ----------------------THREATS VIEWS ABOVE THIS LINE--------------------------------
        """timestamp__gte=timezone.now() - timedelta(hours=hours)"""
    
    db_threats = list(ThreatAlert.objects.filter( # type: ignore
        created_at__gte=timezone.now() - timedelta(hours=hours)
    ).values())
    
    # Combine and format threats
    all_threats = []
    
    # Format ES threats
    for threat in es_threats:
        all_threats.append({
            'id': f"es_{hash(str(threat))}",
            'title': f"{threat['type']} Detected",
            'description': threat['details'],
            'severity': threat['severity'],
            'source_ip': threat['source_ip'],
            'timestamp': threat['timestamp'],
            'is_resolved': False,
            'source': 'elasticsearch'
        })
    
    # Format DB threats
    for threat in db_threats:
        threat['source'] = 'database'
        # Add a 'timestamp' key for sorting and frontend compatibility
        threat['timestamp'] = threat.get('created_at') or threat.get('first_seen')
        all_threats.append(threat)
    
    # Sort by timestamp (newest first)
    all_threats.sort(key=lambda x: x['timestamp'], reverse=True)
    
    return JsonResponse({'threats': all_threats})




# ----------------------ALERTS VIEWS BELOW THIS LINE--------------------------------
@login_required
def alerts(request):
    """Alerts view"""
    return render(request, 'monitoring/alerts.html')

# ----------------------ALERTS VIEWS ABOVE THIS LINE--------------------------------




# ----------------------LOGS VIEWS BELOW THIS LINE--------------------------------
@login_required(login_url='monitoring:login')
def logs(request):
    # Get the search query from the user input (search bar)
    query = request.GET.get('query', '')

    # Use fallback mechanism (search functionality limited for database fallback)
    hours = 24  # Default time range
    size = 100   # Limit to 100 logs per page

    formatted_logs, source, error_message = get_logs_with_fallback(hours, size, query)

    # Debug: print first log structure to console
    if formatted_logs:
        print("DEBUG: First formatted log:", json.dumps(formatted_logs[0], indent=2))

    # Pass formatted logs and source information to the template
    context = {
        'logs': formatted_logs,
        'query': query,
        'data_source': source,
        'error_message': error_message
    }

    return render(request, 'monitoring/logs.html', context)

# ----------------------LOGS VIEWS ABOVE THIS LINE--------------------------------




# ----------------------EXPORT LOGS VIEWS BELOW THIS LINE--------------------------------

# 2. VIEW: Export Logs to CSV
# -------------------------------
import csv
import io
from django.http import HttpResponse
from urllib.parse import quote

@login_required(login_url='monitoring:login')
def export_logs(request):
    """Export logs to CSV format"""
    try:
        # Get parameters from request
        hours = int(request.GET.get('hours', 24))
        size = int(request.GET.get('size', 1000))  # Allow larger export size
        query = request.GET.get('query', '')

        # Get logs using the same function as the regular logs endpoint
        logs, source, error_message = get_logs_with_fallback(hours, size, query)

        # Create CSV response
        filename = f"logs_export_{timezone.now().strftime('%Y%m%d_%H%M%S')}.csv"
        response = HttpResponse(content_type='text/csv')
        response['Content-Disposition'] = f'attachment; filename="{quote(filename)}"'

        # Create CSV writer
        writer = csv.writer(response)

        # Write CSV headers
        headers = [
            'Timestamp',
            'Message',
            'Host',
            'Source IP',
            'Log Level',
            'User Agent',
            'Endpoint',
            'Data Source'
        ]
        writer.writerow(headers)

        # Write log data
        for log in logs:
            # Format timestamp
            timestamp_str = log['timestamp'].strftime('%Y-%m-%d %H:%M:%S') if hasattr(log['timestamp'], 'strftime') else str(log['timestamp'])

            # Clean message for CSV (remove newlines, extra spaces)
            message = log['message'].replace('\n', ' ').replace('\r', '').strip()
            if len(message) > 500:  # Truncate very long messages
                message = message[:500] + '...'

            # Clean user agent
            user_agent = log.get('user_agent', '').replace('\n', ' ').replace('\r', '').strip() if log.get('user_agent') else ''

            writer.writerow([
                timestamp_str,
                message,
                log.get('host', ''),
                log.get('source_ip', ''),
                log.get('log_level', ''),
                user_agent,
                log.get('endpoint', ''),
                log.get('data_source', 'elasticsearch')
            ])

        return response

    except Exception as e:
        # Return error response
        response = HttpResponse(f"Error generating CSV export: {str(e)}", content_type='text/plain')
        response.status_code = 500
        return response


# ----------------------EXPORT LOGS VIEWS ABOVE THIS LINE--------------------------------


@login_required(login_url='monitoring:login')
def export_dashboard(request):
    """Export dashboard data to CSV format"""
    try:
        # Get parameters from request
        hours = int(request.GET.get('hours', 24))

        # Get statistics data
        es_client = ElasticsearchClient()
        stats = es_client.get_log_statistics(hours)

        # Get threat alerts from database
        since = timezone.now() - timedelta(hours=hours)
        threat_alerts = ThreatAlert.objects.filter(
            created_at__gte=since
        ).select_related('rule', 'assigned_to').order_by('-created_at')[:100]

        # Get recent logs
        logs, source, error_message = get_logs_with_fallback(hours, 100, '')

        # Create CSV response
        filename = f"dashboard_export_{timezone.now().strftime('%Y%m%d_%H%M%S')}.csv"
        response = HttpResponse(content_type='text/csv')
        response['Content-Disposition'] = f'attachment; filename="{quote(filename)}"'

        writer = csv.writer(response)

        # Write Dashboard Statistics
        writer.writerow(['=== DASHBOARD STATISTICS ==='])
        writer.writerow(['Metric', 'Value'])
        writer.writerow(['Total Logs', stats.get('total_logs', 0)])
        writer.writerow(['Error Logs', stats.get('error_logs', 0)])
        writer.writerow(['Success Rate', f"{stats.get('success_rate', 0)}%"])
        writer.writerow(['Threat Count', len(threat_alerts)])
        writer.writerow([])

        # Write Hourly Distribution Chart Data
        writer.writerow(['=== HOURLY LOG DISTRIBUTION ==='])
        writer.writerow(['Timestamp', 'Log Count'])
        for hour_data in stats.get('hourly_distribution', []):
            writer.writerow([
                hour_data.get('timestamp', ''),
                hour_data.get('count', 0)
            ])
        writer.writerow([])

        # Write Event Distribution Chart Data (calculated from stats)
        writer.writerow(['=== EVENT DISTRIBUTION ==='])
        writer.writerow(['Event Type', 'Count'])
        success_count = stats.get('total_logs', 0) - stats.get('error_logs', 0)
        writer.writerow(['Success', success_count])
        writer.writerow(['Errors', stats.get('error_logs', 0)])
        writer.writerow(['Threats', len(threat_alerts)])
        writer.writerow([])

        # Write Recent Threat Alerts
        writer.writerow(['=== RECENT THREAT ALERTS ==='])
        writer.writerow(['Title', 'Severity', 'Status', 'Source IP', 'Target Endpoint', 'Event Count', 'Created At', 'Rule Name'])
        for alert in threat_alerts:
            writer.writerow([
                alert.title,
                alert.severity,
                alert.status,
                alert.source_ip or '',
                alert.target_endpoint or '',
                alert.event_count,
                alert.created_at.strftime('%Y-%m-%d %H:%M:%S'),
                alert.rule.name if alert.rule else 'Unknown'
            ])
        writer.writerow([])

        # Write Recent Logs
        writer.writerow(['=== RECENT LOGS ==='])
        writer.writerow(['Timestamp', 'Message', 'Host', 'Source IP', 'Log Level', 'User Agent', 'Endpoint'])
        for log in logs[:50]:  # Limit to first 50 logs
            timestamp_str = log['timestamp'].strftime('%Y-%m-%d %H:%M:%S') if hasattr(log['timestamp'], 'strftime') else str(log['timestamp'])
            message = log['message'].replace('\n', ' ').replace('\r', '').strip()
            if len(message) > 200:  # Truncate very long messages
                message = message[:200] + '...'

            writer.writerow([
                timestamp_str,
                message,
                log.get('host', ''),
                log.get('source_ip', ''),
                log.get('log_level', ''),
                log.get('user_agent', '').replace('\n', ' ').replace('\r', '').strip()[:100] if log.get('user_agent') else '',
                log.get('endpoint', '')
            ])

        return response

    except Exception as e:
        # Return error response
        response = HttpResponse(f"Error generating dashboard CSV export: {str(e)}", content_type='text/plain')
        response.status_code = 500
        return response


def get_stats(request):
    """API endpoint to fetch dashboard statistics"""
    from django.utils import timezone
    from datetime import timedelta
    from .models import ThreatAlert

    es_client = ElasticsearchClient()
    hours = int(request.GET.get('hours', 24))

    stats = es_client.get_log_statistics(hours)

    # Add real threat count from database
    since = timezone.now() - timedelta(hours=hours)
    threat_count = ThreatAlert.objects.filter(
        created_at__gte=since
    ).count()
    stats['threat_count'] = threat_count

    return JsonResponse(stats)


""" Login and Logout Views are Here """
def login_view(request):
    if request.method == 'POST':
        form = LoginForm(request.POST)
        if form.is_valid():
            user = authenticate(
                request,
                username=form.cleaned_data['username'],
                password=form.cleaned_data['password']
            )
            if user is not None:
                login(request, user)
                return redirect('monitoring:dashboard')
            else:
                form.add_error(None, 'Invalid username or password')
    else:
        form = LoginForm()
    return render(request, 'monitoring/login.html', {'form': form})


@require_http_methods(["GET", "POST"])
@login_required
def logout_view(request):
    if request.method == 'POST':
        logout(request)
        return redirect('monitoring:login')
    return render(request, 'monitoring/logout.html')



# ----------------------SETTINGS VIEWS BELOW THIS LINE--------------------------------

@role_required(UserRole.ADMIN)
def settings(request):
    users = User.objects.all().select_related('profile').order_by('username')
    create_form = UserCreateForm()
    
    # Check if current user has a profile
    try:
        current_user_profile = request.user.profile
        can_manage_users = current_user_profile.role == UserRole.ADMIN
    except UserProfile.DoesNotExist:
        # User has no profile yet - show message to set up role
        current_user_profile = None
        can_manage_users = False
    
    context = {
        'users': users, 
        'create_form': create_form,
        'current_user_profile': current_user_profile,
        'can_manage_users': can_manage_users
    }
    return render(request, 'monitoring/settings.html', context)


@require_http_methods(["POST"])
@role_required(UserRole.ADMIN)
def create_user(request):
    form = UserCreateForm(request.POST)
    if form.is_valid():
        form.save()
        return redirect('monitoring:settings')
    users = User.objects.all().select_related('profile').order_by('username')
    return render(request, 'monitoring/settings.html', {'users': users, 'create_form': form})


@role_required(UserRole.ADMIN)
def edit_user(request, user_id):
    target_user = get_object_or_404(User, id=user_id)
    if request.method == 'POST':
        form = UserUpdateForm(request.POST, instance=target_user)
        if form.is_valid():
            form.save()
            return redirect('monitoring:settings')
    else:
        form = UserUpdateForm(instance=target_user)
    return render(request, 'monitoring/edit_user.html', {'form': form, 'target_user': target_user})


@require_http_methods(["POST"])
@role_required(UserRole.ADMIN)
def delete_user(request, user_id):
    target_user = get_object_or_404(User, id=user_id)
    # Prevent deleting yourself
    if target_user.id == request.user.id:
        return HttpResponseForbidden('Cannot delete your own account.')
    target_user.delete()
    return redirect('monitoring:settings')

# ----------------------SETTINGS VIEWS ABOVE THIS LINE--------------------------------



@method_decorator(csrf_exempt, name='dispatch')
class ThreatAnalysisView(View):
    def post(self, request):
        """
        Endpoint to submit events for threat analysis
        POST /api/threats/analyze/
        Body: {"events": [...]}
        """
        try:
            data = json.loads(request.body)
            events = data.get('events', [])
            
            if not events:
                return JsonResponse({'error': 'No events provided'}, status=400)
            
            detector = EnhancedThreatDetector()
            threats = detector.analyze_events(events)
            
            return JsonResponse({
                'status': 'success',
                'threats_detected': len(threats),
                'events_analyzed': len(events)
            })
            
        except Exception as e:
            return JsonResponse({'error': str(e)}, status=500)


class ThreatAlertsView(View):
    def get(self, request):
        """
        Get threat alerts with filtering and pagination
        GET /api/threats/alerts/
        """
        try:
            # Filtering
            severity = request.GET.get('severity')
            status = request.GET.get('status')
            
            alerts = ThreatAlert.objects.all() # type: ignore
            
            if severity:
                alerts = alerts.filter(severity=severity)
            if status:
                alerts = alerts.filter(status=status)
            
            # Pagination
            paginator = Paginator(alerts, 20)
            page = request.GET.get('page', 1)
            alerts_page = paginator.get_page(page)
            
            alerts_data = []
            for alert in alerts_page:
                alerts_data.append({
                    'id': alert.id,
                    'title': alert.title,
                    'severity': alert.severity,
                    'status': alert.status,
                    'source_ip': alert.source_ip,
                    'event_count': alert.event_count,
                    'created_at': alert.created_at.isoformat(),
                })
            
            return JsonResponse({
                'alerts': alerts_data,
                'total_count': paginator.count,
                'page_count': paginator.num_pages,
                'current_page': alerts_page.number
            })
            
        except Exception as e:
            return JsonResponse({'error': str(e)}, status=500)




# Create your views here.

# Incident Response Views (from siem_incident_response.py)
from .models import Incident, IncidentResponse, BlockedIP, AlertTimelineEvent, LogEntry
from .incident_response import IncidentResponseEngine
from django.shortcuts import render, get_object_or_404, redirect
from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.views.decorators.http import require_http_methods
from django.contrib import messages
from django.core.paginator import Paginator

@login_required(login_url='monitoring:login')
def alerts_view(request):
    """Unified alerts and incident response dashboard"""
    incidents = Incident.objects.select_related('assigned_to').order_by('-created_at')
    blocked_ips = BlockedIP.objects.select_related('incident').order_by('-blocked_at')

    # Optionally, get a selected incident for detail view (via ?incident_id=...)
    selected_incident = None
    incident_responses = []
    incident_id = request.GET.get('incident_id')
    if incident_id:
        try:
            selected_incident = Incident.objects.get(id=incident_id)
            incident_responses = selected_incident.responses.all().order_by('-created_at')
        except Incident.DoesNotExist:
            selected_incident = None
            incident_responses = []

    context = {
        'incidents': incidents,
        'blocked_ips': blocked_ips,
        'selected_incident': selected_incident,
        'incident_responses': incident_responses,
        'status_choices': Incident.status.field.choices,
        'severity_choices': Incident.severity.field.choices,
    }
    return render(request, 'monitoring/alerts.html', context)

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

@role_required(UserRole.ANALYST)
@require_http_methods(["POST"])
def update_incident_status(request, incident_id):
    incident = get_object_or_404(Incident, id=incident_id)
    new_status = request.POST.get('status')
    if new_status in dict(Incident.status.field.choices):
        incident.status = new_status
        incident.assigned_to = request.user
        incident.save()
        IncidentResponse.objects.create(
            incident=incident,
            action_taken="STATUS_UPDATE",
            description=f"Status updated to {incident.get_status_display()}",
            performed_by=request.user
        )
        if request.headers.get('x-requested-with') == 'XMLHttpRequest':
            return JsonResponse({'success': True, 'new_status': incident.get_status_display()})
        messages.success(request, f"Incident status updated to {incident.get_status_display()}")
    if request.headers.get('x-requested-with') == 'XMLHttpRequest':
        return JsonResponse({'success': False, 'error': 'Invalid status'}, status=400)
    return redirect('alerts_view')

@role_required(UserRole.ANALYST)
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
    
    return redirect('alerts_view')

@role_required(UserRole.ANALYST)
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

@role_required(UserRole.ANALYST)
@require_http_methods(["POST"])
def unblock_ip(request, ip_id):
    """Manually unblock an IP address"""
    blocked_ip = get_object_or_404(BlockedIP, id=ip_id)
    blocked_ip.blocked_until = timezone.now()
    blocked_ip.save()
    
    messages.success(request, f"IP {blocked_ip.ip_address} has been unblocked")
    return redirect('alerts_view')

# API endpoint for creating incidents from alerts
@role_required(UserRole.ANALYST)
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

# ----------------------INVESTIGATION VIEWS BELOW THIS LINE--------------------------------
from .investigation import TimelineAnalyzer, CaseManager, ForensicCollector
from .playbook_engine import PlaybookEngine
from .threat_intelligence_enrichment import ThreatIntelligenceEnricher

@login_required(login_url='monitoring:login')
def investigation_dashboard(request):
    """Main investigation dashboard"""
    # Get recent incidents for investigation
    recent_incidents = Incident.objects.filter(
        status__in=['open', 'in_progress']
    ).order_by('-created_at')[:10]
    
    # Get investigation statistics
    stats = {
        'total_open_cases': Incident.objects.filter(status='open').count(),
        'cases_in_progress': Incident.objects.filter(status='in_progress').count(),
        'cases_resolved_today': Incident.objects.filter(
            status='resolved',
            updated_at__date=timezone.now().date()
        ).count(),
        'average_resolution_time': 24  # Placeholder - would calculate actual average
    }
    
    context = {
        'recent_incidents': recent_incidents,
        'stats': stats
    }
    
    return render(request, 'monitoring/investigation_dashboard.html', context)

@login_required(login_url='monitoring:login')
def incident_timeline(request, incident_id):
    """View timeline analysis for an incident"""
    timeline_analyzer = TimelineAnalyzer()
    timeline_data = timeline_analyzer.build_incident_timeline(incident_id)
    
    if request.headers.get('x-requested-with') == 'XMLHttpRequest':
        return JsonResponse(timeline_data)
    
    # Get incident details
    incident = get_object_or_404(Incident, id=incident_id)
    
    context = {
        'incident': incident,
        'timeline_data': timeline_data
    }
    
    return render(request, 'monitoring/incident_timeline.html', context)

@login_required(login_url='monitoring:login')
def case_management(request, incident_id):
    """Case management interface"""
    case_manager = CaseManager()
    
    if request.method == 'POST':
        action = request.POST.get('action')
        
        if action == 'create_case':
            case_title = request.POST.get('case_title')
            assigned_analyst = request.user.username
            case_data = case_manager.create_case(incident_id, assigned_analyst, case_title)
            
            if request.headers.get('x-requested-with') == 'XMLHttpRequest':
                return JsonResponse({'success': True, 'case_data': case_data})
            messages.success(request, 'Investigation case created successfully')
            
        elif action == 'add_note':
            note = request.POST.get('note')
            analyst = request.user.username
            success = case_manager.add_case_note(incident_id, note, analyst)
            
            if request.headers.get('x-requested-with') == 'XMLHttpRequest':
                return JsonResponse({'success': success})
            if success:
                messages.success(request, 'Note added successfully')
    
    # Get case details
    case_data = case_manager.get_case_details(incident_id)
    incident = get_object_or_404(Incident, id=incident_id)
    
    context = {
        'incident': incident,
        'case_data': case_data
    }
    
    return render(request, 'monitoring/case_management.html', context)

@login_required(login_url='monitoring:login')
def forensic_collection(request, incident_id):
    """Forensic data collection interface"""
    forensic_collector = ForensicCollector()
    incident = get_object_or_404(Incident, id=incident_id)
    
    if request.method == 'POST':
        collection_type = request.POST.get('collection_type')
        
        if collection_type == 'network':
            evidence = forensic_collector.collect_network_evidence(
                incident.source_ip, 
                int(request.POST.get('hours', 24))
            )
        elif collection_type == 'user_activity':
            user = request.POST.get('user', incident.assigned_to.username if incident.assigned_to else '')
            evidence = forensic_collector.collect_user_activity_evidence(
                user, 
                int(request.POST.get('hours', 24))
            )
        else:
            evidence = {}
        
        if request.headers.get('x-requested-with') == 'XMLHttpRequest':
            return JsonResponse({'success': True, 'evidence': evidence})
        messages.success(request, f'{collection_type.title()} evidence collected successfully')
    
    context = {
        'incident': incident
    }
    
    return render(request, 'monitoring/forensic_collection.html', context)

@login_required(login_url='monitoring:login')
def playbook_execution(request, incident_id):
    """Execute playbooks for incident response"""
    playbook_engine = PlaybookEngine()
    incident = get_object_or_404(Incident, id=incident_id)
    
    if request.method == 'POST':
        playbook_name = request.POST.get('playbook_name')
        
        if playbook_name:
            result = playbook_engine.execute_playbook(incident_id, playbook_name)
            
            if request.headers.get('x-requested-with') == 'XMLHttpRequest':
                return JsonResponse(result)
            
            if 'error' not in result:
                messages.success(request, f'Playbook {playbook_name} executed successfully')
            else:
                messages.error(request, f'Playbook execution failed: {result["error"]}')
    
    # Get available playbooks
    available_playbooks = playbook_engine.get_available_playbooks()
    
    context = {
        'incident': incident,
        'available_playbooks': available_playbooks
    }
    
    return render(request, 'monitoring/playbook_execution.html', context)

@login_required(login_url='monitoring:login')
def threat_intelligence_enrichment(request, incident_id):
    """Threat intelligence enrichment interface"""
    intel_enricher = ThreatIntelligenceEnricher()
    
    if request.method == 'POST':
        enrichment_data = intel_enricher.enrich_incident(incident_id)
        
        if request.headers.get('x-requested-with') == 'XMLHttpRequest':
            return JsonResponse(enrichment_data)
        
        if 'error' not in enrichment_data:
            messages.success(request, 'Threat intelligence enrichment completed')
        else:
            messages.error(request, f'Enrichment failed: {enrichment_data["error"]}')
    
    # Get cached enrichment data
    cache_key = f"intel_enrichment_{incident_id}"
    enrichment_data = cache.get(cache_key, {})
    
    incident = get_object_or_404(Incident, id=incident_id)
    
    context = {
        'incident': incident,
        'enrichment_data': enrichment_data
    }
    
    return render(request, 'monitoring/threat_intelligence.html', context)

# API endpoints for investigation features
@login_required(login_url='monitoring:login')
def api_timeline_data(request, incident_id):
    """API endpoint for timeline data"""
    timeline_analyzer = TimelineAnalyzer()
    timeline_data = timeline_analyzer.build_incident_timeline(incident_id)
    return JsonResponse(timeline_data)

@login_required(login_url='monitoring:login')
def api_forensic_evidence(request, incident_id):
    """API endpoint for forensic evidence collection"""
    forensic_collector = ForensicCollector()
    incident = get_object_or_404(Incident, id=incident_id)
    
    evidence_type = request.GET.get('type', 'network')
    hours = int(request.GET.get('hours', 24))
    
    if evidence_type == 'network':
        evidence = forensic_collector.collect_network_evidence(incident.source_ip, hours)
    elif evidence_type == 'user_activity':
        user = request.GET.get('user', '')
        evidence = forensic_collector.collect_user_activity_evidence(user, hours)
    else:
        evidence = {}
    
    return JsonResponse(evidence)

@login_required(login_url='monitoring:login')
def api_intel_enrichment(request, incident_id):
    """API endpoint for threat intelligence enrichment"""
    intel_enricher = ThreatIntelligenceEnricher()
    enrichment_data = intel_enricher.enrich_incident(incident_id)
    return JsonResponse(enrichment_data)

# ----------------------INVESTIGATION VIEWS ABOVE THIS LINE--------------------------------


logger = logging.getLogger(__name__)

@method_decorator(login_required(login_url='monitoring:login'), name='dispatch')
class AlertsDashboardView(View):
    """Main alerts dashboard view"""
    
    def get(self, request):
        # Get filter parameters
        severity_filter = request.GET.get('severity')
        status_filter = request.GET.get('status')
        time_range = request.GET.get('time_range', '24h')
        
        # Calculate time range
        time_ranges = {
            '1h': timedelta(hours=1),
            '6h': timedelta(hours=6),
            '24h': timedelta(hours=24),
            '7d': timedelta(days=7),
            '30d': timedelta(days=30),
        }
        
        since = timezone.now() - time_ranges.get(time_range, timedelta(hours=24))
        
        # Build query
        alerts_query = ThreatAlert.objects.filter(created_at__gte=since)
        
        if severity_filter:
            alerts_query = alerts_query.filter(severity=severity_filter)
        if status_filter:
            alerts_query = alerts_query.filter(status=status_filter)
        
        alerts = alerts_query.select_related('rule', 'assigned_to').prefetch_related('timeline_events')
        
        # Get statistics
        stats = self._get_alert_statistics(since)
        
        # Get selected alert if provided
        selected_alert_id = request.GET.get('alert_id')
        selected_alert = None
        if selected_alert_id:
            try:
                selected_alert = alerts.get(id=selected_alert_id)
            except ThreatAlert.DoesNotExist:
                pass
        
        context = {
            'alerts': alerts,
            'selected_alert': selected_alert,
            'stats': stats,
            'severity_choices': ThreatAlert.SEVERITY_CHOICES,
            'status_choices': ThreatAlert.STATUS_CHOICES,
            'time_range': time_range,
        }
        
        return render(request, 'monitoring/alerts.html', context)
    
    def _get_alert_statistics(self, since):
        """Get alert statistics for the dashboard"""
        base_query = ThreatAlert.objects.filter(created_at__gte=since)
        
        return {
            'total': base_query.count(),
            'critical': base_query.filter(severity='critical').count(),
            'high': base_query.filter(severity='high').count(),
            'medium': base_query.filter(severity='medium').count(),
            'low': base_query.filter(severity='low').count(),
            'info': base_query.filter(severity='info').count(),
            'active': base_query.filter(status__in=['open', 'investigating']).count(),
            'resolved': base_query.filter(status='resolved').count(),
        }

class AlertsAPIView(View):
    """API endpoint for alerts data"""
    
    def get(self, request):
        # Get pagination parameters
        page = int(request.GET.get('page', 1))
        page_size = int(request.GET.get('page_size', 20))
        
        # Get filter parameters
        severity_filter = request.GET.get('severity')
        status_filter = request.GET.get('status')
        time_range = request.GET.get('time_range', '24h')
        
        # Build query (same as dashboard view)
        time_ranges = {
            '1h': timedelta(hours=1),
            '6h': timedelta(hours=6),
            '24h': timedelta(hours=24),
            '7d': timedelta(days=7),
            '30d': timedelta(days=30),
        }
        
        since = timezone.now() - time_ranges.get(time_range, timedelta(hours=24))
        alerts_query = ThreatAlert.objects.filter(created_at__gte=since)
        
        if severity_filter:
            alerts_query = alerts_query.filter(severity=severity_filter)
        if status_filter:
            alerts_query = alerts_query.filter(status=status_filter)
        
        # Paginate
        paginator = Paginator(alerts_query, page_size)
        page_obj = paginator.get_page(page)
        
        # Serialize alerts
        alerts_data = []
        for alert in page_obj:
            alerts_data.append({
                'id': alert.id,
                'title': alert.title,
                'description': alert.description,
                'severity': alert.severity,
                'status': alert.status,
                'source_ip': alert.source_ip,
                'target_ip': alert.target_ip,
                'affected_user': alert.affected_user,
                'target_endpoint': alert.target_endpoint,
                'event_count': alert.event_count,
                'created_at': alert.created_at.isoformat(),
                'updated_at': alert.updated_at.isoformat(),
                'first_seen': alert.first_seen.isoformat(),
                'last_seen': alert.last_seen.isoformat(),
                'assigned_to': alert.assigned_to.username if alert.assigned_to else None,
            })
        
        return JsonResponse({
            'alerts': alerts_data,
            'pagination': {
                'current_page': page_obj.number,
                'total_pages': paginator.num_pages,
                'total_items': paginator.count,
                'has_next': page_obj.has_next(),
                'has_previous': page_obj.has_previous(),
            }
        })

class AlertTimelineAPIView(View):
    """API endpoint for alert timeline data"""
    
    def get(self, request, alert_id):
        alert = get_object_or_404(ThreatAlert, id=alert_id)
        
        # Get timeline events
        timeline_events = AlertTimelineEvent.objects.filter(
            alert=alert
        ).order_by('timestamp')
        
        # Format timeline data for Chart.js
        timeline_data = []
        for event in timeline_events:
            timeline_data.append({
                'time': event.timestamp.strftime('%H:%M:%S'),
                'type': event.event_type,
                'count': event.event_count,
                'description': event.description,
                'timestamp': event.timestamp.isoformat(),
            })

        # Fallback: synthesize timeline from alert.raw_data if no timeline events exist
        if not timeline_data:
            try:
                raw_events = alert.raw_data or []
                # Expect list of dicts with 'timestamp' and optional 'event_type'
                buckets = {}
                for ev in raw_events:
                    ts = ev.get('timestamp')
                    if ts is None:
                        continue
                    # Convert to datetime if numeric epoch, else parse/skip
                    if isinstance(ts, (int, float)):
                        dt_obj = datetime.fromtimestamp(ts)
                    else:
                        try:
                            dt_obj = datetime.fromisoformat(str(ts).replace('Z', '+00:00'))
                        except Exception:
                            continue
                    time_label = dt_obj.strftime('%H:%M:%S')
                    ev_type = ev.get('event_type') or 'Event'
                    key = (time_label, ev_type)
                    buckets[key] = buckets.get(key, 0) + 1
                # Build synthetic timeline
                for (time_label, ev_type), count in sorted(buckets.items()):
                    timeline_data.append({
                        'time': time_label,
                        'type': ev_type,
                        'count': count,
                        'description': f'{count} {ev_type} events',
                        'timestamp': time_label,
                    })
            except Exception as e:
                logger.error(f"Failed to build fallback timeline for alert {alert.id}: {e}")
        
        return JsonResponse({
            'alert_id': alert.id,
            'alert_title': alert.title,
            'timeline': timeline_data,
            'total_events': sum(event['count'] for event in timeline_data),
        })

@require_http_methods(["POST"])
@csrf_exempt
def update_alert_status(request, alert_id):
    """Update alert status"""
    try:
        alert = get_object_or_404(ThreatAlert, id=alert_id)
        
        if request.content_type == 'application/json':
            data = json.loads(request.body)
            new_status = data.get('status')
        else:
            new_status = request.POST.get('status')
        
        if new_status not in dict(ThreatAlert.STATUS_CHOICES):
            return JsonResponse({'success': False, 'error': 'Invalid status'})
        
        alert.status = new_status
        alert.updated_at = timezone.now()
        
        # Assign to current user if status is investigating
        if new_status == 'investigating' and request.user.is_authenticated:
            alert.assigned_to = request.user
        
        alert.save()
        
        return JsonResponse({
            'success': True,
            'new_status': alert.get_status_display(),
            'updated_at': alert.updated_at.isoformat(),
        })
        
    except Exception as e:
        logger.error(f"Error updating alert status: {str(e)}")
        return JsonResponse({'success': False, 'error': str(e)})


# Enhanced threat detector with timeline generation
class EnhancedThreatDetector(ThreatDetector):
    """Enhanced threat detector that generates timeline data"""
    
    def analyze_events(self, events):
        """Override to include timeline generation"""
        threats_detected = super().analyze_events(events)
        
        # Generate timeline data for each threat
        for threat in threats_detected:
            if 'alert' in threat:  # If alert was created
                self._generate_timeline_events(threat['alert'], threat.get('events', []))
        
        return threats_detected
    
    def _create_alert(self, threat_data):
        """Override to store timeline data"""
        alert = super()._create_alert(threat_data)
        
        if alert:
            # Generate timeline events
            self._generate_timeline_events(alert, threat_data.get('events', []))
            threat_data['alert'] = alert
        
        return alert
    
    def _generate_timeline_events(self, alert, log_events):
        """Generate timeline events from log entries"""
        try:
            # Group events by time windows (5-minute intervals)
            time_groups = defaultdict(lambda: defaultdict(int))
            
            for event in log_events:
                # Round timestamp to 5-minute intervals
                timestamp = datetime.fromtimestamp(event.get('timestamp', 0))
                time_key = timestamp.replace(minute=(timestamp.minute // 5) * 5, second=0, microsecond=0)
                event_type = self._classify_event_type(event)
                
                time_groups[time_key][event_type] += 1
            
            # Create timeline events
            for time_key, event_types in time_groups.items():
                for event_type, count in event_types.items():
                    AlertTimelineEvent.objects.create(
                        alert=alert,
                        timestamp=time_key,
                        event_type=event_type,
                        event_count=count,
                        description=f"{count} {event_type.lower()} events at {time_key.strftime('%H:%M')}"
                    )
            
            logger.info(f"Generated {len(time_groups)} timeline events for alert {alert.id}")
            
        except Exception as e:
            logger.error(f"Error generating timeline events: {str(e)}")
    
    def _classify_event_type(self, event):
        """Classify event type for timeline display"""
        event_type = event.get('event_type', 'unknown')
        
        type_mapping = {
            'login_failed': 'Login Failed',
            'login_success': 'Login Success',
            'web_request': 'Web Request',
            'api_request': 'API Request',
            'network_connection': 'Network Connection',
            'admin_action': 'Admin Access',
            'file_access': 'File Access',
            'system_event': 'System Event',
            'error': 'Error Response',
        }
        
        # Special classifications based on content
        if 'sql' in event.get('request_body', '').lower():
            return 'SQL Pattern'
        elif 'script' in event.get('request_body', '').lower():
            return 'XSS Pattern'
        elif event.get('response_code') in [403, 401]:
            return 'Access Denied'
        elif event.get('response_code') in [500, 502, 503]:
            return 'Error Response'
        
        return type_mapping.get(event_type, 'Unknown Event')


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


@login_required
def reports_dashboard(request):
    """Reports dashboard view"""
    from datetime import date, timedelta
    
    context = {
        'today': date.today().strftime('%Y-%m-%d'),
        'last_30_days': (date.today() - timedelta(days=30)).strftime('%Y-%m-%d')
    }
    return render(request, 'monitoring/reports.html', context)