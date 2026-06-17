# # requirements.txt
# Django==4.2.7
# elasticsearch==8.11.0
# django-cors-headers==4.3.1
# python-dateutil==2.8.2
# requests==2.31.0

# settings.py
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = 'your-secret-key-here'
DEBUG = True
ALLOWED_HOSTS = ['localhost', '127.0.0.1']

INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'corsheaders',
    'siem_app',
]

MIDDLEWARE = [
    'corsheaders.middleware.CorsMiddleware',
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'siem_project.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': BASE_DIR / 'db.sqlite3',
    }
}

STATIC_URL = '/static/'
STATICFILES_DIRS = [BASE_DIR / 'static']

# Elasticsearch Configuration
ELASTICSEARCH_DSL = {
    'default': {
        'hosts': 'localhost:9200'
    },
}

# CORS settings
CORS_ALLOW_ALL_ORIGINS = True



#____________________________________________________________________________________________________________________________________________________________________________




# siem_project/urls.py
from django.contrib import admin
from django.urls import path, include

urlpatterns = [
    path('admin/', admin.site.urls),
    path('', include('siem_app.urls')),
]



#_____________________________________________________________________________________________________________________________________________________________________________




# siem_app/urls.py
from django.urls import path
from . import views

app_name = 'siem_app'

urlpatterns = [
    path('', views.dashboard, name='dashboard'),
    path('api/logs/', views.get_logs, name='get_logs'),
    path('api/threats/', views.get_threats, name='get_threats'),
    path('api/stats/', views.get_stats, name='get_stats'),
]


#_____________________________________________________________________________________________________________________________________________________________________________




# siem_app/models.py
from django.db import models
from django.utils import timezone

class ThreatAlert(models.Model):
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
    is_resolved = models.BooleanField(default=False)
    
    class Meta:
        ordering = ['-timestamp']
    
    def __str__(self):
        return f"{self.title} - {self.severity}"
    



#______________________________________________________________________________________________________________________________________________________________________________




# siem_app/elasticsearch_client.py
from elasticsearch import Elasticsearch
from datetime import datetime, timedelta
import json
import re

class ElasticsearchClient:
    def __init__(self):
        self.es = Elasticsearch([{'host': 'localhost', 'port': 9200, 'scheme': 'http'}])
    
    def get_recent_logs(self, hours=24, size=100):
        """Fetch recent logs from Elasticsearch"""
        try:
            query = {
                'query': {
                    'range': {
                        '@timestamp': {
                            'gte': f'now-{hours}h',
                            'lte': 'now'
                        }
                    }
                },
                'sort': [
                    {'@timestamp': {'order': 'desc'}}
                ],
                'size': size
            }
            
            response = self.es.search(index='filebeat-*', body=query)
            return response['hits']['hits']
        except Exception as e:
            print(f"Error fetching logs: {e}")
            return []
    
    def analyze_threats(self, hours=24):
        """Analyze logs for potential threats"""
        logs = self.get_recent_logs(hours, 1000)
        threats = []
        
        # Define threat patterns
        threat_patterns = {
            'SQL Injection': r'(union|select|insert|delete|drop|script|javascript)',
            'XSS Attack': r'(<script|javascript:|onload=|onerror=)',
            'Directory Traversal': r'(\.\./|\.\.\\)',
            'Brute Force': None,  # Will be detected by counting failed attempts
        }
        
        failed_logins = {}
        
        for log in logs:
            source = log.get('_source', {})
            message = source.get('message', '').lower()
            client_ip = source.get('client', {}).get('ip', 'unknown')
            
            # Check for pattern-based threats
            for threat_type, pattern in threat_patterns.items():
                if pattern and re.search(pattern, message, re.IGNORECASE):
                    threats.append({
                        'type': threat_type,
                        'severity': 'HIGH' if threat_type in ['SQL Injection', 'XSS Attack'] else 'MEDIUM',
                        'source_ip': client_ip,
                        'message': source.get('message', ''),
                        'timestamp': source.get('@timestamp'),
                        'details': f"{threat_type} detected in request"
                    })
            
            # Count failed login attempts for brute force detection
            if 'failed' in message or 'error' in message or '401' in message:
                if client_ip not in failed_logins:
                    failed_logins[client_ip] = 0
                failed_logins[client_ip] += 1
        
        # Detect brute force attacks (>10 failed attempts from same IP)
        for ip, count in failed_logins.items():
            if count > 10:
                threats.append({
                    'type': 'Brute Force',
                    'severity': 'HIGH',
                    'source_ip': ip,
                    'message': f"{count} failed attempts from {ip}",
                    'timestamp': datetime.now().isoformat(),
                    'details': f"Potential brute force attack: {count} failed attempts"
                })
        
        return threats
    
    def get_log_statistics(self, hours=24):
        """Get log statistics for dashboard"""
        try:
            # Total logs count
            total_query = {
                'query': {
                    'range': {
                        '@timestamp': {
                            'gte': f'now-{hours}h',
                            'lte': 'now'
                        }
                    }
                }
            }
            
            total_response = self.es.count(index='filebeat-*', body=total_query)
            total_logs = total_response['count']
            
            # Error logs count
            error_query = {
                'query': {
                    'bool': {
                        'must': [
                            {
                                'range': {
                                    '@timestamp': {
                                        'gte': f'now-{hours}h',
                                        'lte': 'now'
                                    }
                                }
                            },
                            {
                                'multi_match': {
                                    'query': 'error failed 404 500',
                                    'fields': ['message']
                                }
                            }
                        ]
                    }
                }
            }
            
            error_response = self.es.count(index='filebeat-*', body=error_query)
            error_logs = error_response['count']
            
            # Hourly distribution
            hourly_query = {
                'query': {
                    'range': {
                        '@timestamp': {
                            'gte': f'now-{hours}h',
                            'lte': 'now'
                        }
                    }
                },
                'aggs': {
                    'logs_over_time': {
                        'date_histogram': {
                            'field': '@timestamp',
                            'calendar_interval': '1h'
                        }
                    }
                }
            }
            
            hourly_response = self.es.search(index='filebeat-*', body=hourly_query, size=0)
            hourly_data = []
            
            if 'aggregations' in hourly_response:
                for bucket in hourly_response['aggregations']['logs_over_time']['buckets']:
                    hourly_data.append({
                        'timestamp': bucket['key_as_string'],
                        'count': bucket['doc_count']
                    })
            
            return {
                'total_logs': total_logs,
                'error_logs': error_logs,
                'success_rate': round(((total_logs - error_logs) / total_logs * 100), 2) if total_logs > 0 else 0,
                'hourly_distribution': hourly_data
            }
            
        except Exception as e:
            print(f"Error getting statistics: {e}")
            return {
                'total_logs': 0,
                'error_logs': 0,
                'success_rate': 0,
                'hourly_distribution': []
            }
        
        


#___________________________________________________________________________________________________________________________________________________________________________________



# siem_app/views.py
from django.shortcuts import render
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from .elasticsearch_client import ElasticsearchClient
from .models import ThreatAlert
import json

def dashboard(request):
    """Main dashboard view"""
    return render(request, 'siem_app/dashboard.html')

def get_logs(request):
    """API endpoint to fetch logs"""
    es_client = ElasticsearchClient()
    hours = int(request.GET.get('hours', 24))
    size = int(request.GET.get('size', 50))
    
    logs = es_client.get_recent_logs(hours, size)
    
    # Format logs for frontend
    formatted_logs = []
    for log in logs:
        source = log.get('_source', {})
        formatted_logs.append({
            'timestamp': source.get('@timestamp'),
            'message': source.get('message', ''),
            'host': source.get('host', {}).get('name', 'unknown'),
            'source_ip': source.get('client', {}).get('ip', 'unknown'),
            'log_level': source.get('log', {}).get('level', 'info'),
            'raw': json.dumps(source, indent=2)
        })
    
    return JsonResponse({'logs': formatted_logs})

def get_threats(request):
    """API endpoint to fetch threat alerts"""
    es_client = ElasticsearchClient()
    hours = int(request.GET.get('hours', 24))
    
    # Get threats from Elasticsearch analysis
    es_threats = es_client.analyze_threats(hours)
    
    # Get stored threat alerts from database
    db_threats = list(ThreatAlert.objects.filter(
        timestamp__gte=timezone.now() - timedelta(hours=hours)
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
        all_threats.append(threat)
    
    # Sort by timestamp (newest first)
    all_threats.sort(key=lambda x: x['timestamp'], reverse=True)
    
    return JsonResponse({'threats': all_threats})

def get_stats(request):
    """API endpoint to fetch dashboard statistics"""
    es_client = ElasticsearchClient()
    hours = int(request.GET.get('hours', 24))
    
    stats = es_client.get_log_statistics(hours)
    
    # Add threat count
    threat_count = len(es_client.analyze_threats(hours))
    stats['threat_count'] = threat_count
    
    return JsonResponse(stats)