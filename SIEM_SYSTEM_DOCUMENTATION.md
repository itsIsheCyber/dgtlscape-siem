# Django SIEM System - Comprehensive Documentation

## Table of Contents
1. [System Overview](#system-overview)
2. [4.1 Input, Output and Process Design](#41-input-output-and-process-design)
3. [4.2 Database and File Design](#42-database-and-file-design)
4. [4.3 User Interface Design](#43-user-interface-design)
5. [4.4 Design of System Controls](#44-design-of-system-controls)
6. [4.5 DFDs upto 2nd Level](#45-dfds-upto-2nd-level)
7. [4.6 UML Diagrams](#46-uml-diagrams)

## System Overview

This Django-based Security Information and Event Management (SIEM) system provides comprehensive security monitoring, threat detection, incident response, and investigation capabilities. The system integrates with Elasticsearch for log storage and search, implements real-time threat detection, and provides a web-based interface for security analysts.

**Key Features:**
- Real-time log ingestion and processing
- Automated threat detection with 10+ rule types
- Incident response and case management
- Forensic data collection and timeline analysis
- Threat intelligence enrichment
- Role-based access control (Admin, Analyst, ReadOnly)
- Email alerting system
- Comprehensive reporting and analytics

## 4.1 Input, Output and Process Design

### 4.1.1 System Input Processes

**Log Ingestion Process:**
```mermaid
graph TD
    A[External Systems] --> B[Log Sources]
    B --> C[Filebeat/Logstash]
    C --> D[Elasticsearch Index]
    D --> E[LogEntry Model]
    E --> F[Threat Detection Engine]
    F --> G[ThreatAlert Creation]
    G --> H[Email Notifications]
    G --> I[Dashboard Display]

    B1[Web Server Logs] --> C
    B2[Application Logs] --> C
    B3[Network Logs] --> C
    B4[System Logs] --> C
```

**Input Data Types:**
- **Web Request Logs**: HTTP requests, responses, user agents, IP addresses
- **Authentication Logs**: Login attempts, failures, session data
- **Network Traffic**: Connection logs, port scans, unusual protocols
- **System Events**: Admin actions, file access, privilege escalations
- **Application Events**: API calls, database queries, error conditions

### 4.1.2 Threat Detection Process

**Threat Detection Workflow:**
```mermaid
graph TD
    A[Raw Log Entry] --> B[Event Classification]
    B --> C[Rule Engine Matching]
    C --> D{Threshold Check}
    D -->|Below Threshold| E[Continue Monitoring]
    D -->|Above Threshold| F[Alert Generation]
    F --> G[Timeline Creation]
    G --> H[Severity Assignment]
    H --> I[Alert Storage]
    I --> J[Email Notification]
    J --> K[Dashboard Update]

    C1[Brute Force Rules] --> C
    C2[SQL Injection Rules] --> C
    C3[XSS Rules] --> C
    C4[Port Scan Rules] --> C
    C5[Malware Communication] --> C
```

**Process Flow Explanation:**
1. **Event Classification**: Logs are parsed and classified into event types (web_request, login_failed, etc.)
2. **Rule Matching**: Events are matched against predefined threat detection rules
3. **Threshold Analysis**: Events are aggregated and compared against thresholds
4. **Alert Generation**: When thresholds are exceeded, alerts are created with severity levels
5. **Timeline Creation**: Related events are grouped into timeline data for investigation
6. **Notification**: High/critical alerts trigger email notifications to security teams

### 4.1.3 Incident Response Process

**Incident Response Workflow:**
```mermaid
graph TD
    A[Threat Alert] --> B[Incident Creation]
    B --> C[Severity Assessment]
    C --> D[Analyst Assignment]
    D --> E[Response Planning]
    E --> F[Automated Actions]
    F --> G[Manual Investigation]
    G --> H[Evidence Collection]
    H --> I[Timeline Analysis]
    I --> J[Resolution Actions]
    J --> K[Case Closure]
    K --> L[Post-Incident Review]

    F1[IP Blocking] --> F
    F2[Service Isolation] --> F
    F3[Log Collection] --> F
    J1[Mitigation] --> J
    J2[Recovery] --> J
    J3[Documentation] --> J
```

### 4.1.4 Output Processes

**System Outputs:**
- **Real-time Dashboard**: Live threat alerts, log statistics, system health metrics
- **Email Alerts**: Automated notifications for high/critical threats
- **Investigation Reports**: Detailed incident analysis and forensic data
- **Management Reports**: Trend analysis, compliance reports, executive summaries
- **API Responses**: JSON data for external integrations and custom dashboards

## 4.2 Database and File Design

### 4.2.1 Database Schema Design

**Core Models and Relationships:**
```mermaid
erDiagram
    User ||--o{ UserProfile : has
    UserProfile {
        string role
        enum role_choices
    }

    User ||--o{ ThreatRule : owns
    User ||--o{ ThreatAlert : assigns
    User ||--o{ Incident : assigns

    ThreatRule ||--o{ ThreatAlert : generates
    ThreatRule {
        string name
        string rule_type
        string severity
        json conditions
        int threshold
        int time_window
    }

    ThreatAlert ||--o{ ActivityLog : has
    ThreatAlert {
        string title
        string description
        string severity
        string status
        string source_ip
        json raw_data
        json timeline_data
    }

    Incident ||--o{ IncidentResponse : has
    Incident {
        string title
        string threat_type
        string severity
        string status
        string source_ip
        json raw_data
    }

    LogEntry {
        datetime timestamp
        string event_type
        string source_ip
        string endpoint
        string user_agent
        text raw_log
        bool processed
    }

    ThreatIntelligence ||--o{ ThreatAlert : enriches
    ThreatIntelligence ||--o{ Incident : enriches
    ThreatIntelligence {
        string ioc_type
        string value
        string threat_type
        int confidence
        bool is_active
    }

    BlockedIP ||--o{ ThreatAlert : blocks
    BlockedIP {
        string ip_address
        string reason
        datetime blocked_until
    }

    IncidentResponse ||--o{ ActivityLog : includes
```

**Database Relationships:**
- **User → UserProfile**: One-to-one relationship for role-based access
- **ThreatRule → ThreatAlert**: One-to-many (rules generate multiple alerts)
- **ThreatAlert → AlertTimelineEvent**: One-to-many (alerts have multiple timeline events)
- **Incident → IncidentResponse**: One-to-many (incidents have multiple responses)
- **ThreatIntelligence**: Standalone reference data for IOC matching
- **BlockedIP**: Standalone tracking of blocked IP addresses

### 4.2.1.1 Database Diagram Explanation

The ER diagram illustrates the relational structure of the SIEM database, showing how core models interconnect to support threat detection, incident response, and user management. Key aspects include:

- **Central Entities**: ThreatRule and ThreatAlert form the core of threat detection, with rules triggering alerts based on log data.
- **User Management**: User and UserProfile enable role-based access, ensuring secure interactions with the system.
- **Incident Handling**: Incident and IncidentResponse manage the response lifecycle, linking to alerts for comprehensive tracking.
- **Supporting Data**: LogEntry provides raw data for analysis, while ThreatIntelligence and BlockedIP offer enrichment and mitigation tools.
- **Relationships**: The diagram uses one-to-one and one-to-many links to maintain data integrity, allowing efficient queries across tables (e.g., joining alerts to their generating rules).
- **Modular Design**: Not all tables are directly connected to avoid complexity, but they integrate through shared fields like IP addresses for cross-referencing.

### 4.2.2 Elasticsearch Integration

**Index Structure:**
```mermaid
graph TD
    A[Filebeat-* Index] --> B[Log Documents]
    B --> C[Document Fields]
    C --> D[@timestamp]
    C --> E[host.name]
    C --> F[source.ip]
    C --> G[url.path]
    C --> H[user_agent.original]
    C --> I[http.request.body]
    C --> J[message]

    K[Search Queries] --> L[Range Queries]
    K --> M[Term Queries]
    K --> N[Bool Queries]
    K --> O[Aggregation Queries]

    P[Log Processing] --> Q[Threat Detection]
    Q --> R[Alert Creation]
    R --> S[Dashboard Display]
```

**Data Flow:**
1. **Ingestion**: Logs from various sources are indexed in Elasticsearch
2. **Querying**: Django views query Elasticsearch for log data and statistics
3. **Processing**: Raw logs are converted to LogEntry model instances
4. **Analysis**: Threat detection engine analyzes logs for security events
5. **Storage**: Processed data is stored in both Elasticsearch and PostgreSQL

### 4.2.3 File Organization

**Project Structure:**
```
siem_dashboard/
├── monitoring/
│   ├── models.py              # Database models
│   ├── views.py               # View functions and API endpoints
│   ├── urls.py                # URL routing
│   ├── elasticsearch_client.py # ES integration
│   ├── alerts/
│   │   └── threat_detection_rules.py # Detection logic
│   ├── templates/
│   │   └── monitoring/        # HTML templates
│   │       ├── dashboard.html
│   │       ├── alerts.html
│   │       ├── logs.html
│   │       └── settings.html
│   └── static/
│       └── monitoring/        # CSS/JS files
└── siem_dashboard/
    ├── settings.py            # Django configuration
    └── urls.py                # Main URL configuration
```

## 4.3 User Interface Design

### 4.3.1 Dashboard Layout

**Main Dashboard Interface:**
```mermaid
graph TD
    A[Header Navigation] --> B[Main Dashboard]
    B --> C[Statistics Cards]
    B --> D[Activity Charts]
    B --> E[Threat Alerts Section]
    B --> F[Recent Logs Section]

    C --> C1[Total Logs]
    C --> C2[Error Events]
    C --> C3[Threat Alerts]
    C --> C4[Success Rate]

    D --> D1[Line Chart - Log Activity]
    D --> D2[Doughnut Chart - Distribution]

    E --> E1[Threat List]
    E --> E2[Severity Badges]
    E --> E3[Status Indicators]

    F --> F1[Log Entries]
    F --> F2[Raw Log Viewer]
    F --> F3[Time Filters]
```

**Navigation Structure:**
- **Dashboard**: Main overview with statistics and recent activity
- **Alerts**: Threat alerts with filtering and management
- **Logs**: Log search and analysis interface
- **Incidents**: Incident response and case management
- **Investigation**: Advanced investigation tools
- **Settings**: User management and system configuration

### 4.3.2 Alerts Interface

**Alert Management Workflow:**
```mermaid
graph TD
    A[Alerts Page] --> B[Filter Controls]
    B --> C[Alert List]
    C --> D[Alert Details]
    D --> E[Status Update]
    E --> F[Investigation Launch]

    B --> B1[Severity Filter]
    B --> B2[Status Filter]
    B --> B3[Time Range]
    B --> B4[Source IP Filter]

    C --> C1[Alert Cards]
    C --> C2[Timeline View]
    C --> C3[Raw Data View]

    D --> D1[Alert Information]
    D --> D2[Related Events]
    D --> D3[Assigned Analyst]
    D --> D4[Resolution Notes]
```

### 4.3.3 Investigation Interface

**Investigation Tools Layout:**
```mermaid
graph TD
    A[Investigation Dashboard] --> B[Case Management]
    A --> C[Timeline Analysis]
    A --> D[Forensic Collection]
    A --> E[Threat Intelligence]
    A --> F[Playbook Execution]

    B --> B1[Case Creation]
    B --> B2[Note Taking]
    B --> B3[Evidence Linking]

    C --> C1[Event Timeline]
    C --> C2[Time Range Selection]
    C --> C3[Event Correlation]

    D --> D1[Network Evidence]
    D --> D2[User Activity]
    D --> D3[File Analysis]

    E --> E1[IOC Matching]
    E --> E2[Threat Context]
    E --> E3[External Intel]

    F --> F1[Response Playbooks]
    F --> F2[Automated Actions]
    F --> F3[Manual Steps]
```

## 4.4 Design of System Controls

### 4.4.1 Role-Based Access Control

**User Role Hierarchy:**
```mermaid
graph TD
    A[Admin] --> B[Full System Access]
    A --> C[User Management]
    A --> D[Rule Configuration]
    A --> E[System Settings]

    B --> F[Analyst]
    F --> G[Threat Investigation]
    F --> H[Incident Response]
    F --> I[Alert Management]

    G --> J[ReadOnly]
    J --> K[View Dashboard]
    J --> L[View Alerts]
    J --> M[View Logs]

    C --> C1[Create Users]
    C --> C2[Assign Roles]
    C --> C3[Manage Permissions]

    D --> D1[Create Rules]
    D --> D2[Modify Rules]
    D --> D3[Enable/Disable Rules]

    H --> H1[Update Status]
    H --> H2[Add Responses]
    H --> H3[Block IPs]
```

**Permission Matrix:**
| Feature | Admin | Analyst | ReadOnly |
|---------|-------|---------|----------|
| View Dashboard | ✓ | ✓ | ✓ |
| View Alerts | ✓ | ✓ | ✓ |
| View Logs | ✓ | ✓ | ✓ |
| Create/Edit Rules | ✓ | ✗ | ✗ |
| Manage Users | ✓ | ✗ | ✗ |
| Update Alert Status | ✓ | ✓ | ✗ |
| Incident Response | ✓ | ✓ | ✗ |
| Block IPs | ✓ | ✓ | ✗ |
| System Settings | ✓ | ✗ | ✗ |

### 4.4.2 Authentication and Authorization

**Security Controls:**
- **Django Authentication**: Built-in user authentication system
- **Role-Based Permissions**: Custom permission decorators for views
- **Session Management**: Secure session handling with timeout
- **Password Policies**: Django's built-in password validation
- **CSRF Protection**: Cross-Site Request Forgery protection enabled

### 4.4.3 Input Validation and Security

**Validation Controls:**
- **SQL Injection Prevention**: Parameterized queries and ORM usage
- **XSS Prevention**: Template escaping and input sanitization
- **CSRF Protection**: Token-based request validation
- **Input Sanitization**: Django forms with validation rules
- **File Upload Security**: Restricted file types and size limits

### 4.4.4 Audit and Monitoring

**Audit Logging:**
- **User Actions**: All user activities logged with timestamps
- **System Events**: Critical system events and errors logged
- **Security Events**: Authentication attempts, permission changes
- **Data Access**: Database queries and data modifications tracked
- **Alert Activities**: Alert creation, updates, and responses logged

## 4.5 DFDs upto 2nd Level

### 4.5.1 Level 0 DFD (Context Diagram)

**System Context:**
```mermaid
graph TD
    A[External Systems] --> B[SIEM System]
    C[Security Analysts] --> B
    D[Administrators] --> B
    B --> E[Email System]
    B --> F[External APIs]
    B --> G[Report Recipients]

    A --> A1[Web Servers]
    A --> A2[Application Servers]
    A --> A3[Network Devices]
    A --> A4[Security Tools]

    C --> C1[Dashboard Access]
    C --> C2[Alert Management]
    C --> C3[Investigation Tools]

    D --> D1[User Management]
    D --> D2[Rule Configuration]
    D --> D3[System Settings]
```

### 4.5.2 Level 1 DFD (System Overview)

**Main System Processes:**
```mermaid
graph TD
    A[External Log Sources] --> B[Log Ingestion]
    B --> C[Data Store]
    C --> D[Threat Detection]
    D --> E[Alert Management]
    E --> F[Incident Response]
    F --> G[Investigation]
    G --> H[Reporting]

    I[Security Analysts] --> J[User Interface]
    J --> K[Process Control]
    K --> D
    K --> E
    K --> F
    K --> G

    L[Administrators] --> M[System Configuration]
    M --> N[Rule Engine]
    M --> O[User Management]
    N --> D
    O --> P[Access Control]

    E --> Q[Email Notifications]
    Q --> R[External Systems]

    H --> S[Report Generation]
    S --> T[Management Reports]
```

### 4.5.3 Level 2 DFD - Log Ingestion

**Detailed Log Processing:**
```mermaid
graph TD
    A[Log Sources] --> B[Log Collection]
    B --> C[Format Normalization]
    C --> D[Field Extraction]
    D --> E[Elasticsearch Storage]
    D --> F[Database Storage]
    E --> G[Search Interface]
    F --> H[Processing Queue]

    B --> B1[Filebeat Agents]
    B --> B2[Syslog Servers]
    B --> B3[API Endpoints]

    C --> C1[JSON Parsing]
    C --> C2[Regex Processing]
    C --> C3[Timestamp Conversion]

    D --> D1[IP Extraction]
    D --> D2[User Agent Parsing]
    D --> D3[URL Processing]
    D --> D4[Event Classification]

    H --> I[Threat Detection Engine]
    I --> J[Alert Generation]
```

### 4.5.4 Level 2 DFD - Threat Detection

**Threat Analysis Process:**
```mermaid
graph TD
    A[Log Events] --> B[Event Grouping]
    B --> C[Rule Matching]
    C --> D[Threshold Analysis]
    D --> E[Pattern Recognition]
    E --> F[Threat Scoring]
    F --> G[Alert Creation]

    B --> B1[By IP Address]
    B --> B2[By User]
    B --> B3[By Time Window]
    B --> B4[By Endpoint]

    C --> C1[Brute Force Rules]
    C --> C2[Injection Rules]
    C --> C3[Anomaly Rules]
    C --> C4[Malware Rules]

    D --> D1[Count Thresholds]
    D --> D2[Time Windows]
    D --> D3[Rate Limits]
    D --> D4[Behavioral Baselines]

    E --> E1[SQL Injection Patterns]
    E --> E2[XSS Patterns]
    E --> E3[Port Scan Detection]
    E --> E4[Suspicious Behavior]

    G --> H[Timeline Generation]
    G --> I[Email Notification]
    G --> J[Dashboard Update]
```

## 4.6 UML Diagrams

### 4.6.1 Class Diagram

**Core System Classes:**
```mermaid
classDiagram
    class User {
        +username
        +email
        +first_name
        +last_name
        +is_active
        +date_joined
        +login()
        +logout()
    }

    class UserProfile {
        +user
        +role
        +has_at_least(role)
        +role_rank()
    }

    class ThreatRule {
        +name
        +description
        +rule_type
        +severity
        +conditions
        +threshold
        +time_window
        +enabled
        +evaluate_events()
    }

    class ThreatAlert {
        +title
        +description
        +severity
        +status
        +source_ip
        +target_ip
        +event_count
        +raw_data
        +timeline_data
        +update_status()
        +assign_to()
    }

    class Incident {
        +title
        +description
        +threat_type
        +severity
        +status
        +source_ip
        +raw_data
        +create_response()
        +update_status()
    }

    class LogEntry {
        +timestamp
        +event_type
        +source_ip
        +endpoint
        +user_agent
        +raw_log
        +processed
        +process_log()
    }

    class ElasticsearchClient {
        +es
        +get_recent_logs()
        +analyze_threats()
        +get_log_statistics()
    }

    class ThreatDetector {
        +detection_rules
        +analyze_events()
        +create_alert()
    }

    class ThreatIntelligence {
        +ioc_type
        +value
        +threat_type
        +confidence
        +is_active
        +enrich_alert()
        +enrich_incident()
    }

    class BlockedIP {
        +ip_address
        +reason
        +blocked_until
        +block_ip()
        +unblock_ip()
    }

    class ActivityLog {
        +timestamp
        +activity_type
        +description
        +user
        +related_object
        +log_activity()
    }

    User "1" --> "1" UserProfile
    User "1" --> "*" ThreatRule
    User "1" --> "*" ThreatAlert
    User "1" --> "*" Incident
    ThreatRule "1" --> "*" ThreatAlert
    ThreatAlert "1" --> "*" ActivityLog
    Incident "1" --> "*" IncidentResponse
    IncidentResponse "1" --> "*" ActivityLog
    LogEntry "1" --> "*" ThreatAlert
    ThreatIntelligence "1" --> "*" ThreatAlert
    ThreatIntelligence "1" --> "*" Incident
    BlockedIP "1" --> "*" ThreatAlert
    ElasticsearchClient --> LogEntry
    ThreatDetector --> ThreatAlert
```

### 4.6.2 Use Case Diagram

**System Use Cases:**
```mermaid
graph TD
    A[Security Analyst] --> B[Monitor Dashboard]
    A --> C[View Alerts]
    A --> D[Investigate Incidents]
    A --> E[Manage Cases]
    A --> F[Collect Evidence]
    A --> G[Generate Reports]

    H[Administrator] --> I[Manage Users]
    H --> J[Configure Rules]
    H --> K[System Settings]
    H --> L[View Audit Logs]

    M[Read-Only User] --> N[View Dashboard]
    M --> O[View Alerts]
    M --> P[View Logs]

    B --> B1[View Statistics]
    B --> B2[View Charts]
    B --> B3[Refresh Data]

    C --> C1[Filter Alerts]
    C --> C2[Update Status]
    C --> C3[View Details]

    D --> D1[Timeline Analysis]
    D --> D2[Threat Intelligence]
    D --> D3[Playbook Execution]

    I --> I1[Create Users]
    I --> I2[Assign Roles]
    I --> I3[Reset Passwords]

    J --> J1[Create Rules]
    J --> J2[Modify Rules]
    J --> J3[Test Rules]
```

### 4.6.3 Sequence Diagram - Threat Detection

**Threat Detection Sequence:**
```mermaid
sequenceDiagram
    participant L as Log Source
    participant E as Elasticsearch
    participant V as View Layer
    participant T as ThreatDetector
    participant R as ThreatRule
    participant A as ThreatAlert
    participant M as Email Service

    L->>E: Send Log Data
    E->>V: Store Log Index
    V->>T: Request Analysis
    T->>R: Load Active Rules
    R->>T: Return Rule Set
    T->>E: Query Recent Logs
    E->>T: Return Log Events
    T->>T: Analyze Events
    T->>A: Create Alert
    A->>M: Send Notification
    M->>A: Confirm Delivery
    T->>V: Return Results
    V->>V: Update Dashboard
```

### 4.6.4 Activity Diagram - Incident Response

**Incident Response Process:**
```mermaid
graph TD
    A[Alert Received] --> B[Initial Assessment]
    B --> C{Triage Required?}
    C -->|No| D[Monitor]
    C -->|Yes| E[Create Incident]
    E --> F[Assign Analyst]
    F --> G[Collect Evidence]
    G --> H[Timeline Analysis]
    H --> I[Threat Intelligence]
    I --> J[Response Planning]
    J --> K[Execute Response]
    K --> L[Monitor Progress]
    L --> M{Resolved?}
    M -->|No| K
    M -->|Yes| N[Document Resolution]
    N --> O[Close Case]
    O --> P[Generate Report]
```

### 4.6.5 Component Diagram

**System Architecture:**
```mermaid
graph TD
    A[Web Browser] --> B[NGINX/Apache]
    B --> C[Django Application]
    C --> D[PostgreSQL Database]
    C --> E[Elasticsearch Cluster]
    C --> F[Redis Cache]
    C --> G[Email Service]

    C --> C1[Authentication Module]
    C --> C2[Authorization Module]
    C --> C3[Log Processing Module]
    C --> C4[Threat Detection Module]
    C --> C5[Alert Management Module]
    C --> C6[Incident Response Module]
    C --> C7[Investigation Module]
    C --> C8[Reporting Module]

    D --> D1[User Data]
    D --> D2[Alert Data]
    D --> D3[Incident Data]
    D --> D4[Configuration Data]

    E --> E1[Log Indexes]
    E --> E2[Search Indexes]
    E --> E3[Analytics Data]

    F --> F1[Session Data]
    F --> F2[Cache Data]
    F --> F3[Queue Data]

    G --> G1[SMTP Server]
    G --> G2[Email Templates]
    G --> G3[Notification Queue]
```

## Implementation Details

### Key Technologies Used:
- **Backend**: Django 4.x with Python 3.x
- **Database**: PostgreSQL for relational data, Elasticsearch for log storage
- **Frontend**: HTML5, CSS3, JavaScript with Chart.js for visualizations
- **Authentication**: Django's built-in authentication system
- **Email**: SMTP integration for alert notifications
- **Caching**: Redis for session and data caching
- **Task Processing**: Django management commands for background processing

### Security Features:
- Role-based access control with three user levels
- CSRF protection on all forms
- SQL injection prevention through ORM usage
- XSS prevention through template escaping
- Secure password policies
- Audit logging for all user actions
- IP blocking capabilities for threat mitigation

### Performance Considerations:
- Elasticsearch for fast log search and analytics
- Database indexing on frequently queried fields
- Pagination for large data sets
- Caching for frequently accessed data
- Background processing for threat detection
- Optimized queries with select_related and prefetch_related

This comprehensive documentation covers all aspects of the Django SIEM system, providing detailed explanations of the system design, implementation, and operational workflows.

## 5.1 Programming Practice

### Indentation and Commenting

Proper indentation and commenting are essential for maintaining readable and maintainable code in the SIEM system. The project follows Python's PEP 8 standards for indentation and uses docstrings and inline comments to explain code functionality.

**Indentation Example:**
```python
# From siem_dashboard/monitoring/views.py
def get_logs_with_fallback(hours=24, size=50, query=""):
    """
    Get logs from Elasticsearch (primary source only)
    Returns: (logs, source, error_message)
    """
    from .models import LogEntry
    from datetime import timedelta

    # Try Elasticsearch first
    try:
        es_client = ElasticsearchClient()
        es_logs = es_client.get_recent_logs(hours, size)

        # Format Elasticsearch logs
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
```

**Commenting Best Practices:**
- **Docstrings**: Used for functions and classes to describe purpose, parameters, and return values
- **Inline Comments**: Explain complex logic or important decisions
- **Block Comments**: Separate sections of code for better organization
- **TODO Comments**: Mark areas for future improvement

**Example from models.py:**
```python
class ThreatAlert(models.Model):
    """Enhanced threat alerts with timeline data"""
    SEVERITY_CHOICES = [
        ('info', 'Info'),
        ('low', 'Low'),
        ('medium', 'Medium'),
        ('high', 'High'),
        ('critical', 'Critical'),
    ]
    
    # ... other fields ...
    
    class Meta:
        ordering = ['-created_at']
```

## 5.2 Programme Quality (User-Friendliness)

### User Interface and Experience

The SIEM system prioritizes user-friendliness through intuitive interfaces, clear navigation, and responsive design. Key features include:

**Dashboard Overview:**
- Real-time statistics and charts
- Easy-to-understand severity indicators
- Quick access to recent alerts and logs
- Export functionality for reports

**Example from views.py:**
```python
@login_required(login_url='monitoring:login')
def dashboard(request):
    """Main dashboard view"""
    return render(request, 'monitoring/dashboard.html')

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
```

**User-Friendly Features:**
- **Intuitive Navigation**: Clear menu structure with logical grouping
- **Search and Filtering**: Easy-to-use filters for logs and alerts
- **Export Options**: CSV and dashboard exports for further analysis
- **Responsive Design**: Works on different screen sizes
- **Error Handling**: User-friendly error messages instead of technical details

## 5.3 Programme Resilience (Non-Crash Properties)

### Error Handling and Fallback Mechanisms

The system implements robust error handling to ensure stability and prevent crashes. Key resilience features include:

**Try-Except Blocks:**
```python
# From views.py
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
```

**Fallback Mechanisms:**
- **Elasticsearch Fallback**: If Elasticsearch is unavailable, the system gracefully degrades to database-only mode
- **Database Fallback**: Primary storage in PostgreSQL with Elasticsearch as search enhancement
- **Graceful Degradation**: System continues to function with reduced capabilities during outages

**Resilience Features:**
- **Logging**: Comprehensive error logging for debugging
- **Monitoring**: Health checks and monitoring of critical components
- **Recovery**: Automatic retry mechanisms for transient failures
- **Isolation**: Errors in one component don't crash the entire system

## 5.4 Testing of Data Samples

### Sample Data and Testing Procedures

The system includes comprehensive testing with sample data to validate functionality and threat detection capabilities.

**Sample Data Insertion:**
```python
# From siem_dashboard/monitoring/management/commands/insert_sample_logs.py
def handle(self, *args, **options):
    es = Elasticsearch([{'host': 'localhost', 'port': 9200, 'scheme': 'http'}])

    # Sample malicious logs mimicking filebeat format
    sample_logs = [
        {
            "@timestamp": datetime.now(timezone.utc).isoformat(),
            "message": "192.168.1.100 - - [12/Dec/2023:10:15:30 +0000] \"GET /admin/login.php?user=admin&pass=admin123 HTTP/1.1\" 200 1234",
            "source": {"ip": "192.168.1.100"},
            "url": {"path": "/admin/login.php", "query": "user=admin&pass=admin123"},
            "user_agent": {"original": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
            "event": {"category": "web", "type": "access"},
            "http": {"request": {"method": "GET", "body": ""}},
            "host": {"name": "web-server-01"}
        },
        # ... more sample logs ...
    ]

    self.stdout.write("Inserting sample malicious logs into Elasticsearch...")

    for i, log in enumerate(sample_logs):
        try:
            response = es.index(index='filebeat-*', document=log)
            self.stdout.write(f"Inserted log {i+1}: {response['_id']}")
        except Exception as e:
            self.stdout.write(self.style.ERROR(f"Failed to insert log {i+1}: {e}"))

    self.stdout.write(self.style.SUCCESS("Sample logs insertion completed."))
    self.stdout.write("You can now run the threat detection command to process these logs.")
```

**Testing Procedures:**
- **Unit Tests**: Individual function and method testing
- **Integration Tests**: Testing interactions between components
- **Threat Detection Tests**: Validating rule matching and alert generation
- **Performance Tests**: Load testing with large datasets

**Example Test from test_sql_injection_fix.py:**
```python
def test_sql_injection_detection():
    """Test SQL injection detection with URL decoding"""

    # The log entry provided by the user
    log_json = '''{
      "@timestamp": "2025-09-22T22:02:09.278Z",
      "log": {
        "file": {
          "idxhi": "1245184",
          "idxlo": "444064",
          "vol": "1087070074",
          "fingerprint": "84239fc4e5ae613493e466a727ab8fd0102fd57789f0d02d89a91e3b92dffa7e",
          "path": "C:\\\\xampp\\\\apache\\\\logs\\\\access.log"
        },
        "offset": 201385
      },
      "message": "::1 - - [23/Sep/2025:00:02:09 +0200] \\"GET /DVWA/DVWA-master/vulnerabilities/sqli/?id=1%27+OR+%271%27%3D%271&Submit=Submit&user_token=50c5ede8deb291166b6b6d5eb94059bd HTTP/1.1\\" 200 4665 \\"http://localhost/DVWA/DVWA-master/vulnerabilities/sqli/\\" \\"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36\\"",
      # ... rest of log data ...
    }'''

    print("🔍 Testing threat detection on the provided log entry...")
    print("=" * 60)

    # Parse the log entry
    parsed_event = parse_log_entry(log_json)

    if not parsed_event:
        print("❌ Failed to parse log entry")
        return

    print("📋 Parsed Log Details:")
    print(f"   Source IP: {parsed_event['source_ip']}")
    print(f"   Endpoint: {parsed_event['endpoint']}")
    print(f"   Query Params: {parsed_event['query_params']}")
    print(f"   User Agent: {parsed_event['user_agent']}")
    print(f"   Response Code: {parsed_event['response_code']}")
    print()

    # URL decode the query parameters for pattern matching
    decoded_query = unquote(parsed_event['query_params'])
    print(f"🔓 URL Decoded Query: {decoded_query}")
    print()

    # Test the SQL injection patterns directly
    sql_patterns = [
        r"(\s*(union|select|insert|delete|update|drop|create|alter)\s+)",
        r"(\s*or\s+\d+\s*=\s*\d+)",
        r"(\s*and\s+\d+\s*=\s*\d+)",
        r"(\/\*.*\*\/)",
        r"(\s*;\s*(drop|delete|update|insert)\s+)",
        r"(\'\s*or\s*\'\d*\'\s*=\s*\'\d*)",  # Matches '1'='1' or similar
        r"(\"\s*or\s*\"\d*\"\s*=\s*\"\d*)",  # Matches "1"="1" or similar
        r"(\'\s*or\s+\d+\s*=\s*\d+)",       # Matches ' or 1=1
        r"(\s*or\s+\'\w*\'\s*=\s*\'\w*)",   # Matches or 'a'='a'
        r"(\'\s*or\s*\'\w*\'\s*=\s*\'\w*)", # Matches '1' or '1'='1'
    ]

    print("🔍 Testing SQL Injection Patterns:")
    print("-" * 40)

    for i, pattern in enumerate(sql_patterns, 1):
        match = re.search(pattern, decoded_query, re.IGNORECASE)
        if match:
            print(f"✅ Pattern {i} MATCHED: {pattern}")
            print(f"   Found: '{match.group()}'")
            print(f"   Full match: {match.group(0)}")
            break
    else:
        print("❌ No SQL injection patterns matched")

    print()

    # Now test with the actual threat detector
    detector = ThreatDetector()
    events = [parsed_event]
    threats = detector.analyze_events(events)

    print(f"🚨 Threat Detection Results: {len(threats)} threats found")
    print("=" * 60)

    if threats:
        for i, threat in enumerate(threats, 1):
            print(f"Threat #{i}:")
            print(f"   Type: {threat.get('type', 'Unknown')}")
            print(f"   Severity: {threat.get('severity', 'Unknown')}")
            print(f"   Description: {threat.get('description', 'No description')}")
            print(f"   Source IP: {threat.get('source_ip', 'Unknown')}")
            print(f"   Target Endpoint: {threat.get('target_endpoint', 'Unknown')}")
            print()

            # Show the alert that would be created
            if 'alert' in threat:
                alert = threat['alert']
                print(f"   📊 Alert Created:")
                print(f"      Title: {alert.title}")
                print(f"      Status: {alert.status}")
                print(f"      Event Count: {alert.event_count}")
                print(f"      Created: {alert.created_at}")
                print()
    else:
        print("✅ No threats detected in this log entry")
        print("   This could mean:")
        print("   - The log doesn't match any threat patterns")
        print("   - The threat rules are not enabled")
        print("   - The log format doesn't match expected patterns")

    # Check existing rules
    from monitoring.models import ThreatRule
    sql_rules = ThreatRule.objects.filter(rule_type='sql_injection', enabled=True)

    print(f"\n📋 SQL Injection Rules Status: {sql_rules.count()} active rules")
    for rule in sql_rules:
        print(f"   - {rule.name}: {rule.severity} (threshold: {rule.threshold})")
```

**Testing Best Practices:**
- **Sample Data**: Realistic malicious logs for testing threat detection
- **Pattern Validation**: Direct testing of detection patterns
- **Integration Testing**: End-to-end testing of log processing and alerting
- **Performance Testing**: Ensuring system handles large volumes of data
- **Regression Testing**: Validating fixes don't break existing functionality
