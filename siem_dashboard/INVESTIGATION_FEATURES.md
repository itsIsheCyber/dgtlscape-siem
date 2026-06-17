# Incident Investigation and Response Features

This document outlines the new investigation and response features added to the SIEM dashboard.

## Overview

The investigation and response system provides comprehensive tools for:
- **Timeline Analysis**: Visual timeline of events before, during, and after incidents
- **Case Management**: Organized investigation cases with notes and evidence tracking
- **Forensic Data Collection**: Automated collection of network and system evidence
- **Playbook Automation**: Automated response workflows for different threat types
- **Threat Intelligence Enrichment**: Real-time IOC matching and threat actor attribution

## Features

### 1. Timeline Analysis (`investigation.py`)

**Purpose**: Build comprehensive timelines for incident investigation

**Key Components**:
- `TimelineAnalyzer`: Analyzes event timelines for incident investigation
- `build_incident_timeline()`: Creates timeline with logs, alerts, and threat intelligence
- Event correlation across multiple data sources
- Visual timeline display with severity indicators

**Usage**:
```python
from monitoring.investigation import TimelineAnalyzer

analyzer = TimelineAnalyzer()
timeline = analyzer.build_incident_timeline(incident_id)
```

### 2. Case Management (`investigation.py`)

**Purpose**: Manage investigation cases with notes and evidence

**Key Components**:
- `CaseManager`: Manages investigation cases and evidence
- `create_case()`: Create new investigation cases
- `add_case_note()`: Add collaborative notes to cases
- `collect_evidence()`: Track evidence collection

**Usage**:
```python
from monitoring.investigation import CaseManager

case_manager = CaseManager()
case_data = case_manager.create_case(incident_id, analyst, title)
case_manager.add_case_note(incident_id, note, analyst)
```

### 3. Forensic Data Collection (`investigation.py`)

**Purpose**: Collect forensic evidence for incident investigation

**Key Components**:
- `ForensicCollector`: Collects forensic data for incident investigation
- `collect_network_evidence()`: Collect network-related evidence
- `collect_user_activity_evidence()`: Collect user activity evidence
- Pattern analysis for port scanning, connection patterns, etc.

**Usage**:
```python
from monitoring.investigation import ForensicCollector

collector = ForensicCollector()
network_evidence = collector.collect_network_evidence(source_ip, hours=24)
user_evidence = collector.collect_user_activity_evidence(user, hours=24)
```

### 4. Playbook Engine (`playbook_engine.py`)

**Purpose**: Execute automated incident response workflows

**Key Components**:
- `PlaybookEngine`: Engine for executing automated incident response playbooks
- Pre-defined playbooks for different threat types
- Configurable response steps with conditions
- Integration with external security tools

**Available Playbooks**:
- **Brute Force Response**: Temporary IP blocking, evidence collection
- **SQL Injection Response**: Permanent IP blocking, critical notifications
- **Malware Response**: System isolation, memory dumps, emergency notifications
- **DDoS Response**: DDoS mitigation, resource scaling

**Usage**:
```python
from monitoring.playbook_engine import PlaybookEngine

engine = PlaybookEngine()
result = engine.execute_playbook(incident_id, 'brute_force_response')
```

### 5. Threat Intelligence Enrichment (`threat_intelligence_enrichment.py`)

**Purpose**: Enrich incidents with threat intelligence data

**Key Components**:
- `ThreatIntelligenceEnricher`: Enriches incidents and alerts with threat intelligence
- Real-time IOC matching against multiple sources
- Threat actor attribution and TTP mapping
- Risk assessment and reputation scoring

**Supported Sources**:
- AbuseIPDB for IP reputation
- VirusTotal for malware detection
- AlienVault OTX for threat intelligence
- Local threat intelligence database

**Usage**:
```python
from monitoring.threat_intelligence_enrichment import ThreatIntelligenceEnricher

enricher = ThreatIntelligenceEnricher()
enrichment_data = enricher.enrich_incident(incident_id)
```

## URL Structure

### Investigation Dashboard
- `/investigation/` - Main investigation dashboard
- `/incidents/<id>/timeline/` - Incident timeline view
- `/incidents/<id>/case/` - Case management interface
- `/incidents/<id>/forensics/` - Forensic collection interface
- `/incidents/<id>/playbook/` - Playbook execution interface
- `/incidents/<id>/intelligence/` - Threat intelligence enrichment

### API Endpoints
- `/api/incidents/<id>/timeline/` - Timeline data API
- `/api/incidents/<id>/evidence/` - Forensic evidence API
- `/api/incidents/<id>/intel/` - Threat intelligence API

## Templates

### Investigation Dashboard (`investigation_dashboard.html`)
- Overview of open cases and investigation statistics
- Quick access to recent incidents requiring investigation
- Quick action buttons for common tasks

### Incident Timeline (`incident_timeline.html`)
- Visual timeline of events with severity indicators
- Incident summary and timeline statistics
- Export and refresh capabilities
- Collapsible event details

## Integration Points

### Elasticsearch Integration
- Timeline analysis uses Elasticsearch for log retrieval
- Forensic collection integrates with existing log analysis
- Real-time event correlation

### Database Integration
- Uses existing Incident and ThreatAlert models
- Extends with case management and evidence tracking
- Caches enrichment data for performance

### External APIs
- Threat intelligence APIs (AbuseIPDB, VirusTotal, AlienVault)
- Playbook integration with security tools
- Notification systems for automated responses

## Configuration

### API Keys
Configure threat intelligence API keys in `threat_intelligence_enrichment.py`:
```python
self.api_keys = {
    'virustotal': 'your_virustotal_api_key',
    'abuseipdb': 'your_abuseipdb_api_key',
    'alienvault': 'your_alienvault_api_key'
}
```

### Playbook Configuration
Playbooks are defined in `playbook_engine.py` and can be customized:
- Add new playbooks for different threat types
- Configure response steps and conditions
- Integrate with external security tools

## Future Enhancements

### Planned Features
1. **Machine Learning Integration**
   - Behavioral analysis for anomaly detection
   - Predictive analytics for threat prediction
   - Automated triage and prioritization

2. **Advanced Forensics**
   - Memory dump analysis integration
   - File system analysis tools
   - Network packet capture analysis

3. **Enhanced Collaboration**
   - Multi-analyst case management
   - Real-time collaboration features
   - Integration with ticketing systems

4. **Compliance Features**
   - Audit trail generation
   - Compliance reporting
   - Chain of custody tracking

### Integration Opportunities
- **EDR Systems**: Integrate with endpoint detection and response
- **Firewall Management**: Automated firewall rule updates
- **SIEM Correlation**: Cross-correlate with other security tools
- **Notification Systems**: Integrate with pager duty, Slack, etc.

## Usage Examples

### Creating an Investigation Case
```python
from monitoring.investigation import CaseManager

case_manager = CaseManager()
case_data = case_manager.create_case(
    incident_id=123,
    assigned_analyst="analyst1",
    case_title="SQL Injection Investigation"
)
```

### Executing a Response Playbook
```python
from monitoring.playbook_engine import PlaybookEngine

engine = PlaybookEngine()
result = engine.execute_playbook(
    incident_id=123,
    playbook_name='sql_injection_response'
)
```

### Enriching with Threat Intelligence
```python
from monitoring.threat_intelligence_enrichment import ThreatIntelligenceEnricher

enricher = ThreatIntelligenceEnricher()
enrichment = enricher.enrich_incident(incident_id=123)
print(f"Risk Score: {enrichment['risk_assessment']['risk_score']}")
```

## Security Considerations

1. **Access Control**: All investigation features require authentication
2. **Data Privacy**: Evidence collection respects data privacy policies
3. **Audit Logging**: All actions are logged for compliance
4. **API Security**: External API calls use secure authentication
5. **Data Retention**: Configure appropriate data retention policies

## Performance Considerations

1. **Caching**: Threat intelligence results are cached for 1 hour
2. **Pagination**: Large datasets are paginated for performance
3. **Background Processing**: Heavy operations can be moved to background tasks
4. **Database Optimization**: Use appropriate indexes for query performance 