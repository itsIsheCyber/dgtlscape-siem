import json
import logging
from datetime import datetime, timedelta
from django.utils import timezone
from django.db import transaction
from typing import List, Dict, Any, Optional
from .models import Incident, IncidentResponse, BlockedIP, ThreatType, IncidentSeverity
from .investigation import ForensicCollector, TimelineAnalyzer

logger = logging.getLogger(__name__)


class PlaybookEngine:
    """Engine for executing automated incident response playbooks"""
    
    def __init__(self):
        self.forensic_collector = ForensicCollector()
        self.timeline_analyzer = TimelineAnalyzer()
        self.playbooks = self._load_playbooks()
    
    def _load_playbooks(self) -> Dict[str, Dict[str, Any]]:
        """Load available playbooks"""
        return {
            'brute_force_response': {
                'name': 'Brute Force Response',
                'description': 'Automated response to brute force attacks',
                'triggers': ['brute_force'],
                'severity_threshold': 'medium',
                'steps': [
                    {
                        'name': 'collect_evidence',
                        'action': 'collect_network_evidence',
                        'parameters': {'hours': 24},
                        'required': True
                    },
                    {
                        'name': 'block_ip_temporary',
                        'action': 'block_ip',
                        'parameters': {'duration_hours': 24, 'reason': 'Brute force attack'},
                        'required': True
                    },
                    {
                        'name': 'notify_security_team',
                        'action': 'send_notification',
                        'parameters': {'recipients': ['security@company.com'], 'priority': 'medium'},
                        'required': False
                    },
                    {
                        'name': 'create_incident',
                        'action': 'create_incident',
                        'parameters': {'auto_assign': True},
                        'required': True
                    }
                ]
            },
            'sql_injection_response': {
                'name': 'SQL Injection Response',
                'description': 'Automated response to SQL injection attempts',
                'triggers': ['sql_injection'],
                'severity_threshold': 'high',
                'steps': [
                    {
                        'name': 'immediate_block',
                        'action': 'block_ip',
                        'parameters': {'duration_hours': 0, 'reason': 'SQL injection attempt', 'permanent': True},
                        'required': True
                    },
                    {
                        'name': 'collect_forensic_data',
                        'action': 'collect_network_evidence',
                        'parameters': {'hours': 48},
                        'required': True
                    },
                    {
                        'name': 'critical_notification',
                        'action': 'send_notification',
                        'parameters': {'recipients': ['security@company.com', 'oncall@company.com'], 'priority': 'critical'},
                        'required': True
                    },
                    {
                        'name': 'isolate_affected_systems',
                        'action': 'isolate_systems',
                        'parameters': {'isolation_level': 'network'},
                        'required': False
                    }
                ]
            },
            'malware_response': {
                'name': 'Malware Communication Response',
                'description': 'Automated response to malware communication',
                'triggers': ['malware_communication'],
                'severity_threshold': 'critical',
                'steps': [
                    {
                        'name': 'immediate_isolation',
                        'action': 'isolate_systems',
                        'parameters': {'isolation_level': 'complete'},
                        'required': True
                    },
                    {
                        'name': 'permanent_block',
                        'action': 'block_ip',
                        'parameters': {'duration_hours': 0, 'reason': 'Malware communication', 'permanent': True},
                        'required': True
                    },
                    {
                        'name': 'collect_memory_dumps',
                        'action': 'collect_system_evidence',
                        'parameters': {'include_memory': True, 'include_disk': True},
                        'required': True
                    },
                    {
                        'name': 'emergency_notification',
                        'action': 'send_notification',
                        'parameters': {'recipients': ['security@company.com', 'management@company.com'], 'priority': 'emergency'},
                        'required': True
                    }
                ]
            },
            'ddos_response': {
                'name': 'DDoS Attack Response',
                'description': 'Automated response to DDoS attacks',
                'triggers': ['ddos_attack'],
                'severity_threshold': 'high',
                'steps': [
                    {
                        'name': 'activate_ddos_protection',
                        'action': 'activate_ddos_mitigation',
                        'parameters': {'protection_level': 'aggressive'},
                        'required': True
                    },
                    {
                        'name': 'block_attack_ips',
                        'action': 'block_ip',
                        'parameters': {'duration_hours': 48, 'reason': 'DDoS attack'},
                        'required': True
                    },
                    {
                        'name': 'scale_infrastructure',
                        'action': 'scale_resources',
                        'parameters': {'scale_factor': 2},
                        'required': False
                    },
                    {
                        'name': 'notify_network_team',
                        'action': 'send_notification',
                        'parameters': {'recipients': ['network@company.com'], 'priority': 'high'},
                        'required': True
                    }
                ]
            }
        }
    
    def execute_playbook(self, incident_id: int, playbook_name: str = None) -> Dict[str, Any]:
        """Execute a playbook for an incident"""
        try:
            incident = Incident.objects.get(id=incident_id)
            
            # Determine playbook if not specified
            if not playbook_name:
                playbook_name = self._determine_playbook(incident)
            
            if playbook_name not in self.playbooks:
                raise ValueError(f"Playbook {playbook_name} not found")
            
            playbook = self.playbooks[playbook_name]
            
            # Check if playbook is appropriate for this incident
            if not self._validate_playbook(incident, playbook):
                raise ValueError(f"Playbook {playbook_name} is not appropriate for this incident")
            
            # Execute playbook steps
            execution_results = []
            for step in playbook['steps']:
                try:
                    result = self._execute_step(incident, step)
                    execution_results.append({
                        'step_name': step['name'],
                        'action': step['action'],
                        'success': result['success'],
                        'result': result['data'],
                        'error': result.get('error')
                    })
                    
                    # Stop execution if required step fails
                    if not result['success'] and step.get('required', False):
                        break
                        
                except Exception as e:
                    logger.error(f"Error executing step {step['name']}: {str(e)}")
                    execution_results.append({
                        'step_name': step['name'],
                        'action': step['action'],
                        'success': False,
                        'error': str(e)
                    })
                    
                    if step.get('required', False):
                        break
            
            # Log playbook execution
            self._log_playbook_execution(incident, playbook_name, execution_results)
            
            return {
                'playbook_name': playbook_name,
                'incident_id': incident_id,
                'execution_time': timezone.now(),
                'steps_executed': len(execution_results),
                'successful_steps': len([r for r in execution_results if r['success']]),
                'results': execution_results
            }
            
        except Exception as e:
            logger.error(f"Error executing playbook: {str(e)}")
            return {'error': str(e)}
    
    def _determine_playbook(self, incident: Incident) -> str:
        """Determine the appropriate playbook for an incident"""
        threat_type = incident.threat_type
        
        # Map threat types to playbooks
        playbook_mapping = {
            ThreatType.BRUTE_FORCE: 'brute_force_response',
            ThreatType.SQL_INJECTION: 'sql_injection_response',
            ThreatType.MALWARE_COMMUNICATION: 'malware_response',
            ThreatType.DDOS_ATTACK: 'ddos_response'
        }
        
        return playbook_mapping.get(threat_type, 'brute_force_response')
    
    def _validate_playbook(self, incident: Incident, playbook: Dict[str, Any]) -> bool:
        """Validate if a playbook is appropriate for an incident"""
        # Check if incident type matches playbook triggers
        if incident.threat_type not in playbook['triggers']:
            return False
        
        # Check severity threshold
        severity_levels = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
        incident_severity = severity_levels.get(incident.severity, 1)
        required_severity = severity_levels.get(playbook['severity_threshold'], 1)
        
        return incident_severity >= required_severity
    
    def _execute_step(self, incident: Incident, step: Dict[str, Any]) -> Dict[str, Any]:
        """Execute a single playbook step"""
        action = step['action']
        parameters = step.get('parameters', {})
        
        try:
            if action == 'collect_network_evidence':
                return self._collect_network_evidence(incident, parameters)
            elif action == 'block_ip':
                return self._block_ip(incident, parameters)
            elif action == 'send_notification':
                return self._send_notification(incident, parameters)
            elif action == 'create_incident':
                return self._create_incident(incident, parameters)
            elif action == 'isolate_systems':
                return self._isolate_systems(incident, parameters)
            elif action == 'collect_system_evidence':
                return self._collect_system_evidence(incident, parameters)
            elif action == 'activate_ddos_mitigation':
                return self._activate_ddos_mitigation(incident, parameters)
            elif action == 'scale_resources':
                return self._scale_resources(incident, parameters)
            else:
                return {'success': False, 'error': f'Unknown action: {action}'}
                
        except Exception as e:
            return {'success': False, 'error': str(e)}
    
    def _collect_network_evidence(self, incident: Incident, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Collect network evidence"""
        hours = parameters.get('hours', 24)
        evidence = self.forensic_collector.collect_network_evidence(incident.source_ip, hours)
        
        return {
            'success': True,
            'data': {
                'evidence_type': 'network',
                'collection_time': evidence['collection_time'],
                'total_connections': evidence['total_connections']
            }
        }
    
    def _block_ip(self, incident: Incident, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Block an IP address"""
        duration_hours = parameters.get('duration_hours', 24)
        reason = parameters.get('reason', 'Automated block')
        permanent = parameters.get('permanent', False)
        
        if permanent:
            blocked_until = None
        else:
            blocked_until = timezone.now() + timedelta(hours=duration_hours)
        
        BlockedIP.objects.update_or_create(
            ip_address=incident.source_ip,
            defaults={
                'reason': reason,
                'blocked_until': blocked_until,
                'incident': incident
            }
        )
        
        return {
            'success': True,
            'data': {
                'ip_address': incident.source_ip,
                'blocked_until': blocked_until,
                'permanent': permanent
            }
        }
    
    def _send_notification(self, incident: Incident, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Send notification"""
        recipients = parameters.get('recipients', [])
        priority = parameters.get('priority', 'medium')
        
        # This would integrate with your notification system
        # For now, just log the notification
        logger.info(f"Notification sent to {recipients} with priority {priority} for incident {incident.id}")
        
        return {
            'success': True,
            'data': {
                'recipients': recipients,
                'priority': priority,
                'sent_at': timezone.now()
            }
        }
    
    def _create_incident(self, incident: Incident, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Create a new incident (usually for escalation)"""
        # This would create a new incident for escalation
        # For now, just log the action
        logger.info(f"Incident creation requested for incident {incident.id}")
        
        return {
            'success': True,
            'data': {
                'action': 'incident_created',
                'timestamp': timezone.now()
            }
        }
    
    def _isolate_systems(self, incident: Incident, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Isolate affected systems"""
        isolation_level = parameters.get('isolation_level', 'network')
        
        # This would integrate with your network isolation system
        logger.info(f"System isolation requested at level {isolation_level} for incident {incident.id}")
        
        return {
            'success': True,
            'data': {
                'isolation_level': isolation_level,
                'timestamp': timezone.now()
            }
        }
    
    def _collect_system_evidence(self, incident: Incident, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Collect system evidence"""
        include_memory = parameters.get('include_memory', False)
        include_disk = parameters.get('include_disk', False)
        
        # This would integrate with your forensic collection tools
        logger.info(f"System evidence collection requested for incident {incident.id}")
        
        return {
            'success': True,
            'data': {
                'include_memory': include_memory,
                'include_disk': include_disk,
                'timestamp': timezone.now()
            }
        }
    
    def _activate_ddos_mitigation(self, incident: Incident, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Activate DDoS mitigation"""
        protection_level = parameters.get('protection_level', 'standard')
        
        # This would integrate with your DDoS protection system
        logger.info(f"DDoS mitigation activated at level {protection_level} for incident {incident.id}")
        
        return {
            'success': True,
            'data': {
                'protection_level': protection_level,
                'timestamp': timezone.now()
            }
        }
    
    def _scale_resources(self, incident: Incident, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Scale infrastructure resources"""
        scale_factor = parameters.get('scale_factor', 1)
        
        # This would integrate with your infrastructure scaling system
        logger.info(f"Resource scaling requested with factor {scale_factor} for incident {incident.id}")
        
        return {
            'success': True,
            'data': {
                'scale_factor': scale_factor,
                'timestamp': timezone.now()
            }
        }
    
    def _log_playbook_execution(self, incident: Incident, playbook_name: str, results: List[Dict[str, Any]]) -> None:
        """Log playbook execution"""
        IncidentResponse.objects.create(
            incident=incident,
            action_taken=f"PLAYBOOK_EXECUTION_{playbook_name.upper()}",
            description=f"Executed playbook {playbook_name} with {len(results)} steps",
            automated=True,
            success=all(r['success'] for r in results)
        )
    
    def get_available_playbooks(self) -> List[Dict[str, Any]]:
        """Get list of available playbooks"""
        return [
            {
                'name': name,
                'display_name': playbook['name'],
                'description': playbook['description'],
                'triggers': playbook['triggers'],
                'severity_threshold': playbook['severity_threshold']
            }
            for name, playbook in self.playbooks.items()
        ] 