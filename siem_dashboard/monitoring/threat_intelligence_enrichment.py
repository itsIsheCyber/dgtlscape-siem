import json
import logging
import requests
from datetime import datetime, timedelta
from django.utils import timezone
from django.core.cache import cache
from typing import List, Dict, Any, Optional
from .models import ThreatIntelligence, Incident, ThreatAlert, ThreatType

logger = logging.getLogger(__name__)    


class ThreatIntelligenceEnricher:
    """Enriches incidents and alerts with threat intelligence data"""
    
    def __init__(self):
        self.cache_timeout = 3600  # 1 hour cache
        self.api_keys = self._load_api_keys()
    
    def _load_api_keys(self) -> Dict[str, str]:
        """Load API keys for external threat intelligence services"""
        # In production, these should be stored securely
        return {
            'virustotal': 'your_virustotal_api_key',
            'abuseipdb': 'your_abuseipdb_api_key',
            'alienvault': 'your_alienvault_api_key'
        }
    
    def enrich_incident(self, incident_id: int) -> Dict[str, Any]:
        """Enrich an incident with threat intelligence data"""
        try:
            incident = Incident.objects.get(id=incident_id)
            
            enrichment_data = {
                'incident_id': incident_id,
                'enrichment_time': timezone.now(),
                'source_ip_intelligence': self._enrich_ip(incident.source_ip),
                'threat_actor_attribution': self._attribute_threat_actor(incident),
                'ttp_mapping': self._map_ttps(incident),
                'campaign_analysis': self._analyze_campaign(incident),
                'risk_assessment': self._assess_risk(incident)
            }
            
            # Cache enrichment results
            cache_key = f"intel_enrichment_{incident_id}"
            cache.set(cache_key, enrichment_data, timeout=self.cache_timeout)
            
            return enrichment_data
            
        except Incident.DoesNotExist:
            return {'error': 'Incident not found'}
    
    def enrich_alert(self, alert_id: int) -> Dict[str, Any]:
        """Enrich a threat alert with intelligence data"""
        try:
            alert = ThreatAlert.objects.get(id=alert_id)
            
            enrichment_data = {
                'alert_id': alert_id,
                'enrichment_time': timezone.now(),
                'source_ip_intelligence': self._enrich_ip(alert.source_ip),
                'reputation_score': self._calculate_reputation_score(alert.source_ip),
                'related_threats': self._find_related_threats(alert),
                'historical_context': self._get_historical_context(alert.source_ip)
            }
            
            return enrichment_data
            
        except ThreatAlert.DoesNotExist:
            return {'error': 'Alert not found'}
    
    def _enrich_ip(self, ip_address: str) -> Dict[str, Any]:
        """Enrich an IP address with threat intelligence"""
        if not ip_address:
            return {}
        
        # Check cache first
        cache_key = f"ip_enrichment_{ip_address}"
        cached_data = cache.get(cache_key)
        if cached_data:
            return cached_data
        
        enrichment_data = {
            'ip_address': ip_address,
            'reputation_sources': {},
            'threat_indicators': [],
            'geolocation': {},
            'asn_info': {},
            'last_updated': timezone.now()
        }
        
        # Get data from multiple sources
        enrichment_data['reputation_sources'] = self._get_reputation_data(ip_address)
        enrichment_data['threat_indicators'] = self._get_threat_indicators(ip_address)
        enrichment_data['geolocation'] = self._get_geolocation(ip_address)
        enrichment_data['asn_info'] = self._get_asn_info(ip_address)
        
        # Cache the results
        cache.set(cache_key, enrichment_data, timeout=self.cache_timeout)
        
        return enrichment_data
    
    def _get_reputation_data(self, ip_address: str) -> Dict[str, Any]:
        """Get reputation data from multiple sources"""
        reputation_data = {}
        
        # AbuseIPDB
        try:
            abuse_data = self._query_abuseipdb(ip_address)
            if abuse_data:
                reputation_data['abuseipdb'] = abuse_data
        except Exception as e:
            logger.error(f"Error querying AbuseIPDB: {str(e)}")
        
        # VirusTotal
        try:
            vt_data = self._query_virustotal(ip_address)
            if vt_data:
                reputation_data['virustotal'] = vt_data
        except Exception as e:
            logger.error(f"Error querying VirusTotal: {str(e)}")
        
        # AlienVault OTX
        try:
            otx_data = self._query_alienvault(ip_address)
            if otx_data:
                reputation_data['alienvault'] = otx_data
        except Exception as e:
            logger.error(f"Error querying AlienVault: {str(e)}")
        
        return reputation_data
    
    def _query_abuseipdb(self, ip_address: str) -> Dict[str, Any]:
        """Query AbuseIPDB for IP reputation"""
        api_key = self.api_keys.get('abuseipdb')
        if not api_key:
            return {}
        
        url = f"https://api.abuseipdb.com/api/v2/check"
        params = {
            'ipAddress': ip_address,
            'maxAgeInDays': '90'
        }
        headers = {
            'Accept': 'application/json',
            'Key': api_key
        }
        
        try:
            response = requests.get(url, params=params, headers=headers)
            if response.status_code == 200:
                data = response.json()
                return {
                    'abuse_confidence': data['data']['abuseConfidenceScore'],
                    'country_code': data['data']['countryCode'],
                    'usage_type': data['data']['usageType'],
                    'is_public': data['data']['isPublic']
                }
        except Exception as e:
            logger.error(f"AbuseIPDB query failed: {str(e)}")
        
        return {}
    
    def _query_virustotal(self, ip_address: str) -> Dict[str, Any]:
        """Query VirusTotal for IP reputation"""
        api_key = self.api_keys.get('virustotal')
        if not api_key:
            return {}
        
        url = f"https://www.virustotal.com/vtapi/v2/ip-address/report"
        params = {
            'apikey': api_key,
            'ip': ip_address
        }
        
        try:
            response = requests.get(url, params=params)
            if response.status_code == 200:
                data = response.json()
                return {
                    'positives': data.get('positives', 0),
                    'total': data.get('total', 0),
                    'detection_ratio': data.get('positives', 0) / max(data.get('total', 1), 1),
                    'categories': data.get('categories', {}),
                    'as_owner': data.get('as_owner', '')
                }
        except Exception as e:
            logger.error(f"VirusTotal query failed: {str(e)}")
        
        return {}
    
    def _query_alienvault(self, ip_address: str) -> Dict[str, Any]:
        """Query AlienVault OTX for threat intelligence"""
        api_key = self.api_keys.get('alienvault')
        if not api_key:
            return {}
        
        url = f"https://otx.alienvault.com/api/v1/indicators/IPv4/{ip_address}/general"
        headers = {
            'X-OTX-API-KEY': api_key
        }
        
        try:
            response = requests.get(url, headers=headers)
            if response.status_code == 200:
                data = response.json()
                return {
                    'pulse_count': data.get('pulse_info', {}).get('count', 0),
                    'reputation': data.get('reputation', 0),
                    'country_name': data.get('country_name', ''),
                    'city': data.get('city', ''),
                    'asn': data.get('asn', '')
                }
        except Exception as e:
            logger.error(f"AlienVault query failed: {str(e)}")
        
        return {}
    
    def _get_threat_indicators(self, ip_address: str) -> List[Dict[str, Any]]:
        """Get threat indicators for an IP"""
        indicators = []
        
        # Get from local threat intelligence database
        local_intel = ThreatIntelligence.objects.filter(
            ioc_type='ip',
            value=ip_address,
            is_active=True
        )
        
        for intel in local_intel:
            indicators.append({
                'type': intel.threat_type,
                'confidence': intel.confidence,
                'source': intel.source,
                'description': intel.description,
                'first_seen': intel.first_seen
            })
        
        return indicators
    
    def _get_geolocation(self, ip_address: str) -> Dict[str, Any]:
        """Get geolocation information for an IP"""
        # This would integrate with a geolocation service
        # For now, return mock data
        return {
            'country': 'Unknown',
            'city': 'Unknown',
            'latitude': 0,
            'longitude': 0
        }
    
    def _get_asn_info(self, ip_address: str) -> Dict[str, Any]:
        """Get ASN information for an IP"""
        # This would integrate with an ASN lookup service
        return {
            'asn': 'Unknown',
            'as_name': 'Unknown',
            'as_description': 'Unknown'
        }
    
    def _attribute_threat_actor(self, incident: Incident) -> Dict[str, Any]:
        """Attribute threat actor based on incident characteristics"""
        attribution_data = {
            'confidence': 0,
            'threat_actors': [],
            'indicators': [],
            'ttps': []
        }
        
        # Analyze incident characteristics
        if incident.threat_type == ThreatType.SQL_INJECTION:
            attribution_data['threat_actors'].append({
                'name': 'SQL Injection Group',
                'confidence': 70,
                'indicators': ['SQL injection patterns', 'Automated scanning']
            })
        
        elif incident.threat_type == ThreatType.BRUTE_FORCE:
            attribution_data['threat_actors'].append({
                'name': 'Credential Harvesting Group',
                'confidence': 60,
                'indicators': ['Brute force patterns', 'Credential stuffing']
            })
        
        elif incident.threat_type == ThreatType.MALWARE_COMMUNICATION:
            attribution_data['threat_actors'].append({
                'name': 'Malware Operator',
                'confidence': 80,
                'indicators': ['C2 communication', 'Malware signatures']
            })
        
        # Calculate overall confidence
        if attribution_data['threat_actors']:
            attribution_data['confidence'] = max(
                actor['confidence'] for actor in attribution_data['threat_actors']
            )
        
        return attribution_data
    
    def _map_ttps(self, incident: Incident) -> List[Dict[str, Any]]:
        """Map incident to MITRE ATT&CK TTPs"""
        ttp_mapping = {
            ThreatType.SQL_INJECTION: [
                {'technique_id': 'T1190', 'technique_name': 'Exploit Public-Facing Application'},
                {'technique_id': 'T1059', 'technique_name': 'Command and Scripting Interpreter'}
            ],
            ThreatType.BRUTE_FORCE: [
                {'technique_id': 'T1110', 'technique_name': 'Brute Force'},
                {'technique_id': 'T1078', 'technique_name': 'Valid Accounts'}
            ],
            ThreatType.XSS: [
                {'technique_id': 'T1059', 'technique_name': 'Command and Scripting Interpreter'},
                {'technique_id': 'T1190', 'technique_name': 'Exploit Public-Facing Application'}
            ],
            ThreatType.PORT_SCAN: [
                {'technique_id': 'T1046', 'technique_name': 'Network Service Scanning'}
            ],
            ThreatType.MALWARE_COMMUNICATION: [
                {'technique_id': 'T1071', 'technique_name': 'Application Layer Protocol'},
                {'technique_id': 'T1090', 'technique_name': 'Connection Proxy'}
            ],
            ThreatType.DDOS_ATTACK: [
                {'technique_id': 'T1498', 'technique_name': 'Network Denial of Service'}
            ]
        }
        
        return ttp_mapping.get(incident.threat_type, [])
    
    def _analyze_campaign(self, incident: Incident) -> Dict[str, Any]:
        """Analyze if incident is part of a larger campaign"""
        campaign_data = {
            'is_campaign': False,
            'campaign_id': None,
            'related_incidents': [],
            'campaign_indicators': []
        }
        
        # Look for related incidents in the same time period
        time_window = incident.created_at - timedelta(hours=24)
        related_incidents = Incident.objects.filter(
            source_ip=incident.source_ip,
            created_at__gte=time_window
        ).exclude(id=incident.id)
        
        if related_incidents.count() > 0:
            campaign_data['is_campaign'] = True
            campaign_data['related_incidents'] = list(related_incidents.values(
                'id', 'title', 'threat_type', 'severity', 'created_at'
            ))
            campaign_data['campaign_indicators'].append('Multiple incidents from same IP')
        
        # Look for similar threat types
        similar_incidents = Incident.objects.filter(
            threat_type=incident.threat_type,
            created_at__gte=time_window
        ).exclude(id=incident.id)
        
        if similar_incidents.count() > 2:
            campaign_data['campaign_indicators'].append('Multiple similar threat types')
        
        return campaign_data
    
    def _assess_risk(self, incident: Incident) -> Dict[str, Any]:
        """Assess risk level based on threat intelligence"""
        risk_factors = []
        risk_score = 0
        
        # Get IP enrichment data
        ip_enrichment = self._enrich_ip(incident.source_ip)
        
        # Factor 1: Threat intelligence hits
        if ip_enrichment.get('threat_indicators'):
            risk_factors.append('IP has threat intelligence hits')
            risk_score += 30
        
        # Factor 2: Reputation scores
        reputation_data = ip_enrichment.get('reputation_sources', {})
        if reputation_data.get('abuseipdb', {}).get('abuse_confidence', 0) > 50:
            risk_factors.append('High abuse confidence score')
            risk_score += 25
        
        if reputation_data.get('virustotal', {}).get('detection_ratio', 0) > 0.1:
            risk_factors.append('High malware detection ratio')
            risk_score += 20
        
        # Factor 3: Incident severity
        severity_scores = {'low': 10, 'medium': 20, 'high': 30, 'critical': 40}
        risk_score += severity_scores.get(incident.severity, 10)
        
        # Factor 4: Threat type
        threat_type_scores = {
            ThreatType.SQL_INJECTION: 25,
            ThreatType.MALWARE_COMMUNICATION: 30,
            ThreatType.DDOS_ATTACK: 20,
            ThreatType.BRUTE_FORCE: 15
        }
        risk_score += threat_type_scores.get(incident.threat_type, 10)
        
        return {
            'risk_score': min(risk_score, 100),
            'risk_level': self._get_risk_level(risk_score),
            'risk_factors': risk_factors
        }
    
    def _get_risk_level(self, risk_score: int) -> str:
        """Convert risk score to risk level"""
        if risk_score >= 80:
            return 'critical'
        elif risk_score >= 60:
            return 'high'
        elif risk_score >= 40:
            return 'medium'
        else:
            return 'low'
    
    def _calculate_reputation_score(self, ip_address: str) -> int:
        """Calculate a reputation score for an IP"""
        if not ip_address:
            return 0
        
        score = 50  # Neutral starting point
        
        # Get enrichment data
        enrichment = self._enrich_ip(ip_address)
        
        # Adjust based on threat intelligence
        threat_indicators = enrichment.get('threat_indicators', [])
        score -= len(threat_indicators) * 10
        
        # Adjust based on reputation sources
        reputation_data = enrichment.get('reputation_sources', {})
        
        if 'abuseipdb' in reputation_data:
            abuse_score = reputation_data['abuseipdb'].get('abuse_confidence', 0)
            score -= abuse_score * 0.5
        
        if 'virustotal' in reputation_data:
            vt_ratio = reputation_data['virustotal'].get('detection_ratio', 0)
            score -= vt_ratio * 50
        
        return max(0, min(100, score))
    
    def _find_related_threats(self, alert: ThreatAlert) -> List[Dict[str, Any]]:
        """Find threats related to an alert"""
        related_threats = []
        
        # Find threats with same source IP
        same_ip_threats = ThreatAlert.objects.filter(
            source_ip=alert.source_ip
        ).exclude(id=alert.id)[:5]
        
        for threat in same_ip_threats:
            related_threats.append({
                'id': threat.id,
                'title': threat.title,
                'severity': threat.severity,
                'created_at': threat.created_at,
                'relationship': 'same_source_ip'
            })
        
        return related_threats
    
    def _get_historical_context(self, ip_address: str) -> Dict[str, Any]:
        """Get historical context for an IP"""
        if not ip_address:
            return {}
        
        # Get historical incidents
        historical_incidents = Incident.objects.filter(
            source_ip=ip_address
        ).order_by('-created_at')[:10]
        
        # Get historical alerts
        historical_alerts = ThreatAlert.objects.filter(
            source_ip=ip_address
        ).order_by('-created_at')[:10]
        
        return {
            'total_historical_incidents': historical_incidents.count(),
            'total_historical_alerts': historical_alerts.count(),
            'first_seen': historical_incidents.last().created_at if historical_incidents else None,
            'last_seen': historical_incidents.first().created_at if historical_incidents else None,
            'incident_types': list(set(inc.threat_type for inc in historical_incidents))
        } 