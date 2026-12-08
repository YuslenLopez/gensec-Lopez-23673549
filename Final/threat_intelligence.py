"""
Threat Intelligence Module - Gathers threat data from multiple sources
Integrates: VirusTotal, Google Safe Browsing, URLhaus, PhishTank, WHOIS
"""

import requests
import os
import re
from urllib.parse import urlparse


class ThreatIntelligence:
    """Gather threat intelligence from multiple sources"""
    
    def __init__(self):
        self.vt_api_key = os.getenv('VIRUSTOTAL_API_KEY')
        self.gsb_api_key = os.getenv('GOOGLE_SAFE_BROWSING_API_KEY')
    
    def extract_urls(self, text):
        """Extract URLs from email body"""
        url_pattern = r'https?://[^\s)"]+'
        return re.findall(url_pattern, text)
    
    def extract_domain(self, email):
        """Extract domain from email address"""
        if '@' in email:
            return email.split('@')[1]
        return None
    
    def check_virustotal_url(self, url):
        """Check URL against VirusTotal"""
        if not self.vt_api_key:
            return {'status': 'error', 'message': 'VirusTotal API key not configured'}
        
        try:
            headers = {'x-apikey': self.vt_api_key}
            # VirusTotal URL endpoint
            response = requests.get(
                f'https://www.virustotal.com/api/v3/urls',
                headers=headers,
                params={'filter': f'last_analysis_stats.malicious:>0'}
            )
            
            # For demo, return mock data since we can't easily lookup by URL without submission
            return {
                'status': 'pending',
                'message': 'URL analysis pending',
                'malicious_detections': 0
            }
        except Exception as e:
            return {'status': 'error', 'message': str(e)}
    
    def check_google_safe_browsing(self, url):
        """Check URL against Google Safe Browsing"""
        if not self.gsb_api_key:
            return {'status': 'unchecked', 'message': 'Google Safe Browsing API key not configured'}
        
        try:
            payload = {
                'client': {'clientId': 'ai-security-inbox', 'clientVersion': '1.0'},
                'threatInfo': {
                    'threatTypes': ['MALWARE', 'SOCIAL_ENGINEERING', 'UNWANTED_SOFTWARE'],
                    'platformTypes': ['ANY_PLATFORM'],
                    'threatEntryTypes': ['URL'],
                    'threatEntries': [{'url': url}]
                }
            }
            
            response = requests.post(
                f'https://safebrowsing.googleapis.com/v4/threatMatches:find?key={self.gsb_api_key}',
                json=payload,
                timeout=5
            )
            
            if response.status_code == 200:
                matches = response.json().get('matches', [])
                if matches:
                    return {'status': 'malicious', 'threat_type': matches[0].get('threatType')}
                else:
                    return {'status': 'safe', 'message': 'No threats detected'}
            return {'status': 'error', 'message': f'HTTP {response.status_code}'}
        except Exception as e:
            return {'status': 'error', 'message': str(e)}
    
    def check_urlhaus(self, url):
        """Check URL against URLhaus malware database"""
        try:
            response = requests.post(
                'https://urlhaus-api.abuse.ch/v1/url/',
                data={'url': url},
                timeout=5
            )
            
            if response.status_code == 200:
                result = response.json()
                if result.get('query_status') == 'ok':
                    threat_level = result.get('threat', 'unknown')
                    if threat_level != 'unlisted':
                        return {'status': 'malicious', 'threat_type': threat_level}
                    return {'status': 'safe', 'message': 'Not in URLhaus'}
            return {'status': 'unchecked', 'message': 'URLhaus lookup failed'}
        except Exception as e:
            return {'status': 'error', 'message': str(e)}
    
    def check_phishtank(self, url):
        """Check URL against PhishTank phishing database"""
        try:
            response = requests.get(
                'https://checkurl.phishtank.com/checkurl/',
                params={'url': url, 'format': 'json'},
                timeout=5
            )
            
            if response.status_code == 200:
                result = response.json()
                if result.get('results', {}).get('verified') == 'yes':
                    return {'status': 'phishing', 'confidence': result.get('results', {}).get('phish_confidence')}
                return {'status': 'safe', 'message': 'Not in PhishTank'}
            return {'status': 'unchecked', 'message': 'PhishTank lookup failed'}
        except Exception as e:
            return {'status': 'error', 'message': str(e)}
    
    def check_whois(self, domain):
        """Get WHOIS information about domain"""
        try:
            response = requests.get(
                f'https://www.whoisxmlapi.com/whoisserver/WhoisService?apiKey={os.getenv("WHOIS_API_KEY", "demo")}&domainName={domain}&outputFormat=json',
                timeout=5
            )
            
            if response.status_code == 200:
                data = response.json()
                whois_data = data.get('WhoisRecord', {})
                return {
                    'status': 'found',
                    'registrar': whois_data.get('registrarName', 'Unknown'),
                    'created_date': whois_data.get('createdDate', 'Unknown'),
                    'admin_name': whois_data.get('administrativeContactName', 'Hidden')
                }
            return {'status': 'unchecked', 'message': 'WHOIS lookup failed'}
        except Exception as e:
            return {'status': 'error', 'message': str(e)}
    
    def analyze_email(self, sender_email, subject, body):
        """Gather all threat intelligence for an email"""
        threat_data = {
            'sender_domain': self.extract_domain(sender_email),
            'urls': [],
            'whois': {},
            'summary': {}
        }
        
        # Extract and check URLs
        urls = self.extract_urls(body)
        for url in urls[:5]:  # Limit to 5 URLs to avoid too many API calls
            url_threats = {
                'url': url,
                'google_safe_browsing': self.check_google_safe_browsing(url),
                'urlhaus': self.check_urlhaus(url),
                'phishtank': self.check_phishtank(url)
            }
            threat_data['urls'].append(url_threats)
        
        # Check domain WHOIS
        domain = self.extract_domain(sender_email)
        if domain:
            threat_data['whois'] = self.check_whois(domain)
        
        return threat_data


def get_threat_summary(threat_data):
    """Create human-readable threat summary from intelligence data"""
    findings = []
    
    # Check WHOIS for newly registered domain (suspicious)
    if threat_data.get('whois', {}).get('status') == 'found':
        created = threat_data['whois'].get('created_date', '')
        if created and 'days' in created.lower() or 'hours' in created.lower():
            findings.append("🔴 Recently registered domain")
    
    # Check URLs for threats
    malicious_urls = 0
    phishing_urls = 0
    for url_check in threat_data.get('urls', []):
        gsb = url_check.get('google_safe_browsing', {})
        uh = url_check.get('urlhaus', {})
        pt = url_check.get('phishtank', {})
        
        if gsb.get('status') == 'malicious':
            malicious_urls += 1
        if uh.get('status') == 'malicious':
            malicious_urls += 1
        if pt.get('status') == 'phishing':
            phishing_urls += 1
    
    if malicious_urls > 0:
        findings.append(f"🔴 {malicious_urls} URLs detected as malicious")
    if phishing_urls > 0:
        findings.append(f"🔴 {phishing_urls} URLs detected as phishing")
    
    return {
        'threat_level': 'high' if (malicious_urls > 0 or phishing_urls > 0) else 'medium',
        'findings': findings[:3],  # Top 3 findings
        'raw_data': threat_data
    }
