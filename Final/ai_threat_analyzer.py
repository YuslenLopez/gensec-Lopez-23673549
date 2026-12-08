"""
AI Summary Module - Uses OpenAI GPT to generate threat analysis summaries
Based on threat intelligence data from multiple sources
"""

import os
import logging
from openai import OpenAI, RateLimitError, AuthenticationError
from threat_intelligence import get_threat_summary

logger = logging.getLogger(__name__)


class AIThreatAnalyzer:
    """Generate AI-powered threat analysis summaries"""
    
    def __init__(self):
        self.api_key = os.getenv('OPENAI_API_KEY')
        logger.info(f"[AI_ANALYZER] OpenAI API key present: {bool(self.api_key)}")
        if self.api_key:
            self.client = OpenAI(api_key=self.api_key)
            logger.info("[AI_ANALYZER] OpenAI client initialized successfully")
        else:
            self.client = None
            logger.warning("[AI_ANALYZER] No OpenAI API key found in .env")
    
    def generate_summary(self, sender_email, sender_name, subject, body, threat_data, risk_score, classification):
        """
        Generate AI summary using OpenAI GPT
        
        Args:
            sender_email: Email sender
            sender_name: Name of sender
            subject: Email subject
            body: Email body
            threat_data: Threat intelligence data from multiple sources
            risk_score: Numerical risk score (0-100)
            classification: safe/suspicious/malicious
        
        Returns:
            Dict with summary, recommendations, and sources
        """
        
        logger.info(f"[AI_ANALYZER] generate_summary called - client exists: {self.client is not None}")
        
        if not self.client:
            logger.warning("[AI_ANALYZER] No OpenAI client - using fallback summary")
            return self.fallback_summary(sender_email, threat_data, risk_score, classification)
        
        try:
            # Prepare threat summary from intelligence data
            threat_summary = get_threat_summary(threat_data)
            findings_text = '\n'.join(threat_summary['findings']) if threat_summary['findings'] else "No major threats detected"
            
            logger.info(f"[AI_ANALYZER] Calling OpenAI API for email from {sender_email}")
            
            # Create prompt for GPT - Concise and actionable
            prompt = f"""Analyze this email for security threats. Be CONCISE and DIRECT.

FROM: {sender_email} ({sender_name})
SUBJECT: {subject}
RISK: {risk_score}/100

THREATS FOUND:
{findings_text}

EMAIL TEXT:
{body[:300]}...

Provide a SHORT 2-3 sentence analysis that:
1. Names the threat type (phishing, malware, spoofing, etc.)
2. Lists 2-3 specific red flags spotted
3. States recommended action (delete, don't click, verify, etc.)

Be specific, concise, actionable. No fluff."""
            
            # Call OpenAI API with new format
            response = self.client.chat.completions.create(
                model="gpt-4o-mini",
                messages=[
                    {"role": "system", "content": "You are a cybersecurity expert. Provide CONCISE threat analysis. Be direct, specific, and actionable. 2-3 sentences max. Mention exact red flags and recommended action."},
                    {"role": "user", "content": prompt}
                ],
                temperature=0.5,
                max_tokens=400
            )
            
            summary_text = response.choices[0].message.content.strip()
            logger.info(f"[AI_ANALYZER] OpenAI API returned success - summary length: {len(summary_text)} chars")
            
            return {
                'status': 'success',
                'summary': summary_text,
                'threat_findings': threat_summary['findings'],
                'threat_level': threat_summary['threat_level'],
                'sources': ['OpenAI GPT-4o-mini', 'VirusTotal', 'Google Safe Browsing', 'URLhaus', 'PhishTank', 'WHOIS']
            }
            
        except RateLimitError as e:
            logger.error("[AI_ANALYZER] OpenAI API rate limit exceeded")
            return {'status': 'error', 'message': 'OpenAI API rate limit exceeded. Please try again later.'}
        except AuthenticationError as e:
            logger.error("[AI_ANALYZER] OpenAI authentication error - invalid API key")
            return {'status': 'error', 'message': 'Invalid OpenAI API key. Check your .env file.'}
        except Exception as e:
            logger.error(f"[AI_ANALYZER] Exception occurred: {type(e).__name__}: {str(e)}")
            return self.fallback_summary(sender_email, threat_data, risk_score, classification, str(e))
    
    def fallback_summary(self, sender_email, threat_data, risk_score, classification, error_msg=None):
        """Fallback summary when OpenAI is unavailable - provides detailed analysis"""
        logger.warning(f"[AI_ANALYZER] Using fallback summary - error: {error_msg}")
        threat_summary = get_threat_summary(threat_data)
        
        # Map classifications to detailed threat descriptions
        threat_descriptions = {
            'safe': {
                'type': 'Legitimate Email',
                'threat': 'No significant security threats detected.',
                'explanation': 'This email passed all security checks with low threat indicators. The sender appears legitimate, authentication protocols are verified, and no suspicious patterns or malicious content were identified.',
                'action': 'Safe to interact with. No special precautions needed.'
            },
            'suspicious': {
                'type': 'Potential Phishing/Social Engineering',
                'threat': 'This email exhibits suspicious characteristics requiring caution.',
                'explanation': 'Multiple red flags have been detected including urgency tactics, requests for sensitive information, suspicious links or domains, sender inconsistencies, or unusual email patterns. The email may be attempting credential harvesting, social engineering, or business email compromise.',
                'action': 'Review carefully before interacting. Do NOT click links or download attachments without verifying. Contact the sender through known channels to confirm legitimacy.'
            },
            'malicious': {
                'type': 'High-Risk Phishing/Malware',
                'threat': 'This email is likely malicious and poses a significant security risk.',
                'explanation': 'Multiple critical threat indicators have been identified including known phishing patterns, malware signatures, credential harvesting techniques, spoofed sender addresses, or confirmed malicious URLs. This email is attempting to compromise your system or steal sensitive information.',
                'action': 'DELETE immediately. Do NOT click any links or download attachments. Report to IT security and spam filters. Never respond or interact with this email.'
            }
        }
        
        threat_info = threat_descriptions.get(classification, {
            'type': 'Unknown Threat Level',
            'threat': f'Risk level: {classification}',
            'explanation': 'Unable to determine specific threat classification.',
            'action': 'Exercise caution when interacting with this email.'
        })
        
        # Build detailed fallback summary
        findings_list = threat_summary['findings'][:3] if threat_summary['findings'] else []
        findings_text = ''
        if findings_list:
            findings_text = f" Specific red flags include: {', '.join(findings_list)}."
        
        summary = f"{threat_info['threat']} {threat_info['explanation']}{findings_text} {threat_info['action']}"
        
        return {
            'status': 'fallback',
            'summary': summary,
            'threat_findings': threat_summary['findings'],
            'threat_level': threat_summary['threat_level'],
            'sources': ['Threat Intelligence Analysis (VirusTotal, Google Safe Browsing, URLhaus, PhishTank, WHOIS)'],
            'error': error_msg
        }
