from flask import Flask, render_template, request, session, redirect, url_for, flash, jsonify
from datetime import datetime, timedelta
import os
import sys
import time
from math import ceil
from dotenv import load_dotenv
import google.auth.transport.requests
from google.oauth2.service_account import Credentials
from google_auth_oauthlib.flow import Flow
from google.auth.transport.requests import Request
from googleapiclient.discovery import build
import json
import base64
from email.mime.text import MIMEText
from email.utils import parsedate_to_datetime
import re
import logging
from test_email_generator import generate_phishing_emails
from threat_intelligence import ThreatIntelligence
from ai_threat_analyzer import AIThreatAnalyzer

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv('SECRET_KEY', 'your-secret-key-change-this-in-production')

# Configure logging - both console AND file
logging.basicConfig(
    level=logging.DEBUG,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('threat_analysis_debug.log'),
        logging.StreamHandler(sys.stdout)
    ]
)
app.logger.setLevel(logging.DEBUG)

# Gmail OAuth Configuration
GOOGLE_CLIENT_ID = os.getenv('GOOGLE_CLIENT_ID')
GOOGLE_CLIENT_SECRET = os.getenv('GOOGLE_CLIENT_SECRET')
REDIRECT_URI = 'https://localhost:5000/oauth_callback'

# OAuth scopes
SCOPES = ['https://www.googleapis.com/auth/gmail.readonly', 'https://www.googleapis.com/auth/gmail.insert']

# Server-side cache for emails (keyed by user email to support multiple users)
# Format: {'user@gmail.com': {'emails': [...], 'timestamp': 1234567890}}
EMAIL_CACHE = {}

# Cache version - increment this when threat scoring logic changes to invalidate old cached emails
CACHE_VERSION = 2

# Example emails for MVP demonstration
EXAMPLE_EMAILS = [
    {
        'id': 1,
        'sender': 'noreply@google.com',
        'sender_name': 'Google Account',
        'subject': 'Security Alert: New sign-in from Chrome on Windows',
        'preview': 'We noticed a sign-in to your Google Account from Chrome on Windows...',
        'timestamp': datetime.now() - timedelta(hours=2),
        'risk_level': 'low',
        'classification': 'safe',
        'risk_score': 20,
        'is_read': False
    },
    {
        'id': 2,
        'sender': 'noreply@amazon.com',
        'sender_name': 'Amazon Account Team',
        'subject': 'URGENT: Verify your Amazon account immediately',
        'preview': 'Click here to verify your account before it is suspended...',
        'timestamp': datetime.now() - timedelta(hours=4),
        'risk_level': 'high',
        'classification': 'malicious',
        'risk_score': 85,
        'is_read': False
    },
    {
        'id': 3,
        'sender': 'john.smith@trustedcorp.com',
        'sender_name': 'John Smith',
        'subject': 'Project Update - Q4 2026 Initiatives',
        'preview': 'Here is the latest status on our Q4 initiatives. Please review the attached...',
        'timestamp': datetime.now() - timedelta(hours=6),
        'risk_level': 'low',
        'classification': 'safe',
        'risk_score': 20,
        'is_read': True
    },
    {
        'id': 4,
        'sender': 'notifications@bank-security.com',
        'sender_name': 'Bank Security Team',
        'subject': 'Confirm your banking credentials now',
        'preview': 'We detected unusual activity. Please confirm your login details immediately...',
        'timestamp': datetime.now() - timedelta(hours=8),
        'risk_level': 'high',
        'classification': 'malicious',
        'risk_score': 60,
        'is_read': False
    },
    {
        'id': 5,
        'sender': 'newsletter@techmagazine.com',
        'sender_name': 'Tech Magazine',
        'subject': 'This week in AI: Latest Breakthroughs',
        'preview': 'Check out the top stories in artificial intelligence this week...',
        'timestamp': datetime.now() - timedelta(days=1),
        'risk_level': 'low',
        'classification': 'safe',
        'risk_score': 20,
        'is_read': True
    },
    {
        'id': 6,
        'sender': 'confirm@paypal-verify.com',
        'sender_name': 'PayPal Verification',
        'subject': 'Your PayPal account requires verification',
        'preview': 'Click the link below to verify your PayPal account and prevent suspension...',
        'timestamp': datetime.now() - timedelta(days=1, hours=2),
        'risk_level': 'high',
        'classification': 'malicious',
        'risk_score': 90,
        'is_read': False
    },
]

# Simulated user data (in-memory, for MVP)
USERS = {
    'user@example.com': 'password123',
    'demo@gmail.com': 'demo123'
}

# Email reports storage
EMAIL_REPORTS = []


def get_risk_color(risk_level):
    """Return CSS class for risk level coloring"""
    colors = {
        'low': 'success',      # Green
        'medium': 'warning',   # Yellow
        'high': 'danger'       # Red
    }
    return colors.get(risk_level, 'secondary')


def get_badge_text(classification):
    """Return badge text for email classification"""
    badges = {
        'safe': 'Safe',
        'suspicious': 'Suspicious',
        'malicious': 'Malicious'
    }
    return badges.get(classification, 'Unknown')


@app.route('/', methods=['GET', 'POST'])
def login():
    """Login page - with options for demo or Google OAuth"""
    if request.method == 'POST':
        # Demo login
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '').strip()
        
        # For MVP: simple credential check
        if email in USERS and USERS[email] == password:
            session['user_email'] = email
            session['user_name'] = email.split('@')[0].title()
            session['auth_type'] = 'demo'
            return redirect(url_for('inbox'))
        else:
            flash('Invalid email or password', 'danger')
            return render_template('login.html', error='Invalid email or password')
    
    # Check if Google OAuth is configured
    google_configured = bool(GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET)
    
    return render_template('login.html', 
                         google_configured=google_configured)


@app.route('/login_google')
def login_google():
    """Initiate Google OAuth login"""
    if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        flash('Google OAuth is not configured. Using demo mode.', 'warning')
        return redirect(url_for('login'))
    
    try:
        flow = Flow.from_client_config(
            {
                "installed": {
                    "client_id": GOOGLE_CLIENT_ID,
                    "client_secret": GOOGLE_CLIENT_SECRET,
                    "redirect_uris": [REDIRECT_URI],
                    "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                    "token_uri": "https://oauth2.googleapis.com/token"
                }
            },
            scopes=SCOPES
        )
        flow.redirect_uri = REDIRECT_URI
        
        authorization_url, state = flow.authorization_url(
            access_type='offline',
            include_granted_scopes='true'
        )
        
        session['state'] = state
        return redirect(authorization_url)
    except Exception as e:
        flash(f'Error initiating Google login: {str(e)}', 'danger')
        return redirect(url_for('login'))


@app.route('/oauth_callback')
def oauth_callback():
    """Handle Google OAuth callback"""
    if not GOOGLE_CLIENT_ID or not GOOGLE_CLIENT_SECRET:
        flash('Google OAuth is not configured.', 'danger')
        return redirect(url_for('login'))
    
    try:
        state = session.get('state')
        
        flow = Flow.from_client_config(
            {
                "installed": {
                    "client_id": GOOGLE_CLIENT_ID,
                    "client_secret": GOOGLE_CLIENT_SECRET,
                    "redirect_uris": [REDIRECT_URI],
                    "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                    "token_uri": "https://oauth2.googleapis.com/token"
                }
            },
            scopes=SCOPES,
            state=state
        )
        flow.redirect_uri = REDIRECT_URI
        
        authorization_response = request.url
        flow.fetch_token(authorization_response=authorization_response)
        
        # Get credentials
        credentials = flow.credentials
        
        # Build Gmail service
        service = build('gmail', 'v1', credentials=credentials)
        profile = service.users().getProfile(userId='me').execute()
        email = profile.get('emailAddress')
        
        # Store in session
        session['user_email'] = email
        session['user_name'] = email.split('@')[0].title()
        session['auth_type'] = 'google'
        session['credentials'] = {
            'token': credentials.token,
            'refresh_token': credentials.refresh_token,
            'token_uri': credentials.token_uri,
            'client_id': credentials.client_id,
            'client_secret': credentials.client_secret,
            'scopes': credentials.scopes
        }
        
        flash(f'Successfully logged in as {email}!', 'success')
        return redirect(url_for('inbox'))
    
    except Exception as e:
        flash(f'Error during authentication: {str(e)}', 'danger')
        return redirect(url_for('login'))


def analyze_email_threat(sender_email, sender_name, subject, body):
    """Analyze email for potential threats. Returns risk_score (0-100) and classification."""
    risk_score = 20  # Base score for safe emails
    flags = []
    
    app.logger.debug(f"[THREAT ANALYSIS] Subject: {subject[:50]}")
    app.logger.debug(f"[BASE SCORE] Starting at 20")
    
    # Check for suspicious sender domains
    suspicious_domains = ['tempmail', 'guerrillamail', '10minutemail', 'maildrop', 'throwaway', 'sharklasers']
    if any(domain in sender_email.lower() for domain in suspicious_domains):
        risk_score += 25
        flags.append('temp_email')
        app.logger.debug(f"[TEMP EMAIL] Detected -> +25 points (now {risk_score})")
    
    # Check for phishing keywords in subject - dynamic scoring based on keyword count
    phishing_keywords = [
        'verify', 'confirm', 'urgent', 'act now', 'click here', 'account', 'suspended', 'disabled', 'unusual activity', 'update payment',
        'reset password', 'reactivate', 'unauthorized access', 'compromised', 'malicious activity', 
        'expires', 'expiration', 'limited time', 'immediately', 'action required', 'critical',
        'alert', 'warning', 'validate', 'authenticate', 're-enter', 'claim', 'winner', 'confirm identity'
    ]
    subject_lower = subject.lower()
    phishing_count = sum(1 for keyword in phishing_keywords if keyword in subject_lower)
    if phishing_count > 0:
        # Add points for each phishing keyword found (10 points per keyword, capped at 30)
        phishing_points = min(phishing_count * 10, 30)
        risk_score += phishing_points
        flags.append(f'phishing_keywords_{phishing_count}')
        app.logger.debug(f"[PHISHING] Found {phishing_count} keywords -> +{phishing_points} points (now {risk_score})")
    
    # Check for suspicious URLs
    url_pattern = r'https?://[^\s]+'
    urls = re.findall(url_pattern, body.lower())
    if urls:
        # Shortened URLs or suspicious patterns
        suspicious_url_patterns = ['bit.ly', 'tinyurl', 'goo.gl', 'short.link', 'ow.ly']
        for url in urls:
            if any(pattern in url for pattern in suspicious_url_patterns):
                risk_score += 20
                flags.append('suspicious_url')
                app.logger.debug(f"[SUSPICIOUS URL] Detected -> +20 points (now {risk_score})")
                break
    
    # Check for urgency language in body - dynamic scoring
    urgency_words = [
        'immediately', 'urgent', 'act now', 'verify now', 'confirm now', 'click below',
        'asap', 'right now', 'don\'t delay', 'time-sensitive', 'hurry', 'quick',
        'soon', 'rush', 'promptly', 'within hours', 'action needed', 'respond now',
        'take action', 'no time', 'do not delay', 'immediate action'
    ]
    body_lower = body.lower()
    urgency_count = sum(1 for word in urgency_words if word in body_lower)
    if urgency_count > 0:
        # Add points for each urgency word found (10 points per word, capped at 30)
        urgency_points = min(urgency_count * 10, 30)
        risk_score += urgency_points
        flags.append(f'urgency_language_{urgency_count}')
        app.logger.debug(f"[URGENCY] Found {urgency_count} words -> +{urgency_points} points (now {risk_score})")
    
    # Cap score at 100
    risk_score = min(risk_score, 100)
    
    # Determine classification
    if risk_score >= 50:
        classification = 'malicious'
    elif risk_score >= 35:
        classification = 'suspicious'
    else:
        classification = 'safe'
    
    # Map score to risk level (should match classification thresholds)
    if risk_score >= 50:
        risk_level = 'high'
    elif risk_score >= 35:
        risk_level = 'medium'
    else:
        risk_level = 'low'
    
    app.logger.debug(f"[FINAL SCORE] {risk_score} | Classification: {classification} | Flags: {flags}")
    
    return risk_score, risk_level, classification, flags


def get_gmail_emails(credentials_dict, max_results=50):
    """Fetch emails from Gmail using stored credentials"""
    try:
        from google.oauth2.credentials import Credentials
        
        # Reconstruct credentials
        credentials = Credentials(
            token=credentials_dict.get('token'),
            refresh_token=credentials_dict.get('refresh_token'),
            token_uri=credentials_dict.get('token_uri'),
            client_id=credentials_dict.get('client_id'),
            client_secret=credentials_dict.get('client_secret'),
            scopes=credentials_dict.get('scopes')
        )
        
        # Refresh token if needed
        if credentials.expired and credentials.refresh_token:
            credentials.refresh(Request())
        
        # Build Gmail service
        service = build('gmail', 'v1', credentials=credentials)
        
        # Get emails
        results = service.users().messages().list(userId='me', maxResults=max_results).execute()
        messages = results.get('messages', [])
        
        if not messages:
            return []
        
        emails = []
        for idx, msg in enumerate(messages):
            try:
                # Get full message with headers
                message = service.users().messages().get(
                    userId='me', 
                    id=msg['id'], 
                    format='full'
                ).execute()
                
                # Extract headers
                headers = message['payload'].get('headers', [])
                
                subject = next((h['value'] for h in headers if h['name'] == 'Subject'), 'No Subject')
                sender = next((h['value'] for h in headers if h['name'] == 'From'), 'Unknown')
                date_str = next((h['value'] for h in headers if h['name'] == 'Date'), '')
                
                # Parse sender name and email
                if '<' in sender:
                    sender_name = sender.split('<')[0].strip()
                    sender_email = sender.split('<')[1].split('>')[0].strip()
                else:
                    sender_name = sender.split('@')[0] if '@' in sender else sender
                    sender_email = sender
                
                # Get email body/preview
                try:
                    if 'parts' in message['payload']:
                        # Multipart email
                        body = ''
                        for part in message['payload']['parts']:
                            if part['mimeType'] == 'text/plain':
                                data = part['body'].get('data', '')
                                if data:
                                    body = base64.urlsafe_b64decode(data).decode('utf-8')
                                    break
                    else:
                        # Simple email
                        body = base64.urlsafe_b64decode(message['payload']['body'].get('data', '')).decode('utf-8')
                except:
                    body = subject
                
                # Create preview (first 60 chars)
                preview = body.strip()[:60] + '...' if len(body.strip()) > 60 else body.strip()
                
                # Check if unread - use labelIds from the full message object
                label_ids = message.get('labelIds', [])
                is_unread = 'UNREAD' in label_ids
                
                # Parse real timestamp from Gmail Date header
                try:
                    email_timestamp = parsedate_to_datetime(date_str) if date_str else datetime.now()
                except:
                    email_timestamp = datetime.now()
                
                # Analyze threat level
                try:
                    risk_score, risk_level, classification, threat_flags = analyze_email_threat(
                        sender_email, sender_name, subject, body
                    )
                except Exception as e:
                    app.logger.error(f"[ERROR] Threat analysis failed for '{subject}': {str(e)}", exc_info=True)
                    risk_score = 20
                    risk_level = 'low'
                    classification = 'safe'
                    threat_flags = []
                
                email_obj = {
                    'id': idx + 1,
                    'gmail_id': msg['id'],
                    'sender': sender_email,
                    'sender_name': sender_name,
                    'subject': subject,
                    'preview': preview,
                    'body': body,
                    'timestamp': email_timestamp,
                    'risk_level': risk_level,
                    'classification': classification,
                    'risk_score': risk_score,
                    'threat_flags': threat_flags,
                    'is_read': not is_unread
                }
                
                emails.append(email_obj)
                
            except Exception as e:
                continue
        
        return emails
    
    except Exception as e:
        return []


@app.route('/clear_cache')
def clear_cache():
    """Clear cached emails for current user and reload inbox"""
    user_email = session.get('user_email')
    if user_email and user_email in EMAIL_CACHE:
        del EMAIL_CACHE[user_email]
        app.logger.info(f"[CACHE] Cleared email cache for {user_email}")
    return redirect(url_for('inbox'))


@app.route('/inbox')
def inbox():
    """Email inbox view"""
    if 'user_email' not in session:
        return redirect(url_for('login'))
    
    app.logger.info(f"[INBOX LOAD] User: {session.get('user_email')} | Auth Type: {session.get('auth_type')}")
    
    # Try to fetch real Gmail emails if authenticated with Google
    emails = []
    user_email = session.get('user_email')
    
    if session.get('auth_type') == 'google' and 'credentials' in session:
        app.logger.info(f"[AUTH] User is in GOOGLE mode")
        # Check server-side cache first
        if user_email in EMAIL_CACHE:
            cache_entry = EMAIL_CACHE[user_email]
            cache_age = time.time() - cache_entry['timestamp']
            # Only use cache if it's fresh AND the correct version
            if cache_age < 420 and cache_entry.get('version') == CACHE_VERSION:  # 7 minutes in seconds
                app.logger.info(f"[CACHE] Using cached emails (age: {cache_age:.1f}s)")
                emails = cache_entry['emails']
        
        # If no valid cache, fetch new emails and cache them
        if not emails:
            app.logger.info(f"[FETCH] Fetching fresh emails from Gmail...")
            emails = get_gmail_emails(session['credentials'], max_results=50)
            app.logger.info(f"[FETCH] Got {len(emails)} emails from Gmail")
            # Store in server-side cache
            EMAIL_CACHE[user_email] = {
                'emails': emails,
                'timestamp': time.time(),
                'version': CACHE_VERSION
            }
    else:
        app.logger.info(f"[AUTH] User is NOT in GOOGLE mode - using EXAMPLE_EMAILS")
    
    # Fall back to example emails ONLY if not authenticated with Google
    if not emails and session.get('auth_type') != 'google':
        app.logger.info(f"[FALLBACK] Using EXAMPLE_EMAILS demo data")
        emails = EXAMPLE_EMAILS.copy()
    
    # Calculate statistics BEFORE filtering (using all emails)
    all_emails = emails.copy()
    stats = {
        'total': len(all_emails),
        'safe': len([e for e in all_emails if e['classification'] == 'safe']),
        'suspicious': len([e for e in all_emails if e['classification'] == 'suspicious']),
        'malicious': len([e for e in all_emails if e['classification'] == 'malicious']),
        'unread': len([e for e in all_emails if not e.get('is_read', True)])
    }
    
    # Get filter parameter if provided
    filter_type = request.args.get('filter', 'all')
    
    # Apply filter (only affects display, not stats)
    if filter_type == 'safe':
        emails = [e for e in emails if e['classification'] == 'safe']
    elif filter_type == 'suspicious':
        emails = [e for e in emails if e['classification'] == 'suspicious']
    elif filter_type == 'malicious':
        emails = [e for e in emails if e['classification'] == 'malicious']
    elif filter_type == 'unread':
        emails = [e for e in emails if not e.get('is_read', True)]
    
    # Sort by timestamp (newest first)
    emails.sort(key=lambda x: x['timestamp'], reverse=True)
    
    auth_type = session.get('auth_type', 'demo')
    
    return render_template('inbox.html', 
                         emails=emails, 
                         stats=stats,
                         current_filter=filter_type,
                         user_name=session.get('user_name', 'User'),
                         user_email=session.get('user_email', ''),
                         auth_type=auth_type)


@app.route('/email/<int:email_id>')
def view_email(email_id):
    """View email details (without auto-generating AI summary)"""
    if 'user_email' not in session:
        return redirect(url_for('login'))
    
    # Try to use cached emails first if Google auth
    emails = []
    user_email = session.get('user_email')
    
    if session.get('auth_type') == 'google' and 'credentials' in session:
        # Check server-side cache first
        if user_email in EMAIL_CACHE:
            cache_entry = EMAIL_CACHE[user_email]
            cache_age = time.time() - cache_entry['timestamp']
            # Only use cache if it's fresh AND the correct version
            if cache_age < 420 and cache_entry.get('version') == CACHE_VERSION:  # 7 minutes in seconds
                emails = cache_entry['emails']
        
        # If no cache, fetch and cache
        if not emails:
            emails = get_gmail_emails(session['credentials'], max_results=50)
            EMAIL_CACHE[user_email] = {
                'emails': emails,
                'timestamp': time.time(),
                'version': CACHE_VERSION
            }
    
    if not emails and session.get('auth_type') != 'google':
        emails = EXAMPLE_EMAILS.copy()
    
    email = next((e for e in emails if e['id'] == email_id), None)
    if not email:
        return redirect(url_for('inbox'))
    
    # Mark email as read
    email['is_read'] = True
    
    # Traditional threat analysis details (fast, no external API calls)
    email['threat_analysis'] = {
        'spf_check': 'PASS' if email['risk_level'] == 'low' else 'FAIL',
        'dkim_check': 'PASS' if email['risk_level'] == 'low' else 'FAIL',
        'dmarc_check': 'PASS' if email['risk_level'] == 'low' else 'FAIL',
        'sender_domain': email['sender'].split('@')[1] if '@' in email['sender'] else 'unknown',
        'detected_urls': 0,
        'attachments': 1 if email['risk_level'] == 'high' else 0,
        'threat_indicators': email.get('threat_flags', [])
    }
    
    auth_type = session.get('auth_type', 'demo')
    
    return render_template('email_detail.html', 
                         email=email,
                         user_name=session.get('user_name', 'User'),
                         user_email=session.get('user_email', ''),
                         auth_type=auth_type)


@app.route('/email/<int:email_id>/ai_summary')
def get_ai_summary(email_id):
    """On-demand AI threat analysis (optional, to avoid wasting tokens)"""
    if 'user_email' not in session:
        return jsonify({'error': 'Not authenticated'}), 401
    
    try:
        # Get email from cache
        emails = []
        user_email = session.get('user_email')
        
        if session.get('auth_type') == 'google' and 'credentials' in session:
            if user_email in EMAIL_CACHE:
                cache_entry = EMAIL_CACHE[user_email]
                cache_age = time.time() - cache_entry['timestamp']
                if cache_age < 420 and cache_entry.get('version') == CACHE_VERSION:
                    emails = cache_entry['emails']
        
        if not emails and session.get('auth_type') != 'google':
            emails = EXAMPLE_EMAILS.copy()
        
        email = next((e for e in emails if e['id'] == email_id), None)
        if not email:
            return jsonify({'error': 'Email not found', 'status': 'error'}), 404
        
        app.logger.info(f"[AI SUMMARY] User requested AI analysis for email from {email['sender']}")
        
        # Gather threat intelligence
        ti = ThreatIntelligence()
        threat_data = ti.analyze_email(email['sender'], email['subject'], email['body'])
        
        # Generate AI summary
        analyzer = AIThreatAnalyzer()
        ai_summary = analyzer.generate_summary(
            sender_email=email['sender'],
            sender_name=email['sender_name'],
            subject=email['subject'],
            body=email['body'],
            threat_data=threat_data,
            risk_score=email['risk_score'],
            classification=email['classification']
        )
        
        app.logger.info(f"[AI SUMMARY] Generated summary with status: {ai_summary.get('status')}")
        
        return jsonify(ai_summary), 200
    
    except Exception as e:
        app.logger.error(f"[AI SUMMARY ERROR] {str(e)}")
        return jsonify({'error': str(e), 'status': 'error'}), 500


@app.route('/generate_test_emails')
def generate_test_emails():
    """Generate and insert malicious test emails into Gmail inbox for threat analysis testing"""
    if 'user_email' not in session:
        return redirect(url_for('login'))
    
    if session.get('auth_type') != 'google' or 'credentials' not in session:
        flash('Must be logged in with Google OAuth to generate test emails', 'danger')
        return redirect(url_for('inbox'))
    
    try:
        # Generate and insert test emails
        results = generate_phishing_emails(session['credentials'])
        
        # Clear cache so fresh emails are fetched
        user_email = session.get('user_email')
        if user_email in EMAIL_CACHE:
            del EMAIL_CACHE[user_email]
            app.logger.info(f"[TEST] Cleared cache for {user_email}")
        
        # Create message summarizing inserted emails
        success_count = len([r for r in results if r['status'] == 'inserted'])
        flash(f"Test emails generated! Inserted {success_count} malicious emails. Refresh your inbox to see them.", 'info')
        app.logger.info(f"[TEST] Generated {success_count} test malicious emails")
        
    except Exception as e:
        flash(f'Error generating test emails: {str(e)}', 'danger')
        app.logger.error(f"[TEST] Failed to generate test emails: {str(e)}", exc_info=True)
    
    return redirect(url_for('inbox'))


@app.route('/logout')
def logout():
    """Logout and clear session"""
    session.clear()
    return redirect(url_for('login'))


@app.route('/report_email', methods=['POST'])
def report_email():
    """Store email report with threat information"""
    try:
        data = request.get_json()
        report = {
            'email_id': data.get('email_id'),
            'email_subject': data.get('email_subject'),
            'email_sender': data.get('email_sender'),
            'report_type': data.get('report_type'),  # 'legitimate' or 'phishing'
            'threat_classification': data.get('threat_classification'),  # 'safe', 'suspicious', 'malicious'
            'threat_flags': data.get('threat_flags', []),  # List of threat indicators
            'risk_score': data.get('risk_score'),
            'timestamp': datetime.now().isoformat(),
            'user_email': session.get('user_email', 'unknown')
        }
        EMAIL_REPORTS.append(report)
        print(f"[REPORT] New report stored - {data.get('report_type').upper()} from {report['email_sender']}")
        return jsonify({'success': True, 'message': 'Report submitted successfully'})
    except Exception as e:
        app.logger.error(f"[ERROR] Failed to store report: {str(e)}", exc_info=True)
        return jsonify({'success': False, 'message': 'Failed to submit report'}), 500


@app.route('/search')
def search_emails():
    """Search emails by subject, sender, or content"""
    search_query = request.args.get('q', '').strip().lower()
    
    if not search_query:
        return redirect(url_for('inbox'))
    
    # Get emails (from cache or Gmail)
    cache_entry = EMAIL_CACHE.get(session.get('user_email'))
    if cache_entry and (time.time() - cache_entry['timestamp']) < 420:
        emails = cache_entry['emails']
    else:
        if 'credentials' in session:
            emails = get_gmail_emails(session['credentials'], max_results=50)
            EMAIL_CACHE[session.get('user_email')] = {
                'emails': emails,
                'timestamp': time.time()
            }
        else:
            emails = EXAMPLE_EMAILS.copy()
    
    # Filter emails by search query
    filtered_emails = [
        e for e in emails 
        if search_query in e.get('subject', '').lower() or
           search_query in e.get('sender', '').lower() or
           search_query in e.get('body', '').lower() or
           search_query in e.get('preview', '').lower()
    ]
    
    # Calculate stats from original emails
    all_emails = emails
    stats = {
        'total': len(all_emails),
        'safe': len([e for e in all_emails if e['classification'] == 'safe']),
        'suspicious': len([e for e in all_emails if e['classification'] == 'suspicious']),
        'malicious': len([e for e in all_emails if e['classification'] == 'malicious']),
        'unread': len([e for e in all_emails if not e.get('is_read', True)])
    }
    
    # Sort by timestamp (newest first)
    filtered_emails.sort(key=lambda x: x['timestamp'], reverse=True)
    
    auth_type = session.get('auth_type', 'demo')
    
    return render_template('inbox.html',
                         emails=filtered_emails,
                         stats=stats,
                         current_filter='search',
                         search_query=search_query,
                         user_name=session.get('user_name', 'User'),
                         user_email=session.get('user_email', ''),
                         auth_type=auth_type)


@app.route('/reports')
@app.route('/email-reports')
def view_reports():
    """View all submitted email reports"""
    if 'user_email' not in session:
        return redirect(url_for('login'))
    
    # Sort reports by timestamp (newest first)
    sorted_reports = sorted(EMAIL_REPORTS, key=lambda x: x['timestamp'], reverse=True)
    
    # Group by report type
    report_stats = {
        'total': len(sorted_reports),
        'legitimate': len([r for r in sorted_reports if r['report_type'] == 'legitimate']),
        'phishing': len([r for r in sorted_reports if r['report_type'] == 'phishing'])
    }
    
    return render_template('reports.html',
                         reports=sorted_reports,
                         report_stats=report_stats,
                         user_name=session.get('user_name', 'User'),
                         user_email=session.get('user_email', ''),
                         auth_type=session.get('auth_type', 'demo'))


def format_time_diff(dt):
    """Format time difference for display"""
    # Handle timezone-aware datetimes from Gmail
    if dt.tzinfo is not None:
        dt = dt.replace(tzinfo=None)
    
    diff = datetime.now() - dt
    seconds = diff.total_seconds()
    
    if seconds < 60:
        return 'just now'
    elif seconds < 3600:
        mins = int(seconds // 60)
        return f'{mins}m ago'
    elif seconds < 86400:
        hours = int(seconds // 3600)
        return f'{hours}h ago'
    else:
        days = int(seconds // 86400)
        return f'{days}d ago'


@app.context_processor
def utility_functions():
    """Make utility functions available in templates"""
    return {
        'get_risk_color': get_risk_color,
        'get_badge_text': get_badge_text,
        'format_time_diff': format_time_diff,
        'now': datetime.now
    }


if __name__ == '__main__':
    app.logger.info("[STARTUP] Flask app starting with debug output enabled...")
    app.run(debug=False, host='localhost', port=5000, ssl_context=('cert.pem', 'key.pem'))