from flask import Flask, render_template, request, session, redirect, url_for
from datetime import datetime, timedelta
import os
from math import ceil

app = Flask(__name__)
app.secret_key = 'your-secret-key-change-this-in-production'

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
        'risk_score': 15,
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
        'risk_score': 8,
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
        'classification': 'suspicious',
        'risk_score': 72,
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
        'risk_score': 12,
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
    """Login page - default route"""
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        password = request.form.get('password', '').strip()
        
        # For MVP: simple credential check
        if email in USERS and USERS[email] == password:
            session['user_email'] = email
            session['user_name'] = email.split('@')[0].title()
            return redirect(url_for('inbox'))
        else:
            return render_template('login.html', error='Invalid email or password'), 401
    
    return render_template('login.html')


@app.route('/inbox')
def inbox():
    """Email inbox view"""
    if 'user_email' not in session:
        return redirect(url_for('login'))
    
    # Get filter parameter if provided
    filter_type = request.args.get('filter', 'all')
    
    emails = EXAMPLE_EMAILS.copy()
    
    # Apply filter
    if filter_type == 'safe':
        emails = [e for e in emails if e['classification'] == 'safe']
    elif filter_type == 'suspicious':
        emails = [e for e in emails if e['classification'] == 'suspicious']
    elif filter_type == 'malicious':
        emails = [e for e in emails if e['classification'] == 'malicious']
    elif filter_type == 'unread':
        emails = [e for e in emails if not e['is_read']]
    
    # Sort by timestamp (newest first)
    emails.sort(key=lambda x: x['timestamp'], reverse=True)
    
    # Calculate statistics
    stats = {
        'total': len(EXAMPLE_EMAILS),
        'safe': len([e for e in EXAMPLE_EMAILS if e['classification'] == 'safe']),
        'suspicious': len([e for e in EXAMPLE_EMAILS if e['classification'] == 'suspicious']),
        'malicious': len([e for e in EXAMPLE_EMAILS if e['classification'] == 'malicious']),
        'unread': len([e for e in EXAMPLE_EMAILS if not e['is_read']])
    }
    
    return render_template('inbox.html', 
                         emails=emails, 
                         stats=stats,
                         current_filter=filter_type,
                         user_name=session.get('user_name', 'User'))


@app.route('/email/<int:email_id>')
def view_email(email_id):
    """View email details"""
    if 'user_email' not in session:
        return redirect(url_for('login'))
    
    email = next((e for e in EXAMPLE_EMAILS if e['id'] == email_id), None)
    if not email:
        return redirect(url_for('inbox'))
    
    # Mark email as read
    email['is_read'] = True
    
    # Sample threat analysis details (would come from MCP tools later)
    email['threat_analysis'] = {
        'spf_check': 'PASS' if email['risk_level'] == 'low' else 'FAIL',
        'dkim_check': 'PASS' if email['risk_level'] == 'low' else 'FAIL',
        'dmarc_check': 'PASS' if email['risk_level'] == 'low' else 'FAIL',
        'sender_domain': email['sender'].split('@')[1] if '@' in email['sender'] else 'unknown',
        'detected_urls': 3 if email['risk_level'] == 'high' else 0,
        'attachments': 1 if email['risk_level'] == 'high' else 0,
        'threat_indicators': [
            'Urgency language detected',
            'Credential harvesting link',
            'Sender domain mismatch'
        ] if email['risk_level'] == 'high' else []
    }
    
    return render_template('email_detail.html', email=email)


@app.route('/logout')
def logout():
    """Logout and clear session"""
    session.clear()
    return redirect(url_for('login'))


def format_time_diff(dt):
    """Format time difference for display"""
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
    app.run(debug=True, host='localhost', port=5000)