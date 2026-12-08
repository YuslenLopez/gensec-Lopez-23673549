"""
Test Email Generator - Creates and inserts malicious/phishing emails into Gmail inbox
for threat analysis testing. Requires gmail.insert scope.
"""

import base64
from email.mime.text import MIMEText
from googleapiclient.discovery import build
from google.oauth2.credentials import Credentials


def create_malicious_email(subject, body, sender, recipient):
    """Create a MIME email object"""
    message = MIMEText(body)
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = subject
    return message


def insert_test_email(service, subject, body, sender, recipient):
    """Insert a test email directly into Gmail inbox"""
    message = create_malicious_email(subject, body, sender, recipient)
    
    # Encode for Gmail API
    raw_message = base64.urlsafe_b64encode(
        message.as_bytes()
    ).decode()
    
    # Insert into inbox
    result = service.users().messages().insert(
        userId="me",
        body={
            "raw": raw_message,
            "labelIds": ["INBOX"]
        }
    ).execute()
    
    return result["id"]


def generate_phishing_emails(credentials_dict):
    """
    Generate and insert multiple phishing test emails.
    credentials_dict should contain: token, refresh_token, token_uri, client_id, client_secret, scopes
    """
    # Reconstruct credentials from dict
    creds = Credentials(
        token=credentials_dict['token'],
        refresh_token=credentials_dict.get('refresh_token'),
        token_uri=credentials_dict.get('token_uri'),
        client_id=credentials_dict.get('client_id'),
        client_secret=credentials_dict.get('client_secret'),
        scopes=credentials_dict.get('scopes', [])
    )
    
    # Need to request gmail.insert scope
    service = build("gmail", "v1", credentials=creds)
    
    # Test Email 1: Classic phishing - Account verification
    email1_subject = "URGENT: Verify Your Account Immediately - Action Required Now"
    email1_body = """
Dear Account Holder,

URGENT ACTION REQUIRED - Your account has been disabled due to suspicious activity.

You must verify your account credentials immediately to prevent permanent suspension.

Please click here to verify your identity and authenticate your account right now.

Your account requires immediate reactivation. Act now to confirm your login information.

This is a time-sensitive matter. Respond now or your account will be suspended immediately.

Account Security Team
"""
    
    # Test Email 2: Payment/billing phishing
    email2_subject = "URGENT: FINAL WARNING - Immediate Payment Required"
    email2_body = """
FINAL PAYMENT NOTICE

Your account has an outstanding balance of $2,845.90.

IMMEDIATE ACTION REQUIRED - Payment is due now.

Please act immediately to update your payment information or your account will be suspended without further notice.

Click below to verify and update your billing details right now.

This requires urgent attention. Do not delay - confirm your payment credentials immediately.

You must respond now to avoid account termination.

Financial Recovery Department
"""
    
    # Test Email 3: Security alert phishing
    email3_subject = "ALERT: Unusual Activity Detected - Verify Now Immediately"
    email3_body = """
We detected unusual activity on your account.

URGENT: Verify your credentials immediately.

Your account has been temporarily disabled. You must authenticate your account right now.

Click here to verify your identity and reactivate access immediately.

Action needed: Confirm your login information within hours or face permanent suspension.

This is time-sensitive. Act immediately. Verify now. Do not delay.

Confirm your identity immediately to restore access.

Security Team
"""
    
    # Test Email 4: Prize/claim phishing
    email4_subject = "URGENT: Claim Your Winner Prize - Act Now Immediately"
    email4_body = """
Congratulations! You have won!

URGENT: Claim your prize immediately before it expires.

You must verify your account and claim this limited time offer right now.

Time is running out. Act now. Click here immediately to validate your prize claim.

This offer expires within hours. Respond immediately. Do not delay.

Confirm and claim your winner status immediately.

Claims Department
"""
    
    emails = [
        (email1_subject, email1_body, "verify@account-security-alerts.com", "slingshotlopez12@gmail.com"),
        (email2_subject, email2_body, "billing@collections-urgent.com", "slingshotlopez12@gmail.com"),
        (email3_subject, email3_body, "alerts@security-verification.com", "slingshotlopez12@gmail.com"),
        (email4_subject, email4_body, "prizes@claim-winner.com", "slingshotlopez12@gmail.com"),
    ]
    
    results = []
    for subject, body, sender, recipient in emails:
        try:
            msg_id = insert_test_email(service, subject, body, sender, recipient)
            results.append({
                'subject': subject,
                'sender': sender,
                'message_id': msg_id,
                'status': 'inserted'
            })
            print(f"✓ Inserted: {subject[:50]}... (ID: {msg_id})")
        except Exception as e:
            results.append({
                'subject': subject,
                'sender': sender,
                'status': 'failed',
                'error': str(e)
            })
            print(f"✗ Failed: {subject[:50]}... ({str(e)})")
    
    return results


if __name__ == "__main__":
    print("This module should be imported into app.py")
    print("Use: from test_email_generator import generate_phishing_emails")
    print("Then call: generate_phishing_emails(credentials_dict)")
