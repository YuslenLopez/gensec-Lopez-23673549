# Google Security Detector

An intelligent email security application that analyzes emails for phishing threats and other security risks using AI-powered threat detection. Built with Flask, OpenAI, and Gmail API integration.

## Features

- **AI-Powered Threat Analysis**: On-demand threat assessment using OpenAI GPT-4o-mini
- **Gmail Integration**: Read and analyze emails directly from your Gmail account
- **Email Filtering**: Filter emails by threat level (Safe, Suspicious, Malicious)
- **Email Search**: Search emails by subject, sender, or content
- **Report Submission**: Report emails as legitimate or phishing with threat metadata
- **Reports Dashboard**: View and track all submitted email reports
- **Demo Mode**: Test the application with pre-generated phishing emails
- **Responsive UI**: Clean, modern interface with Bootstrap 5

---

## Setup Instructions

### Prerequisites

- Python 3.8+
- pip (Python package manager)
- OpenAI API key (for AI threat analysis)
- Google Cloud project with Gmail API enabled (for Gmail integration)

### 1. Clone the Repository

```bash
git clone <repository-url>
cd gensec-Lopez-23673549/Final
```

### 2. Create Virtual Environment

```bash
# Create virtual environment
python -m venv .venv

# Activate virtual environment
# On Windows:
.venv\Scripts\activate

# On macOS/Linux:
source .venv/bin/activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

### 4. Environment Variables

Create a `.env` file in the Final directory with the following variables:

```env
# OpenAI API Configuration
OPENAI_API_KEY=your_openai_api_key_here

# Flask Configuration
SECRET_KEY=your-secret-key-change-this-in-production

# Gmail OAuth Configuration (optional, for Gmail integration)
GOOGLE_CLIENT_ID=your_google_client_id.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=your_google_client_secret
```

### 5. Generate SSL Certificates (Already Included)

The application uses HTTPS. SSL certificates (`cert.pem` and `key.pem`) are already included. If you need to regenerate them:

```bash
python generate_cert.py
```

### 6. Run the Application

```bash
python app.py
```

The application will start on `https://localhost:5000`

---

## How to Get Gmail API Credentials

### Step 1: Create a Google Cloud Project

1. Go to [Google Cloud Console](https://console.cloud.google.com)
2. Click **"Select a Project"** → **"New Project"**
3. Enter a project name (e.g., "Google Security Detector")
4. Click **Create**

### Step 2: Enable Gmail API

1. In the Cloud Console, search for **"Gmail API"**
2. Click on **Gmail API** result
3. Click **Enable**

### Step 3: Create OAuth Credentials

1. Go to **APIs & Services** → **Credentials** in the left menu
2. Click **"+ Create Credentials"** → **OAuth client ID**
3. Select **Web application** as the application type
4. Under **Authorized redirect URIs**, add:
   ```
   https://localhost:5000/oauth_callback
   ```
5. Click **Create**
6. Download the credentials (you'll see a download button)

### Step 4: Set Up Credentials File

1. Rename the downloaded file to `credentials.json`
2. Place it in the `Final` directory (same location as `app.py`)
3. The first time you use Gmail login, you'll be prompted to authenticate

### Step 5: Add to .env File

After setting up OAuth credentials, your `.env` file should include:

```env
GOOGLE_CLIENT_ID=xxxxx.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=your_client_secret
```

You can find these values in the OAuth credentials in Google Cloud Console.

---

## Feature Walkthrough

### 1. Login

**Two authentication modes:**

- **Demo Login**: Use demo credentials to test with example emails
  - Email: `demo@example.com`
  - Password: `demo123`

- **Google Gmail Login**: Connect your actual Gmail account
  - Requires Gmail API credentials (see setup above)
  - Grants read-only access to your emails

### 2. Inbox View

The inbox displays:

- **Statistics Cards**: Total emails, Safe, Suspicious, and Malicious counts
- **Filter Buttons**: Filter by threat level or view unread emails
- **Email List**: Shows sender, subject preview, date, and threat classification badge
- **Search Bar**: Find emails by subject, sender, or content

### 3. Email Detail View

Click on any email to see:

- **Email Metadata**: From, Date, and authentication checks (SPF, DKIM)
- **Email Content**: Expandable preview (click to expand full content)
- **Threat Classification**: Visual badge showing Safe/Suspicious/Malicious
- **Risk Score**: Numerical threat score (0-100)
- **AI Threat Analysis**: Click "Generate Analysis" button to get OpenAI-powered insights
  - Returns 2-3 sentence summary with:
    - Threat type (phishing, malware, spoofing, etc.)
    - Specific red flags identified
    - Recommended action
- **Action Buttons**:
  - **Report as Legitimate**: Mark as safe and submit report
  - **Report as Phishing**: Flag as threat and submit report

### 4. Email Search

- Use the search bar in the inbox to find emails
- Searches across:
  - Email subject
  - Sender address
  - Email body content
- Case-insensitive search
- Results update instantly

### 5. Reports Dashboard

Access via account dropdown menu (top-right) → **Reports**

- **Statistics**: Total reports, Legitimate count, Phishing count
- **Reports Table**: View all submitted reports with:
  - Report Type (green for legitimate, red for phishing)
  - Email Subject (truncated to 40 characters)
  - Sender
  - Threat Level (Safe/Suspicious/Malicious)
  - Risk Score
  - Submission Date and Time

### 6. Account Menu

Top-right corner shows:
- User avatar with initials
- Dropdown menu with:
  - **Reports**: View email reports
  - **Test Emails** (Demo mode only): Insert test phishing emails into Gmail
  - **Logout**: Exit the application

---

## Threat Scoring System

The Google Security Detector uses an intelligent scoring algorithm (0-100):

**Base Score: 20** (All emails start as safe)

**Risk Factors:**
- Temporary email domain (+25): `tempmail`, `guerrillamail`, etc.
- Phishing keywords (+10 per keyword, max 30): `verify`, `confirm`, `urgent`, `act now`, etc.
- Suspicious URLs (+20): Shortened URLs like `bit.ly`, `tinyurl`, etc.
- Urgency language (+10 per word, max 30): `immediately`, `asap`, `hurry`, etc.

**Classification:**
- **Safe**: Score < 35 (Green badge)
- **Suspicious**: Score 35-49 (Yellow badge)
- **Malicious**: Score ≥ 50 (Red badge)

---

## Known Limitations

### 1. In-Memory Report Storage
- Email reports are stored in-memory and cleared when the Flask server restarts
- **Workaround**: Deploy with persistent database (PostgreSQL, MongoDB) for production use
- Current implementation suitable for MVP/demonstration

### 2. Unread Email Detection
- Email unread status detection from Gmail API can be inconsistent
- The "Unread" filter may show 0 emails or low counts
- **Workaround**: Manual email marking in Gmail or use filter by threat level instead

### 3. Email Cache TTL
- Emails are cached for 7 minutes to reduce API calls
- Changes to emails in Gmail inbox may not appear immediately
- **Refresh**: Search or use "Test Emails" feature to clear cache

### 4. AI Analysis Token Limit
- OpenAI responses limited to 400 tokens for concise summaries
- Some very long emails may have truncated threat analysis
- Recommended: Use threat classification badge as primary indicator

### 5. No Email Sending/Reply
- Application has read-only access to Gmail (by design)
- Cannot send emails or reply to messages from the UI
- Emails must be replied to in Gmail directly

### 6. Single User Per Session
- Each Flask session is single-user
- No multi-user database backend
- Not suitable for shared organization use without modifications

### 7. Demo Data Fixed
- Demo email set includes only pre-generated examples
- Cannot fetch real emails in demo mode
- Use Google Gmail login for real email analysis

---

## Troubleshooting

### "Invalid OpenAI API key" Error

**Solution**: Verify your `OPENAI_API_KEY` in `.env` file is correct. Check the [OpenAI API keys page](https://platform.openai.com/api-keys).

### "Gmail API not enabled" Error

**Solution**: Follow the setup instructions above to enable Gmail API in Google Cloud Console.

### SSL Certificate Warning

**Solution**: This is expected with self-signed certificates. Click "Advanced" → "Proceed to localhost:5000" in your browser to continue.

### No Emails Showing in Inbox

**Solution**: 
- If using Demo mode, that's expected
- If using Google auth, check that Gmail API credentials are set up correctly
- Clear browser cache and try again

---

## Technologies Used

- **Backend**: Flask 3.0.0 with Werkzeug 3.0.0
- **Frontend**: Bootstrap 5.3.0 with Bootstrap Icons
- **AI**: OpenAI GPT-4o-mini API
- **Email**: Gmail API v1 with OAuth2
- **Security**: HTTPS with self-signed SSL certificates
- **Language**: Python 3.8+

---

## Project Structure

```
Final/
├── app.py                      # Main Flask application
├── ai_threat_analyzer.py       # OpenAI integration module
├── threat_intelligence.py      # Threat scoring and analysis
├── test_email_generator.py     # Test email generation utility
├── requirements.txt            # Python dependencies
├── .env                        # Environment variables (not committed)
├── .env.example               # Example environment file
├── cert.pem                   # SSL certificate
├── key.pem                    # SSL private key
├── templates/
│   ├── base.html              # Base template with navbar
│   ├── login.html             # Login page
│   ├── inbox.html             # Email inbox view
│   ├── email_detail.html      # Email detail view
│   ├── reports.html           # Reports dashboard
│   └── dashboard.html         # (Legacy)
└── static/
    ├── style.css              # Custom CSS styles
    ├── dashboard.js           # (Legacy)
    └── bootstrap.min.css      # Bootstrap CSS
```

---

## Development Notes

- **Debug Mode**: Currently disabled (`debug=False`) for security
- **Logging**: Warnings and errors logged to console only
- **Cache System**: 420-second TTL with version tracking
- **CORS**: Not configured; application runs locally

---

## Future Enhancements

- Persistent database for reports
- Multi-user support with authentication
- Email forwarding and reply features
- Real-time phishing alerts
- Mobile app
- Integration with other email providers (Outlook, etc.)
- Advanced threat intelligence feeds

---

## Support & Contact

For issues or questions, refer to the project documentation or contact the development team.

---

## License

This project is part of COT4930 (Security Engineering with AI) coursework.
