# Gmail OAuth Integration Setup Guide

## Steps to Enable Real Gmail Integration

### 1. Create Google Cloud Project
1. Go to [Google Cloud Console](https://console.cloud.google.com/)
2. Create a new project (name it "AI Security Inbox" or similar)
3. Wait for project to be created

### 2. Enable Gmail API
1. In Google Cloud Console, go to "APIs & Services" > "Library"
2. Search for "Gmail API"
3. Click on it and press "ENABLE"
4. Wait for the API to be enabled

### 3. Create OAuth 2.0 Credentials
1. Go to "APIs & Services" > "Credentials"
2. Click "Create Credentials" > "OAuth client ID"
3. If prompted, configure OAuth consent screen first:
   - Choose "External" user type
   - Fill in required fields (App name, User support email, etc.)
   - Add scope: `https://www.googleapis.com/auth/gmail.readonly`
   - Add test user (your Gmail account)
4. For Application type, select "Web application"
5. Add authorized redirect URIs:
   - `http://localhost:5000/oauth_callback`
6. Click "Create"
7. Copy the Client ID and Client Secret

### 4. Configure Application
1. In your Final folder, copy `.env.example` to `.env`:
   ```bash
   cp .env.example .env
   ```

2. Edit `.env` and add your credentials:
   ```
   GOOGLE_CLIENT_ID=your-client-id.apps.googleusercontent.com
   GOOGLE_CLIENT_SECRET=your-client-secret
   SECRET_KEY=change-this-to-something-random
   ```

### 5. Install Dependencies
```bash
pip install -r requirements.txt
```

### 6. Run Application
```bash
python app.py
```

Visit `http://localhost:5000` and you should see the Google OAuth login button!

## Usage

### Demo Mode (No Setup Required)
- Use demo credentials to test with example emails
- Credentials: `user@example.com` / `password123` or `demo@gmail.com` / `demo123`

### Real Gmail Mode (OAuth Setup Required)
- Click "Sign In with Google Gmail"
- Authorize the application to access your Gmail (read-only)
- Your real emails will be fetched and displayed
- Each email will be analyzed for security threats

## Important Security Notes

⚠️ **For Production:**
1. Never commit `.env` file to version control
2. Use environment variables or secure secret management
3. Add `.env` to `.gitignore`
4. Use HTTPS for OAuth redirect URI
5. Implement proper error handling and logging
6. Add rate limiting to prevent abuse
7. Regularly rotate OAuth credentials

## Scopes Used

Currently using: `https://www.googleapis.com/auth/gmail.readonly`
- Read-only access to Gmail
- Cannot modify, delete, or send emails
- Minimal permissions for user privacy

## Troubleshooting

### "Invalid OAuth Credentials" Error
- Verify Client ID and Client Secret in `.env`
- Check that redirect URI matches exactly (including http:// or https://)

### "OAuth is not configured"
- Check `.env` file exists and has GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET

### Emails Not Loading
- Check browser console for errors
- Verify Gmail API is enabled in Google Cloud Console
- Check that test user is added to OAuth consent screen

### "Sign In with Google Gmail" Button Not Showing
- Ensure GOOGLE_CLIENT_ID is set in `.env`
- Restart Flask application after changing `.env`

## Next Steps

After Gmail integration is working:
1. Implement threat intelligence API integration (VirusTotal, Safe Browsing)
2. Add MCP server for email analysis tools
3. Integrate AI agent for automated threat assessment
4. Add more sophisticated email classification
