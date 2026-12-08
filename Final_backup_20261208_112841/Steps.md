# AI-Powered Gmail Security Inbox – Project Breakdown & Implementation Steps

## Project Overview
Develop a web application that connects to a user's Gmail account and functions as an intelligent email security inbox. The application automatically analyzes incoming emails and identifies potential phishing attempts, malicious links, suspicious attachments, and sender impersonation before user interaction.

---

## 1. User Authentication & Gmail Integration

### Objective
Enable secure OAuth login and establish connection to Gmail API for inbox management.

### Required Technologies & Libraries
- **Google OAuth 2.0**: Authentication framework
- **Google Gmail API**: Email retrieval and metadata
- **Flask/FastAPI**: Web framework for OAuth callback
- **google-auth-oauthlib**: Python OAuth library
- **google-auth-httplib2**: HTTP authentication
- **google-api-python-client**: Gmail API client

### Implementation Steps

#### Step 1.1: Set Up Google Cloud Project
- Create Google Cloud Project
- Enable Gmail API
- Create OAuth 2.0 credentials (Web application type)
- Configure authorized redirect URIs (e.g., http://localhost:5000/callback)
- Download credentials JSON file

#### Step 1.2: Implement OAuth Login Flow
- Create login endpoint that initiates OAuth flow
- Implement redirect to Google consent screen
- Handle callback with authorization code
- Exchange code for access and refresh tokens
- Store tokens securely (session/database)

#### Step 1.3: Gmail API Connection
- Initialize Gmail API client with user credentials
- Implement inbox retrieval function
- Request minimal required scopes (read-only for MVP)
- Handle token refresh for expired sessions

#### Step 1.4: Inbox Retrieval
- Fetch recent emails from user inbox
- Extract metadata: sender, subject, timestamp, labels
- Handle pagination for large inboxes
- Store email IDs and basic info in session/cache

### Contribution to Overall Project
- Foundation for all subsequent email analysis
- Ensures user data privacy through read-only permissions
- Enables personalized email processing

### MVP Scope
- Basic OAuth login with token storage
- Retrieve last 20 emails from inbox
- Display email list with basic info

---

## 2. Email Analysis

### Objective
Extract and normalize email components for threat assessment.

### Required Technologies & Libraries
- **email-parser**: Parse email headers and structure
- **urllib.parse**: URL extraction and parsing
- **html2text**: HTML to text conversion
- **python-magic** or **python-pptx**: Attachment analysis

### Implementation Steps

#### Step 2.1: Extract Email Headers
- Parse raw email message
- Extract: From, To, Subject, Date, Reply-To, List-Unsubscribe
- Extract SPF, DKIM, DMARC authentication headers
- Identify spoofed sender indicators

#### Step 2.2: Content Analysis
- Extract email body (both HTML and plain text)
- Remove HTML tags and scripts for analysis
- Identify embedded links and extract URLs
- Extract email domain and sender domain

#### Step 2.3: Attachment Detection
- Identify all attachments in email
- Extract: filename, MIME type, file size
- Flag suspicious file types (.exe, .zip, .scr, macros in Office docs)
- Note: Don't download for MVP (privacy/security)

#### Step 2.4: URL Extraction
- Find all URLs in email body and headers
- Normalize URLs (handle shortened links, redirects conceptually)
- Extract domain and path information
- Identify suspicious patterns (typos, homoglyphs)

#### Step 2.5: Normalize Email Data Structure
- Create Email object with standardized fields
- Structure: sender_email, sender_domain, subject, urls, attachments, headers
- Create intermediate representation for AI analysis

### Contribution to Overall Project
- Provides clean data for threat intelligence queries
- Enables pattern matching for phishing indicators
- Supports domain reputation and URL scanning

### MVP Scope
- Extract basic headers and content
- Find and list URLs
- Identify attachment types
- Create Email data class for standardization

---

## 3. Threat Intelligence Integration

### Objective
Query external security APIs to assess email components for known threats.

### Required Technologies & Libraries
- **requests**: HTTP library for API calls
- **VirusTotal API**: File and URL scanning
- **Google Safe Browsing API**: Malicious URL detection
- **AbuseIPDB API**: IP reputation checking
- **DNS library**: Domain reputation (via MX record checks)
- **WHOIS** or **python-whois**: Domain registration info

### Implementation Steps

#### Step 3.1: VirusTotal Integration
- Register for VirusTotal API key
- Implement URL scanning function
- Implement file hash scanning (for attachment analysis)
- Cache results to minimize API calls
- Handle rate limiting (quota management)

#### Step 3.2: Google Safe Browsing Integration
- Register for Safe Browsing API key
- Implement URL threat detection
- Categorize threats: malware, phishing, unwanted software
- Cache safe/unsafe classification

#### Step 3.3: AbuseIPDB Integration
- Register for AbuseIPDB API key
- Extract IPs from email headers (Received headers)
- Query IP reputation
- Assess abuse scores and threat categorization

#### Step 3.4: Domain Reputation Checks
- Implement MX record validation (legitimate domain?)
- Check domain age (WHOIS data)
- Identify domain typosquatting (fuzzy matching against known domains)
- Assess DMARC/SPF/DKIM presence and validity

#### Step 3.5: Create Threat Intelligence Aggregator
- Combine results from multiple sources
- Assign confidence scores
- Prioritize critical threats
- Handle API failures gracefully (fallback)

### Contribution to Overall Project
- Provides objective threat data
- Feeds into AI risk assessment
- Enables evidence-based security classification

### MVP Scope
- Integrate 2-3 key APIs (VirusTotal, Safe Browsing, basic domain checks)
- Implement caching to reduce API calls
- Create result aggregator
- Handle basic rate limiting

---

## 4. Custom MCP Servers & Tools

### Objective
Develop Model Context Protocol servers that expose email analysis and threat intelligence as reusable tools for AI agents.

### Required Technologies & Libraries
- **MCP SDK**: Model Context Protocol framework
- **FastMCP** or **Claude SDK**: Simplified MCP server creation
- **Pydantic**: Data validation for tool inputs/outputs
- **asyncio**: Asynchronous tool execution

### Implementation Steps

#### Step 4.1: Design Tool Interfaces
- **Tool 1: analyze_email_structure**
  - Input: raw email or email_id
  - Output: normalized email data, extracted URLs, attachments
  
- **Tool 2: scan_url**
  - Input: URL
  - Output: threat status, detection engines, verdict
  
- **Tool 3: check_domain_reputation**
  - Input: domain name
  - Output: reputation score, MX records, domain age, DMARC/SPF status
  
- **Tool 4: check_sender_legitimacy**
  - Input: sender_email, domain
  - Output: SPF/DKIM/DMARC results, authentication status
  
- **Tool 5: analyze_attachment_risk**
  - Input: filename, MIME type, file size
  - Output: risk level, suspicious indicators, recommended action

#### Step 4.2: Implement MCP Server
- Create FastMCP server or Claude SDK MCP wrapper
- Register tools with proper schemas
- Implement error handling and logging
- Add tool parameter validation

#### Step 4.3: Develop Tool Implementations
- Integrate with threat intelligence APIs from Section 3
- Implement caching layer
- Add timeout handling for external API calls
- Return structured JSON responses

#### Step 4.4: Test Tool Execution
- Create test cases for each tool
- Verify input/output contracts
- Test error scenarios
- Performance test for latency

### Contribution to Overall Project
- Enables AI agent to investigate suspicious emails systematically
- Provides standardized interface for security analysis
- Allows reuse of tools across different projects
- Demonstrates MCP server architecture

### MVP Scope
- Create 3-4 core tools (analyze_email, scan_url, check_domain, assess_attachment)
- Implement MCP server with basic tool registration
- Integrate with threat intelligence APIs
- Simple synchronous implementation (async as enhancement)

---

## 5. AI Agent & Skills

### Objective
Create an intelligent agent using Gemini and LangChain that orchestrates security analysis and investigates suspicious emails.

### Required Technologies & Libraries
- **LangChain**: Agent framework and orchestration
- **Google Generative AI (Gemini)**: LLM for reasoning
- **MCP SDK**: Tool calling to custom MCP servers
- **Pydantic**: Skill and tool definitions
- **json**: Structured output handling

### Implementation Steps

#### Step 5.1: Set Up LangChain Agent
- Initialize Gemini LLM with appropriate model (gemini-2.0, gemini-1.5-pro)
- Configure agent type (ReAct, Tool-using Agent)
- Set up tool calling interface to MCP server

#### Step 5.2: Create Email Investigation Skill
- **Skill Name**: investigate_suspicious_email
- **Inputs**: email_id, raw email, preliminary risk indicators
- **Process**:
  - Extract email components
  - Scan URLs using MCP tool
  - Check sender domain reputation
  - Analyze attachment metadata
  - Cross-reference threat intelligence
- **Output**: structured threat assessment with evidence

#### Step 5.3: Create Phishing Detection Skill
- **Skill Name**: detect_phishing_indicators
- **Checks**:
  - Urgency language patterns
  - Spoofed sender detection (domain similarity)
  - Credential harvesting URLs
  - Fake login form detection patterns
  - Unusual sender from trusted domain
- **Output**: phishing score, detected indicators, confidence level

#### Step 5.4: Create Attachment Analysis Skill
- **Skill Name**: assess_attachment_threats
- **Checks**:
  - Executable and macro-enabled files
  - Double extensions
  - File size anomalies
  - Known malicious hashes (VirusTotal)
- **Output**: attachment risk level, specific threats

#### Step 5.5: Implement Agent Reasoning Loop
- Agent receives email
- Decides which skills/tools to invoke
- Chains tool calls based on results
- Synthesizes findings into unified assessment
- Generates investigation report

#### Step 5.6: Add Few-Shot Examples
- Provide examples of phishing emails and legitimate emails
- Train agent on threat patterns
- Improve reasoning accuracy

### Contribution to Overall Project
- Core intelligence engine
- Demonstrates AI agent + MCP integration
- Enables scalable security analysis
- Reusable skills for other projects

### MVP Scope
- Implement basic LangChain agent with Gemini
- Create 2 core skills (phishing detection, URL analysis)
- Demonstrate tool calling to MCP server
- Simple reasoning loop without complex chains

---

## 6. Email Classification

### Objective
Categorize emails and assign risk scores based on investigation results.

### Required Technologies & Libraries
- **Pydantic**: Data models for classification
- **numpy/scipy**: Score calculations
- **json**: Structured output

### Implementation Steps

#### Step 6.1: Define Classification Categories
- **SAFE**: No threats detected, legitimate email
- **SUSPICIOUS**: Minor red flags, potential risk
- **MALICIOUS**: Clear threats detected, should not be opened

#### Step 6.2: Create Risk Scoring Algorithm
- Base score: 0 (safe) to 100 (malicious)
- Factors considered:
  - Sender authentication (SPF/DKIM/DMARC): +5-15 points if failed
  - Known malicious URL: +25-50 points
  - Phishing indicators: +10-30 points
  - Suspicious attachment: +15-40 points
  - Domain reputation: +5-20 points
  - Urgency language (phishing pattern): +5-15 points
  
#### Step 6.3: Implement Classification Logic
```
if risk_score >= 70:
    classification = MALICIOUS
elif risk_score >= 40:
    classification = SUSPICIOUS
else:
    classification = SAFE
```

#### Step 6.4: Create Investigation Evidence Report
- List all detected threats with sources
- Provide confidence scores
- Suggest user actions
- Include investigation chains and reasoning

#### Step 6.5: Add Explainability
- Explain why each email was classified
- Highlight key risk factors
- Provide remediation suggestions

### Contribution to Overall Project
- Provides actionable security recommendations
- Enables user decision-making with evidence
- Creates audit trail for security incidents

### MVP Scope
- Simple classification model (3 categories)
- Basic risk scoring algorithm
- Threat evidence listing
- Clear risk explanations

---

## 7. Web Application & Dashboard

### Objective
Create user interface for viewing classified emails and security analysis results.

### Required Technologies & Libraries
- **Flask/FastAPI**: Web framework
- **Jinja2/React**: Frontend templating or component library
- **Bootstrap/Tailwind CSS**: UI styling
- **Chart.js or similar**: Threat statistics visualization
- **SQLite/PostgreSQL**: Email storage and classification cache

### Implementation Steps

#### Step 7.1: Design Dashboard Layout
- **Top Section**: Security summary statistics
  - Total emails processed today
  - Threats detected count
  - Phishing attempts blocked
  
- **Middle Section**: Email inbox list
  - Risk level indicator (color-coded)
  - Sender, Subject, Timestamp
  - Classification badge (Safe/Suspicious/Malicious)
  - Risk score visualization (0-100 scale)
  
- **Bottom Section**: Threat intelligence summary
  - Most common threat types
  - Top malicious domains/senders
  - API call statistics

#### Step 7.2: Implement Email Details View
- Display full email metadata
- Show investigation results
- Display threat intelligence findings
- Highlight risky elements
- Provide evidence-based explanations

#### Step 7.3: Create Classification Visualization
- Color coding: Green (safe), Yellow (suspicious), Red (malicious)
- Risk score gauge/progress bar
- Threat type icons/badges
- Investigation timestamp

#### Step 7.4: Implement User Actions
- Mark email as false positive/false negative (feedback)
- Report email to Gmail as phishing
- Whitelist sender (if confident)
- View raw email source
- Download investigation report

#### Step 7.5: Add Security Controls
- Session-based authentication (linked to OAuth)
- Display minimal PII from emails (hide full content initially)
- Logout functionality
- Rate limiting on API calls

#### Step 7.6: Implement Responsive Design
- Mobile-friendly layout
- Collapsible email details
- Touch-friendly buttons

### Contribution to Overall Project
- User-facing interface for all analysis
- Presents complex security data accessibly
- Enables informed user decisions
- Demonstrates full end-to-end security workflow

### MVP Scope
- Simple Flask app with Jinja2 templates
- Email inbox list with risk indicators
- Email details page with threat findings
- Basic CSS styling (no complex JS framework)
- In-memory or SQLite storage for email cache

---

## 8. Security & Data Privacy

### Objective
Protect user data, API credentials, and ensure minimal exposure of private email content.

### Required Technologies & Libraries
- **python-dotenv**: Environment variable management
- **cryptography**: Credential encryption
- **hashlib**: Hashing sensitive data
- **secrets**: Secure token generation

### Implementation Steps

#### Step 8.1: Secure API Key Management
- Store all API keys in environment variables (.env file)
- Never commit credentials to version control
- Use separate keys for development/production
- Implement key rotation strategy

#### Step 8.2: Protect Gmail Credentials
- Use OAuth tokens (never store password)
- Implement token refresh without user re-authentication
- Store tokens encrypted in secure session storage
- Implement token expiration/revocation

#### Step 8.3: Minimize Email Content Exposure
- Extract only necessary data for analysis
- Hash full email bodies for caching (if needed)
- Don't store full email text locally (except in memory)
- Log only metadata, never full content

#### Step 8.4: Implement Read-Only Gmail Permissions
- Request only "readonly" scope for Gmail API
- Avoid requesting full Gmail control
- Document why each permission is needed
- Review permissions regularly

#### Step 8.5: Input Validation & Sanitization
- Validate all user inputs
- Sanitize URLs before processing
- Prevent injection attacks
- Use parameterized API calls

#### Step 8.6: Add Security Headers
- Implement CSRF protection
- Use secure cookies (HttpOnly, Secure flags)
- Add X-Frame-Options, X-Content-Type-Options headers
- Implement Content Security Policy

#### Step 8.7: Logging & Audit Trail
- Log security events (not full email content)
- Track user actions
- Monitor API rate limits
- Alert on suspicious activities

### Contribution to Overall Project
- Ensures user trust and compliance
- Protects against data breaches
- Demonstrates security best practices
- Required for real-world deployment

### MVP Scope
- Environment variables for API keys
- Secure OAuth token handling
- Read-only Gmail permissions
- Basic input validation
- Encrypted session storage

---

## 9. Testing & Demonstration

### Objective
Validate system against various email types and document capabilities.

### Required Technologies & Libraries
- **pytest**: Unit testing framework
- **unittest.mock**: Mocking external APIs
- **faker**: Generate test data
- **hypothesis**: Property-based testing

### Implementation Steps

#### Step 9.1: Create Test Email Dataset
- **Legitimate Emails** (5-10 samples):
  - From known organizations (Google, Microsoft, etc.)
  - Properly authenticated
  - No suspicious indicators
  
- **Phishing Emails** (5-10 samples):
  - Spoofed sender (similar domain)
  - Urgency language
  - Credential harvesting links
  - Fake login forms
  
- **Suspicious URLs** (10-15 samples):
  - Shortened URLs with malicious destination
  - IP-based URLs
  - Homoglyph domains
  - Newly registered domains
  
- **Malicious Attachments** (conceptual, don't download):
  - Known malware hashes (VirusTotal samples)
  - Double-extension files
  - Macro-enabled documents
  - Executable files

#### Step 9.2: Unit Tests for Email Analysis
- Test header extraction accuracy
- Test URL parsing from various formats
- Test attachment detection
- Test domain extraction

#### Step 9.3: Integration Tests
- Test OAuth flow (with mock Google API)
- Test Gmail API integration
- Test MCP tool calling
- Test agent reasoning loop

#### Step 9.4: Security Tests
- Test credential handling
- Test input validation
- Test permission enforcement
- Test rate limiting

#### Step 9.5: Performance Tests
- Measure email analysis latency
- Measure MCP tool response time
- Measure agent reasoning time
- Measure dashboard load time

#### Step 9.6: End-to-End Demo Scenarios

**Scenario 1: Legitimate Email Processing**
- Receive email from trusted sender
- System should classify as SAFE
- Show low risk score
- Display minimal alerts

**Scenario 2: Phishing Email Detection**
- Receive spear-phishing email
- System should classify as SUSPICIOUS/MALICIOUS
- Highlight sender spoofing
- Flag credential harvesting URLs
- Show investigation evidence

**Scenario 3: Malicious URL in Newsletter**
- Receive newsletter with VirusTotal-flagged URL
- System should classify as SUSPICIOUS
- Show URL reputation results
- Recommend not clicking link

**Scenario 4: Attachment Risk Assessment**
- Receive email with executable attachment
- System should flag attachment risk
- Show reasoning from attachment analysis skill
- Recommend quarantine action

**Scenario 5: Dashboard Overview**
- Show email inbox with mixed classifications
- Demonstrate threat statistics
- Display investigation results
- Show user action capabilities

#### Step 9.7: Create Demonstration Screencast
- Record end-to-end workflow
- Show Gmail login
- Display email processing
- Show dashboard and threat findings
- Demonstrate investigation details
- Explain AI agent reasoning

### Contribution to Overall Project
- Validates system correctness
- Demonstrates all components working together
- Provides evidence of security effectiveness
- Documents system capabilities

### MVP Scope
- 3-5 test emails (mix of legitimate and malicious)
- Basic unit tests for critical functions
- One end-to-end demo scenario (phishing detection)
- Simple documentation of test results

---

## Project Timeline & MVP Prioritization

### Phase 1: Foundation (Week 1-2)
1. **User Authentication & Gmail Integration** ✓
2. **Email Analysis** ✓
3. Basic **Testing Setup**

### Phase 2: Threat Intelligence (Week 2-3)
4. **Threat Intelligence Integration** (2-3 key APIs)
5. **Custom MCP Servers** (3-4 tools)

### Phase 3: AI & Classification (Week 3-4)
6. **AI Agent & Skills** (basic phishing detection)
7. **Email Classification** (risk scoring)

### Phase 4: User Interface & Deployment (Week 4-5)
8. **Web Application & Dashboard** (basic Flask app)
9. **Security & Data Privacy** (throughout all phases)

### Phase 5: Testing & Demo (Week 5-6)
10. Complete **Testing & Demonstration**
11. Create screencast and documentation

---

## Key Technical Decisions for MVP

### Architecture
- **Monolithic Flask app** for simplicity (not microservices)
- **In-memory or SQLite** email cache (not production database)
- **Synchronous MCP tools** (not async)
- **Single MCP server** (not distributed)

### Technology Stack
- **Backend**: Python 3.10+, Flask, LangChain
- **LLM**: Google Gemini API
- **Frontend**: Flask + Jinja2 + Bootstrap (simple, no React needed)
- **APIs**: VirusTotal, Google Safe Browsing, basic DNS checks
- **Storage**: SQLite (for email cache), session-based auth

### Scope Boundaries
- **In Scope**: Analysis of received emails only
- **Out of Scope**: Sent emails, drafts, automatic response actions
- **In Scope**: Read-only viewing of email classifications
- **Out of Scope**: Email filtering/moving (read-only MVP)

---

## Success Criteria for MVP

✅ User can OAuth login with Google  
✅ System retrieves and displays Gmail inbox  
✅ Each email is analyzed and classified (Safe/Suspicious/Malicious)  
✅ Risk scores are calculated with reasoning  
✅ Dashboard displays email list with threat indicators  
✅ Clicking email shows investigation details and threat evidence  
✅ MCP server is running with 3-4 security analysis tools  
✅ AI agent uses tools to reason about email threats  
✅ System successfully detects common phishing patterns  
✅ All API credentials are secured in environment variables  
✅ At least 2-3 threat intelligence APIs are integrated  
✅ Demonstration with 5+ test emails shows system working end-to-end  

---

## Deployment Considerations (Post-MVP)

- Containerization (Docker) for consistency
- Production Gmail API credentials and scopes
- Real database (PostgreSQL) for scaling
- API rate limiting and caching layer
- Monitoring and alerting
- Scheduled email analysis (background jobs)
- Multi-user support with per-user data isolation
- Threat feeds auto-update
- Machine learning model fine-tuning on classified emails

