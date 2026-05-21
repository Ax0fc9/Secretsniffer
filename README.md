🔍 SecretSniffer

Pre-commit secret scanner. Stop leaking API keys. Start sleeping at night.

  ███████╗███████╗ ██████╗██████╗ ███████╗████████╗
  ██╔════╝██╔════╝██╔════╝██╔══██╗██╔════╝╚══██╔══╝
  ███████╗█████╗  ██║     ██████╔╝█████╗     ██║   
  ╚════██║██╔══╝  ██║     ██╔══██╗██╔══╝     ██║   
  ███████║███████╗╚██████╗██║  ██║███████╗   ██║   
  ╚══════╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚══════╝   ╚═╝  
  ███████╗███╗   ██╗██╗███████╗███████╗███████╗██████╗ 
  ██╔════╝████╗  ██║██║██╔════╝██╔════╝██╔════╝██╔══██╗
  ███████╗██╔██╗ ██║██║█████╗  █████╗  █████╗  ██████╔╝
  ╚════██║██║╚██╗██║██║██╔══╝  ██╔══╝  ██╔══╝  ██╔══██╗
  ███████║██║ ╚████║██║██║     ██║     ███████╗██║  ██║
  ╚══════╝╚═╝  ╚═══╝╚═╝╚═╝     ╚═╝     ╚══════╝╚═╝  ╚═╝
SecretSniffer is a zero-dependency Python CLI that scans your project for leaked API keys, secrets, and .env files before they ever reach git. It installs as a git pre-commit hook and silently guards every commit.

⚡ Install in One Command
bashcurl -sSL https://raw.githubusercontent.com/yourname/secretsniffer/main/install.sh | bash
Or clone and install locally:
bashgit clone https://github.com/yourname/secretsniffer
cd secretsniffer
bash install.sh
Requirements: Python 3.8+ — zero external dependencies, pure stdlib.

🚀 Usage
Scan your project right now
bashsecretsniffer scan
Install as a git pre-commit hook (recommended)
bashcd /your/project
secretsniffer install
Every future git commit will now be scanned automatically. If secrets are found, the commit is blocked.
Show recommended .gitignore additions
bashsecretsniffer gitignore
Remove the hook
bashsecretsniffer uninstall

🛡️ What SecretSniffer Detects
CategoryPatterns☁️ AWSAccess Key IDs (AKIA…), Secret Access Keys🔵 Google / GCPAPI Keys (AIza…), OAuth Client Secrets, Firebase🟦 AzureStorage Account Keys🐙 GitHubPersonal Access Tokens (ghp_…), OAuth Tokens (gho_…)🦊 GitLabPersonal Access Tokens (glpat-…)💳 StripeSecret Keys (sk_live_…), Publishable Keys (pk_live_…)💬 SlackBot Tokens (xox…), Webhook URLs📱 TwilioAuth Tokens🤖 TelegramBot Tokens🎮 DiscordBot Tokens🧠 OpenAIAPI Keys (sk-…)🤖 AnthropicAPI Keys (sk-ant-…)🤗 HuggingFaceUser Tokens (hf_…)🗄️ DatabasesMongoDB, PostgreSQL, MySQL, Redis connection strings🔑 Private KeysRSA, EC, OpenSSH, PGP private key blocks🪙 JWTBearer tokens📧 SendGrid / MailgunAPI Keys📦 NPMAuth tokens (npm_…)🌍 Genericapi_key=, secret_key=, password=, access_token= assignments📄 .env filesAny .env, .env.local, .env.production, .envrc, etc.

🔒 How the Hook Works
You run: git commit -m "update"
           │
           ▼
  [pre-commit hook fires]
           │
           ▼
  SecretSniffer scans staged files
           │
     ┌─────┴──────┐
     │            │
  Clean ✔      Issues found ✖
     │            │
  Commit       Commit BLOCKED
  proceeds     (detailed report shown)
When a secret is found, the commit is blocked with a clear report showing:

The file and exact line number
The severity level (CRITICAL / HIGH / MEDIUM)
A redacted preview of the matched value
Actionable fix instructions


🆘 Emergency Bypass
If you absolutely need to commit (e.g., the detection is a false positive):
bashgit commit --no-verify -m "your message"
Do not use this to bypass real secrets. Rotate any exposed credentials immediately — once pushed, assume they're compromised.

📂 False Positive Handling
SecretSniffer is intentionally strict. To handle legitimate false positives:

Use placeholder values in example files:

   API_KEY=your-api-key-here

Name example files clearly (they won't match .env patterns):

   .env.example
   .env.template

Use --no-verify only when you're certain it's a false positive.


📋 File Structure
secretsniffer/
├── secretsniffer.py   # Main CLI + scanner engine + hook installer
├── install.sh         # One-line installer script
└── README.md          # This file

🔧 Manual Installation (No curl)
bash# 1. Download the script
wget https://raw.githubusercontent.com/yourname/secretsniffer/main/secretsniffer.py

# 2. Make it executable
chmod +x secretsniffer.py

# 3. Move to PATH
sudo mv secretsniffer.py /usr/local/bin/secretsniffer

# 4. Install the git hook in your repo
cd /your/project
secretsniffer install

🧪 Test It
After installing, test detection works:
bash# Create a file with a fake secret
echo 'OPENAI_API_KEY=sk-proj-aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890abcdefghij' > /tmp/test_leak.py

# Scan it
secretsniffer scan --path /tmp
You should see a CRITICAL finding for OpenAI API Key.

📜 License
MIT — free for personal and commercial use.

👤 Author
Built by a developer who once pushed an AWS key to a public repo. Never again.

"The best time to stop a leak was before the commit. The second best time is now."