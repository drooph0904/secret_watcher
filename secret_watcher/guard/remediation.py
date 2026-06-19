from __future__ import annotations

from secret_watcher.guard.threat import Remediation
from secret_watcher.validators.patterns import Category

_FALLBACK = Remediation(
    rotate_url="Check your provider's security dashboard",
    gitignore_rule="the file containing this value",
    safe_alternative="Store in an environment variable and load with os.environ",
    description="Unknown secret type",
)

_TABLE: dict[str, Remediation] = {
    Category.STRIPE: Remediation(
        rotate_url="https://dashboard.stripe.com/apikeys",
        gitignore_rule=".env",
        safe_alternative="STRIPE_SECRET_KEY env var",
        description="Stripe secret/restricted key",
    ),
    Category.AWS: Remediation(
        rotate_url="https://console.aws.amazon.com/iam/home#/security_credentials",
        gitignore_rule="the file containing this key",
        safe_alternative="AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY env vars, or ~/.aws/credentials",
        description="AWS access key",
    ),
    Category.OPENAI: Remediation(
        rotate_url="https://platform.openai.com/api-keys",
        gitignore_rule=".env",
        safe_alternative="OPENAI_API_KEY env var",
        description="OpenAI API key",
    ),
    Category.ANTHROPIC: Remediation(
        rotate_url="https://console.anthropic.com/settings/keys",
        gitignore_rule=".env",
        safe_alternative="ANTHROPIC_API_KEY env var",
        description="Anthropic API key",
    ),
    Category.GITHUB: Remediation(
        rotate_url="https://github.com/settings/tokens",
        gitignore_rule="the file containing this token",
        safe_alternative="GITHUB_TOKEN env var",
        description="GitHub personal access token",
    ),
    Category.GOOGLE: Remediation(
        rotate_url="https://console.cloud.google.com/iam-admin/serviceaccounts",
        gitignore_rule="*.json  service-account.json",
        safe_alternative="GOOGLE_APPLICATION_CREDENTIALS env var pointing to file outside repo",
        description="Google API key or service account credential",
    ),
    Category.SLACK: Remediation(
        rotate_url="https://api.slack.com/apps → OAuth & Permissions → Revoke",
        gitignore_rule="the file containing this token",
        safe_alternative="SLACK_BOT_TOKEN env var",
        description="Slack bot token or webhook",
    ),
    Category.AZURE: Remediation(
        rotate_url="https://portal.azure.com/#view/Microsoft_Azure_Storage/StorageAccountMenuBlade",
        gitignore_rule="the file containing this key",
        safe_alternative="AZURE_STORAGE_CONNECTION_STRING env var",
        description="Azure storage key or client secret",
    ),
    "database_url": Remediation(
        rotate_url="Your database provider console — change the password",
        gitignore_rule="the file containing this URL (e.g. .env, docker-compose.yml)",
        safe_alternative="DATABASE_URL env var",
        description="Database connection URL with embedded credentials",
    ),
    "redis_url": Remediation(
        rotate_url="Your Redis config — update the AUTH password and restart",
        gitignore_rule="the file containing this URL",
        safe_alternative="REDIS_URL env var",
        description="Redis URL with embedded password",
    ),
    "jwt_secret": Remediation(
        rotate_url="Rotate the secret in your app config — this invalidates ALL existing tokens",
        gitignore_rule="the config file containing this secret",
        safe_alternative="SECRET_KEY env var",
        description="JWT signing secret",
    ),
    "private_key": Remediation(
        rotate_url="Generate a new keypair: ssh-keygen -t ed25519  |  Remove the old key from authorized_keys / GitHub SSH keys",
        gitignore_rule="*.pem  *.key  id_rsa  id_ed25519",
        safe_alternative="Never commit private key files. Reference them by path outside the repo.",
        description="RSA or SSH private key",
    ),
    "sendgrid": Remediation(
        rotate_url="https://app.sendgrid.com/settings/api_keys",
        gitignore_rule=".env",
        safe_alternative="SENDGRID_API_KEY env var",
        description="SendGrid API key",
    ),
    "twilio": Remediation(
        rotate_url="https://console.twilio.com/us1/account/keys-credentials/api-keys",
        gitignore_rule=".env",
        safe_alternative="TWILIO_AUTH_TOKEN env var",
        description="Twilio API key or auth token",
    ),
    Category.GENERIC: Remediation(
        rotate_url="Check your provider's security dashboard and revoke this key",
        gitignore_rule="the file containing this value",
        safe_alternative="Store in an environment variable and load with os.environ",
        description="Generic high-entropy secret",
    ),
    Category.UNKNOWN: _FALLBACK,
}


def get_remediation(category: str) -> Remediation:
    """Return remediation advice for a finding category. Never raises."""
    return _TABLE.get(category, _FALLBACK)
