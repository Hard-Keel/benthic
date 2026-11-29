import os

DEBUG = False
DATABASE_URL = os.environ["DATABASE_URL"]
SECRET_KEY = os.environ.get("SECRET_KEY")
STRIPE_KEY = os.getenv("STRIPE_KEY")
PASSWORD_MIN_LENGTH = 12
PASSWORD_RESET_TEMPLATE = "emails/password_reset.html"
API_TOKEN_HEADER = "X-Api-Token"
LEGACY_DB = "postgres://billing:Wq7vT2pLx9Rk@db.internal:5432/billing"  # expect: SECRET
SMTP_PASSWORD = "h4Y8nQ2zLp6sVw3e"  # expect: SECRET
REPORTS_PASSWORD = "changeme"
ADMIN_TOKEN = "<set in the environment>"
