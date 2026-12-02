# Settings of the Django client of sello: no database, sessions in a signed
# cookie (the PKCE verifier and state live there between the two views).
import os

SECRET_KEY = "sello-django-client-not-secret"
DEBUG = False
ALLOWED_HOSTS = ["django.sello.test", "127.0.0.1"]
INSTALLED_APPS = ["sello_client"]
MIDDLEWARE = ["django.contrib.sessions.middleware.SessionMiddleware"]
ROOT_URLCONF = "sello_client.urls"
DATABASES = {}
SESSION_ENGINE = "django.contrib.sessions.backends.signed_cookies"
USE_TZ = True

# Set by sello when it starts the container.
AUTH_URL = os.environ.get("AUTH_URL", "http://auth.sello.test:9999")
OAUTH_CLIENT_ID = os.environ.get("OAUTH_CLIENT_ID", "")
OAUTH_CLIENT_SECRET = os.environ.get("OAUTH_CLIENT_SECRET", "")
OAUTH_REDIRECT_URI = os.environ.get("OAUTH_REDIRECT_URI", "http://localhost/callback")
HISTORY_DIR = os.environ.get("SELLO_HISTORY_DIR", "/sello")
