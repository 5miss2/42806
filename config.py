import os

basedir = os.path.abspath(os.path.dirname(__file__))

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'building-access-control-secret-key-2024-change-in-production'
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL') or \
        'sqlite:///' + os.path.join(basedir, 'building_access.db')
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    TEMP_PASSWORD_LENGTH = 6
    TEMP_PASSWORD_EXPIRY_HOURS = 24
    TEMP_PASSWORD_MAX_USES = 1
    TEMP_PASSWORD_MAX_VALIDITY_HOURS = 168
    
    MAX_LOGIN_ATTEMPTS = 5
    LOGIN_LOCKOUT_MINUTES = 15
    
    SESSION_COOKIE_SECURE = os.environ.get('SESSION_COOKIE_SECURE', 'False').lower() == 'true'
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    PERMANENT_SESSION_LIFETIME = 8 * 3600
    
    ITEMS_PER_PAGE = 20
    
    WTF_CSRF_ENABLED = True
    WTF_CSRF_TIME_LIMIT = 3600
