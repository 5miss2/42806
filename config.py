import os

basedir = os.path.abspath(os.path.dirname(__file__))

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'building-access-control-secret-key-2024'
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL') or \
        'sqlite:///' + os.path.join(basedir, 'building_access.db')
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    
    # 临时密码配置
    TEMP_PASSWORD_LENGTH = 6
    TEMP_PASSWORD_EXPIRY_HOURS = 24
    
    # 分页配置
    ITEMS_PER_PAGE = 20
