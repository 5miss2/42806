from flask import Flask, render_template, redirect, url_for, flash, request, abort
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, BooleanField, SubmitField, SelectField, TextAreaField, DateTimeField, IntegerField
from wtforms.validators import DataRequired, Email, EqualTo, Length, ValidationError, Regexp, NumberRange
from datetime import datetime, timedelta, date, time
from urllib.parse import urlparse
import secrets
import string
import re
from functools import wraps
from config import Config

app = Flask(__name__)
app.config.from_object(Config)

app.config.update(
    SESSION_COOKIE_SECURE=False,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = '请先登录以访问此页面。'
login_manager.session_protection = 'strong'

MAX_LOGIN_ATTEMPTS = 5
LOGIN_LOCKOUT_TIME = 15

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    phone = db.Column(db.String(20))
    full_name = db.Column(db.String(64))
    room_number = db.Column(db.String(20))
    role = db.Column(db.String(20), default='resident')
    is_active = db.Column(db.Boolean, default=True)
    last_login_at = db.Column(db.DateTime)
    last_login_ip = db.Column(db.String(45))
    login_attempts = db.Column(db.Integer, default=0)
    locked_until = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    access_logs = db.relationship('AccessLog', backref='user', lazy='dynamic')
    temp_passwords = db.relationship('TempPassword', backref='user', lazy='dynamic')
    visitor_appointments = db.relationship('VisitorAppointment', backref='resident', lazy='dynamic')
    inspection_records = db.relationship('InspectionRecord', backref='inspector', lazy='dynamic')
    blacklist_entries = db.relationship('Blacklist', backref='added_by_user', lazy='dynamic')
    
    def set_password(self, password):
        from werkzeug.security import generate_password_hash
        self.password_hash = generate_password_hash(password, method='pbkdf2:sha256', salt_length=16)
    
    def check_password(self, password):
        from werkzeug.security import check_password_hash
        return check_password_hash(self.password_hash, password)
    
    def is_admin(self):
        return self.role == 'admin'
    
    def is_locked(self):
        if self.locked_until and datetime.utcnow() < self.locked_until:
            return True
        return False
    
    def lock_account(self, minutes=LOGIN_LOCKOUT_TIME):
        self.locked_until = datetime.utcnow() + timedelta(minutes=minutes)
        self.login_attempts = 0
    
    def unlock_account(self):
        self.locked_until = None
        self.login_attempts = 0
    
    def __repr__(self):
        return f'<User {self.username}>'

class Device(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.String(64), unique=True, nullable=False)
    name = db.Column(db.String(128), nullable=False)
    location = db.Column(db.String(256))
    device_type = db.Column(db.String(20), default='door')
    status = db.Column(db.String(20), default='online')
    last_heartbeat = db.Column(db.DateTime, default=datetime.utcnow)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    access_logs = db.relationship('AccessLog', backref='device', lazy='dynamic')
    temp_passwords = db.relationship('TempPassword', backref='device', lazy='dynamic')
    inspection_records = db.relationship('InspectionRecord', backref='device', lazy='dynamic')
    
    def is_online(self):
        if not self.last_heartbeat:
            return False
        return datetime.utcnow() - self.last_heartbeat < timedelta(minutes=5)
    
    def __repr__(self):
        return f'<Device {self.device_id} - {self.name}>'

class AccessLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    device_id = db.Column(db.Integer, db.ForeignKey('device.id'))
    access_type = db.Column(db.String(20), default='normal')
    access_method = db.Column(db.String(20), default='card')
    access_status = db.Column(db.String(20), default='success')
    access_time = db.Column(db.DateTime, default=datetime.utcnow)
    details = db.Column(db.Text)
    ip_address = db.Column(db.String(45))
    user_agent = db.Column(db.String(256))
    temp_password_id = db.Column(db.Integer, db.ForeignKey('temp_password.id'), nullable=True)
    
    temp_password_ref = db.relationship('TempPassword', backref='access_logs_rel', lazy=True)
    
    def __repr__(self):
        return f'<AccessLog {self.id} - {self.access_time}>'

class TempPassword(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    password = db.Column(db.String(256), nullable=False)
    password_plain = db.Column(db.String(20), nullable=False)
    device_id = db.Column(db.Integer, db.ForeignKey('device.id'))
    is_used = db.Column(db.Boolean, default=False)
    is_revoked = db.Column(db.Boolean, default=False)
    max_uses = db.Column(db.Integer, default=1)
    used_count = db.Column(db.Integer, default=0)
    expires_at = db.Column(db.DateTime, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    used_at = db.Column(db.DateTime, nullable=True)
    revoked_at = db.Column(db.DateTime, nullable=True)
    revoked_by = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    purpose = db.Column(db.String(128))
    visitor_name = db.Column(db.String(64))
    
    visitor_appointments = db.relationship('VisitorAppointment', backref='temp_password_ref', lazy=True)
    
    def is_valid(self):
        if self.is_revoked:
            return False
        if self.is_used and self.used_count >= self.max_uses:
            return False
        if datetime.utcnow() >= self.expires_at:
            return False
        return True
    
    def use_password(self):
        if not self.is_valid():
            return False
        self.used_count += 1
        if self.used_count >= self.max_uses:
            self.is_used = True
        self.used_at = datetime.utcnow()
        return True
    
    def revoke(self, user_id):
        if self.is_revoked:
            return False
        self.is_revoked = True
        self.revoked_at = datetime.utcnow()
        self.revoked_by = user_id
        return True
    
    def get_remaining_uses(self):
        return max(0, self.max_uses - self.used_count)
    
    def get_time_remaining(self):
        if datetime.utcnow() >= self.expires_at:
            return timedelta(0)
        return self.expires_at - datetime.utcnow()
    
    def __repr__(self):
        return f'<TempPassword {self.id}>'

class VisitorAppointment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    resident_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    visitor_name = db.Column(db.String(64), nullable=False)
    visitor_phone = db.Column(db.String(20))
    visitor_id_card = db.Column(db.String(20))
    purpose = db.Column(db.String(128))
    visit_date = db.Column(db.Date, nullable=False)
    start_time = db.Column(db.Time, nullable=False)
    end_time = db.Column(db.Time, nullable=False)
    status = db.Column(db.String(20), default='pending')
    temp_password_id = db.Column(db.Integer, db.ForeignKey('temp_password.id'), nullable=True)
    approved_by = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    rejected_reason = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    def __repr__(self):
        return f'<VisitorAppointment {self.id} - {self.visitor_name}>'

class InspectionRecord(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey('device.id'))
    inspector_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    inspection_date = db.Column(db.Date, nullable=False)
    inspection_time = db.Column(db.Time, nullable=False)
    status = db.Column(db.String(20), default='normal')
    notes = db.Column(db.Text)
    next_inspection_date = db.Column(db.Date)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    def __repr__(self):
        return f'<InspectionRecord {self.id} - {self.inspection_date}>'

class Blacklist(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(64), nullable=False)
    id_card = db.Column(db.String(20))
    phone = db.Column(db.String(20))
    reason = db.Column(db.Text, nullable=False)
    added_by = db.Column(db.Integer, db.ForeignKey('user.id'))
    added_at = db.Column(db.DateTime, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=True)
    is_active = db.Column(db.Boolean, default=True)
    
    def is_valid(self):
        if not self.is_active:
            return False
        if self.expires_at and datetime.utcnow() > self.expires_at:
            return False
        return True
    
    def __repr__(self):
        return f'<Blacklist {self.id} - {self.name}>'

class SystemLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    level = db.Column(db.String(20), default='INFO')
    module = db.Column(db.String(64))
    action = db.Column(db.String(128))
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    ip_address = db.Column(db.String(45))
    details = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    def __repr__(self):
        return f'<SystemLog {self.id} - {self.level}>'

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated:
            flash('请先登录。', 'warning')
            return redirect(url_for('login'))
        if not current_user.is_admin():
            flash('您没有权限执行此操作。', 'danger')
            log_system_event('WARNING', 'Security', 'Unauthorized access attempt', 
                            current_user.id, request.remote_addr, 
                            f'User {current_user.username} attempted to access admin-only resource')
            return redirect(url_for('index'))
        return f(*args, **kwargs)
    return decorated_function

def validate_phone(phone):
    if not phone:
        return True
    pattern = r'^1[3-9]\d{9}$'
    return bool(re.match(pattern, phone))

def validate_id_card(id_card):
    if not id_card:
        return True
    if len(id_card) != 18:
        return False
    if not id_card[:17].isdigit():
        return False
    if id_card[17] not in '0123456789Xx':
        return False
    return True

def validate_password_strength(password):
    if len(password) < 8:
        return False, '密码长度至少为8位'
    if not re.search(r'[A-Z]', password):
        return False, '密码必须包含至少一个大写字母'
    if not re.search(r'[a-z]', password):
        return False, '密码必须包含至少一个小写字母'
    if not re.search(r'\d', password):
        return False, '密码必须包含至少一个数字'
    return True, '密码强度符合要求'

def generate_secure_password(length=8, include_letters=True, include_digits=True, include_symbols=False):
    charset = ''
    if include_letters:
        charset += string.ascii_letters
    if include_digits:
        charset += string.digits
    if include_symbols:
        charset += '!@#$%^&*'
    
    if not charset:
        charset = string.digits
    
    while True:
        password = ''.join(secrets.choice(charset) for _ in range(length))
        if include_letters and include_digits:
            if (any(c.islower() for c in password) and 
                any(c.isupper() for c in password) and 
                any(c.isdigit() for c in password)):
                return password
        else:
            return password

def generate_temp_password_secure(length=6, numeric_only=True):
    if numeric_only:
        return ''.join(secrets.choice(string.digits) for _ in range(length))
    else:
        charset = string.ascii_letters + string.digits
        return ''.join(secrets.choice(charset) for _ in range(length))

def hash_temp_password(password):
    from werkzeug.security import generate_password_hash
    return generate_password_hash(password, method='pbkdf2:sha256', salt_length=8)

def verify_temp_password(password, password_hash):
    from werkzeug.security import check_password_hash
    return check_password_hash(password_hash, password)

def log_system_event(level, module, action, user_id=None, ip_address=None, details=None):
    try:
        log = SystemLog(
            level=level,
            module=module,
            action=action,
            user_id=user_id,
            ip_address=ip_address,
            details=details
        )
        db.session.add(log)
        db.session.commit()
    except Exception as e:
        app.logger.error(f'Failed to log system event: {e}')

def get_client_ip():
    if request.headers.getlist('X-Forwarded-For'):
        return request.headers.getlist('X-Forwarded-For')[0]
    return request.remote_addr

def cleanup_expired_temp_passwords():
    try:
        expired_passwords = TempPassword.query.filter(
            TempPassword.expires_at < datetime.utcnow(),
            TempPassword.is_revoked == False
        ).all()
        
        count = 0
        for tp in expired_passwords:
            if not tp.is_used:
                tp.is_revoked = True
                tp.revoked_at = datetime.utcnow()
                count += 1
        
        db.session.commit()
        if count > 0:
            log_system_event('INFO', 'Maintenance', 'Cleanup Expired Passwords', 
                            None, None, f'Automatically revoked {count} expired temporary passwords')
        return count
    except Exception as e:
        db.session.rollback()
        log_system_event('ERROR', 'Maintenance', 'Cleanup Failed', 
                        None, None, f'Failed to cleanup expired passwords: {str(e)}')
        return 0

class LoginForm(FlaskForm):
    username = StringField('用户名', validators=[DataRequired(message='请输入用户名')])
    password = PasswordField('密码', validators=[DataRequired(message='请输入密码')])
    remember_me = BooleanField('记住我（7天）')
    submit = SubmitField('登录')

class RegistrationForm(FlaskForm):
    username = StringField('用户名', validators=[
        DataRequired(message='请输入用户名'),
        Length(min=4, max=64, message='用户名长度应在4-64个字符之间'),
        Regexp(r'^[a-zA-Z0-9_]+$', message='用户名只能包含字母、数字和下划线')
    ])
    email = StringField('邮箱', validators=[
        DataRequired(message='请输入邮箱地址'),
        Email(message='请输入有效的邮箱地址')
    ])
    password = PasswordField('密码', validators=[
        DataRequired(message='请输入密码'),
        Length(min=8, message='密码长度至少为8位')
    ])
    password2 = PasswordField('确认密码', validators=[
        DataRequired(message='请确认密码'),
        EqualTo('password', message='两次输入的密码不一致')
    ])
    full_name = StringField('姓名', validators=[
        DataRequired(message='请输入真实姓名'),
        Length(max=64, message='姓名长度不能超过64个字符')
    ])
    phone = StringField('电话', validators=[
        DataRequired(message='请输入联系电话'),
        Length(max=20, message='电话长度不能超过20个字符')
    ])
    room_number = StringField('房间号', validators=[
        DataRequired(message='请输入房间号'),
        Length(max=20, message='房间号长度不能超过20个字符')
    ])
    submit = SubmitField('注册')
    
    def validate_username(self, username):
        user = User.query.filter_by(username=username.data).first()
        if user:
            raise ValidationError('用户名已被使用，请选择其他用户名。')
    
    def validate_email(self, email):
        user = User.query.filter_by(email=email.data).first()
        if user:
            raise ValidationError('该邮箱已被注册。')
    
    def validate_phone(self, phone):
        if not validate_phone(phone.data):
            raise ValidationError('请输入有效的手机号码。')
    
    def validate_password(self, password):
        is_valid, message = validate_password_strength(password.data)
        if not is_valid:
            raise ValidationError(message)

class TempPasswordForm(FlaskForm):
    device_id = SelectField('选择设备', coerce=int, validators=[DataRequired()])
    purpose = StringField('用途说明', validators=[Length(max=128)])
    validity_hours = IntegerField('有效期（小时）', default=24, validators=[
        DataRequired(),
        NumberRange(min=1, max=168, message='有效期应在1-168小时之间')
    ])
    max_uses = IntegerField('使用次数', default=1, validators=[
        DataRequired(),
        NumberRange(min=1, max=10, message='使用次数应在1-10次之间')
    ])
    submit = SubmitField('生成临时密码')

class VisitorAppointmentForm(FlaskForm):
    visitor_name = StringField('访客姓名', validators=[
        DataRequired(message='请输入访客姓名'),
        Length(max=64)
    ])
    visitor_phone = StringField('访客电话', validators=[Length(max=20)])
    visitor_id_card = StringField('访客身份证号', validators=[Length(max=20)])
    purpose = StringField('来访目的', validators=[Length(max=128)])
    visit_date = StringField('来访日期', validators=[DataRequired()])
    start_time = StringField('开始时间', validators=[DataRequired()])
    end_time = StringField('结束时间', validators=[DataRequired()])
    submit = SubmitField('提交预约')
    
    def validate_visitor_id_card(self, visitor_id_card):
        if visitor_id_card.data and not validate_id_card(visitor_id_card.data):
            raise ValidationError('请输入有效的身份证号码。')
    
    def validate_visitor_phone(self, visitor_phone):
        if visitor_phone.data and not validate_phone(visitor_phone.data):
            raise ValidationError('请输入有效的手机号码。')

class ActionForm(FlaskForm):
    submit = SubmitField('确认')

def create_database():
    with app.app_context():
        db.create_all()
        
        admin = User.query.filter_by(username='admin').first()
        if not admin:
            admin = User(
                username='admin',
                email='admin@building.com',
                full_name='系统管理员',
                role='admin',
                phone='13800138000'
            )
            admin.set_password('Admin@2024')
            db.session.add(admin)
            
            device1 = Device(
                device_id='DOOR001',
                name='正门门禁',
                location='1楼大厅',
                device_type='door'
            )
            device2 = Device(
                device_id='DOOR002',
                name='侧门门禁',
                location='1楼侧门',
                device_type='door'
            )
            device3 = Device(
                device_id='INTERCOM001',
                name='单元楼对讲机',
                location='1楼大厅',
                device_type='intercom'
            )
            db.session.add_all([device1, device2, device3])
            
            db.session.commit()
            print('=' * 60)
            print('数据库初始化完成！')
            print('=' * 60)
            print('默认管理员账号: admin')
            print('默认管理员密码: Admin@2024')
            print('=' * 60)
            print('安全提示：请首次登录后立即修改密码！')
            print('=' * 60)
            
            log_system_event('INFO', 'System', 'Initialization', 
                            admin.id, None, 'System initialized with default admin and devices')

@app.route('/')
@app.route('/index')
@login_required
def index():
    cleanup_expired_temp_passwords()
    
    total_users = User.query.filter_by(is_active=True).count()
    total_devices = Device.query.count()
    online_devices = Device.query.filter(
        Device.last_heartbeat > datetime.utcnow() - timedelta(minutes=5)
    ).count()
    today_access = AccessLog.query.filter(
        AccessLog.access_time >= datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    ).count()
    
    if current_user.is_admin():
        all_temp_passwords = TempPassword.query.all()
    else:
        all_temp_passwords = TempPassword.query.filter_by(user_id=current_user.id).all()
    active_temp_passwords = sum(1 for tp in all_temp_passwords if tp.is_valid())
    
    pending_appointments = VisitorAppointment.query.filter_by(
        status='pending'
    ).count() if current_user.is_admin() else VisitorAppointment.query.filter_by(
        resident_id=current_user.id,
        status='pending'
    ).count()
    
    recent_logs = AccessLog.query.order_by(AccessLog.access_time.desc()).limit(10).all()
    
    return render_template('index.html', 
                          title='楼宇对讲与门禁管理系统',
                          total_users=total_users,
                          total_devices=total_devices,
                          online_devices=online_devices,
                          today_access=today_access,
                          active_temp_passwords=active_temp_passwords,
                          pending_appointments=pending_appointments,
                          recent_logs=recent_logs)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    
    form = LoginForm()
    client_ip = get_client_ip()
    
    if form.validate_on_submit():
        username = form.username.data.strip()
        password = form.password.data
        
        user = User.query.filter_by(username=username).first()
        
        if user is None:
            log_system_event('WARNING', 'Auth', 'Failed Login', 
                            None, client_ip, f'Failed login attempt for non-existent user: {username}')
            flash('用户名或密码无效。', 'danger')
            return redirect(url_for('login'))
        
        if user.is_locked():
            remaining_time = (user.locked_until - datetime.utcnow()).total_seconds() // 60
            log_system_event('WARNING', 'Auth', 'Locked Account Login', 
                            user.id, client_ip, f'Login attempt on locked account: {username}')
            flash(f'账户已被锁定，请在 {int(remaining_time)} 分钟后重试。', 'danger')
            return redirect(url_for('login'))
        
        if not user.is_active:
            log_system_event('WARNING', 'Auth', 'Disabled Account Login', 
                            user.id, client_ip, f'Login attempt on disabled account: {username}')
            flash('您的账户已被禁用，请联系管理员。', 'danger')
            return redirect(url_for('login'))
        
        if not user.check_password(password):
            user.login_attempts = (user.login_attempts or 0) + 1
            
            if user.login_attempts >= MAX_LOGIN_ATTEMPTS:
                user.lock_account()
                log_system_event('WARNING', 'Auth', 'Account Locked', 
                                user.id, client_ip, 
                                f'Account locked after {MAX_LOGIN_ATTEMPTS} failed login attempts')
                flash(f'登录失败次数过多，账户已被锁定 {LOGIN_LOCKOUT_TIME} 分钟。', 'danger')
            else:
                remaining_attempts = MAX_LOGIN_ATTEMPTS - user.login_attempts
                log_system_event('WARNING', 'Auth', 'Failed Login', 
                                user.id, client_ip, 
                                f'Failed login attempt ({user.login_attempts}/{MAX_LOGIN_ATTEMPTS})')
                flash(f'用户名或密码无效。剩余尝试次数: {remaining_attempts}', 'danger')
            
            db.session.commit()
            return redirect(url_for('login'))
        
        user.login_attempts = 0
        user.locked_until = None
        user.last_login_at = datetime.utcnow()
        user.last_login_ip = client_ip
        
        if form.remember_me.data:
            login_user(user, remember=True, duration=timedelta(days=7))
        else:
            login_user(user, remember=False)
        
        log_system_event('INFO', 'Auth', 'Successful Login', 
                        user.id, client_ip, f'User {username} logged in successfully')
        
        db.session.commit()
        
        next_page = request.args.get('next')
        if not next_page or urlparse(next_page).netloc != '':
            next_page = url_for('index')
        
        flash(f'欢迎回来, {user.full_name}!', 'success')
        return redirect(next_page)
    
    return render_template('login.html', title='登录', form=form)

@app.route('/logout')
@login_required
def logout():
    log_system_event('INFO', 'Auth', 'Logout', 
                    current_user.id, get_client_ip(), 
                    f'User {current_user.username} logged out')
    logout_user()
    flash('您已成功登出。', 'info')
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    
    form = RegistrationForm()
    if form.validate_on_submit():
        try:
            user = User(
                username=form.username.data.strip(),
                email=form.email.data.strip(),
                full_name=form.full_name.data.strip(),
                phone=form.phone.data.strip(),
                room_number=form.room_number.data.strip()
            )
            user.set_password(form.password.data)
            db.session.add(user)
            db.session.commit()
            
            log_system_event('INFO', 'Auth', 'Registration', 
                            user.id, get_client_ip(), 
                            f'New user registered: {user.username}')
            
            flash('恭喜您，注册成功！请登录。', 'success')
            return redirect(url_for('login'))
        except Exception as e:
            db.session.rollback()
            log_system_event('ERROR', 'Auth', 'Registration Failed', 
                            None, get_client_ip(), 
                            f'Registration failed: {str(e)}')
            flash('注册失败，请稍后重试。', 'danger')
    
    return render_template('register.html', title='注册', form=form)

@app.route('/users')
@admin_required
def users():
    users = User.query.order_by(User.created_at.desc()).all()
    return render_template('users.html', title='用户管理', users=users)

@app.route('/users/<int:user_id>/toggle_active', methods=['POST'])
@admin_required
def toggle_user_active(user_id):
    user = User.query.get_or_404(user_id)
    
    if user.username == 'admin':
        flash('不能禁用管理员账户。', 'warning')
        return redirect(url_for('users'))
    
    user.is_active = not user.is_active
    db.session.commit()
    
    status = '已启用' if user.is_active else '已禁用'
    log_system_event('INFO', 'User Management', 'Toggle Active', 
                    current_user.id, get_client_ip(), 
                    f'User {user.username} {status} by {current_user.username}')
    
    flash(f'用户 {user.full_name} {status}。', 'success')
    return redirect(url_for('users'))

@app.route('/users/<int:user_id>/unlock', methods=['POST'])
@admin_required
def unlock_user(user_id):
    user = User.query.get_or_404(user_id)
    
    if user.is_locked():
        user.unlock_account()
        db.session.commit()
        log_system_event('INFO', 'User Management', 'Unlock Account', 
                        current_user.id, get_client_ip(), 
                        f'User {user.username} unlocked by {current_user.username}')
        flash(f'用户 {user.full_name} 的账户已解锁。', 'success')
    else:
        flash(f'用户 {user.full_name} 的账户未被锁定。', 'info')
    
    return redirect(url_for('users'))

@app.route('/devices')
@login_required
def devices():
    devices = Device.query.order_by(Device.created_at.desc()).all()
    return render_template('devices.html', title='设备管理', devices=devices)

@app.route('/access_logs')
@login_required
def access_logs():
    page = request.args.get('page', 1, type=int)
    logs = AccessLog.query.order_by(AccessLog.access_time.desc()).paginate(
        page=page, per_page=app.config['ITEMS_PER_PAGE'], error_out=False
    )
    return render_template('access_logs.html', title='开门记录', logs=logs)

@app.route('/remote_open', methods=['GET', 'POST'])
@login_required
def remote_open():
    if request.method == 'POST':
        device_id = request.form.get('device_id')
        device = Device.query.get(device_id)
        
        if not device:
            flash('设备不存在。', 'danger')
            return redirect(url_for('remote_open'))
        
        if not device.is_online():
            log_system_event('WARNING', 'Access', 'Remote Open Failed', 
                            current_user.id, get_client_ip(), 
                            f'Failed to open device {device.name}: device offline')
            flash('设备不在线，无法远程开门。', 'warning')
            return redirect(url_for('remote_open'))
        
        try:
            log = AccessLog(
                user_id=current_user.id,
                device_id=device.id,
                access_type='remote',
                access_method='remote',
                access_status='success',
                details=f'{current_user.full_name} 通过远程控制打开了 {device.name}',
                ip_address=get_client_ip()
            )
            db.session.add(log)
            db.session.commit()
            
            log_system_event('INFO', 'Access', 'Remote Open', 
                            current_user.id, get_client_ip(), 
                            f'Successfully opened device {device.name} remotely')
            
            flash(f'成功远程打开 {device.name}！', 'success')
        except Exception as e:
            db.session.rollback()
            log_system_event('ERROR', 'Access', 'Remote Open Failed', 
                            current_user.id, get_client_ip(), 
                            f'Failed to open device: {str(e)}')
            flash('开门操作失败，请稍后重试。', 'danger')
        
        return redirect(url_for('remote_open'))
    
    devices = Device.query.filter_by(device_type='door').all()
    return render_template('remote_open.html', title='远程开门', devices=devices)

@app.route('/temp_passwords', methods=['GET', 'POST'])
@login_required
def temp_passwords():
    form = TempPasswordForm()
    devices = Device.query.filter_by(device_type='door').all()
    form.device_id.choices = [(d.id, f'{d.name} - {d.location or "未知位置"}') for d in devices]
    
    if request.method == 'POST' and form.validate_on_submit():
        device = Device.query.get(form.device_id.data)
        
        if not device:
            flash('设备不存在。', 'danger')
            return redirect(url_for('temp_passwords'))
        
        try:
            password_plain = generate_temp_password_secure(
                length=app.config['TEMP_PASSWORD_LENGTH'],
                numeric_only=True
            )
            password_hash = hash_temp_password(password_plain)
            
            expires_at = datetime.utcnow() + timedelta(hours=form.validity_hours.data)
            
            temp_password = TempPassword(
                user_id=current_user.id,
                password=password_hash,
                password_plain=password_plain,
                device_id=device.id,
                max_uses=form.max_uses.data,
                expires_at=expires_at,
                purpose=form.purpose.data
            )
            db.session.add(temp_password)
            db.session.commit()
            
            log_system_event('INFO', 'Temp Password', 'Created', 
                            current_user.id, get_client_ip(), 
                            f'Temporary password created for device {device.name}, valid for {form.validity_hours.data} hours')
            
            flash(f'临时密码生成成功：{password_plain}，有效期 {form.validity_hours.data} 小时，可使用 {form.max_uses.data} 次。', 'success')
        except Exception as e:
            db.session.rollback()
            log_system_event('ERROR', 'Temp Password', 'Creation Failed', 
                            current_user.id, get_client_ip(), 
                            f'Failed to create temporary password: {str(e)}')
            flash('生成临时密码失败，请稍后重试。', 'danger')
        
        return redirect(url_for('temp_passwords'))
    
    if current_user.is_admin():
        temp_passwords_list = TempPassword.query.order_by(TempPassword.created_at.desc()).all()
    else:
        temp_passwords_list = TempPassword.query.filter_by(
            user_id=current_user.id
        ).order_by(TempPassword.created_at.desc()).all()
    
    return render_template('temp_passwords.html', 
                          title='临时密码', 
                          temp_passwords=temp_passwords_list, 
                          form=form)

@app.route('/temp_passwords/<int:password_id>/revoke', methods=['POST'])
@login_required
def revoke_temp_password(password_id):
    temp_password = TempPassword.query.get_or_404(password_id)
    
    if not current_user.is_admin() and temp_password.user_id != current_user.id:
        log_system_event('WARNING', 'Security', 'Unauthorized Revoke Attempt', 
                        current_user.id, get_client_ip(), 
                        f'User {current_user.username} attempted to revoke password owned by another user')
        flash('您没有权限撤销此临时密码。', 'danger')
        return redirect(url_for('temp_passwords'))
    
    if not temp_password.is_valid():
        flash('该临时密码已无效。', 'info')
        return redirect(url_for('temp_passwords'))
    
    try:
        temp_password.revoke(current_user.id)
        db.session.commit()
        
        log_system_event('INFO', 'Temp Password', 'Revoked', 
                        current_user.id, get_client_ip(), 
                        f'Temporary password revoked by {current_user.username}')
        
        flash('临时密码已撤销。', 'success')
    except Exception as e:
        db.session.rollback()
        log_system_event('ERROR', 'Temp Password', 'Revoke Failed', 
                        current_user.id, get_client_ip(), 
                        f'Failed to revoke temporary password: {str(e)}')
        flash('撤销临时密码失败，请稍后重试。', 'danger')
    
    return redirect(url_for('temp_passwords'))

@app.route('/visitor_appointments', methods=['GET', 'POST'])
@login_required
def visitor_appointments():
    if request.method == 'POST':
        visitor_name = request.form.get('visitor_name', '').strip()
        visitor_phone = request.form.get('visitor_phone', '').strip()
        visitor_id_card = request.form.get('visitor_id_card', '').strip()
        purpose = request.form.get('purpose', '').strip()
        visit_date = request.form.get('visit_date')
        start_time = request.form.get('start_time')
        end_time = request.form.get('end_time')
        
        if not all([visitor_name, visit_date, start_time, end_time]):
            flash('请填写所有必填项。', 'danger')
            return redirect(url_for('visitor_appointments'))
        
        if visitor_id_card and not validate_id_card(visitor_id_card):
            flash('请输入有效的身份证号码。', 'danger')
            return redirect(url_for('visitor_appointments'))
        
        if visitor_phone and not validate_phone(visitor_phone):
            flash('请输入有效的手机号码。', 'danger')
            return redirect(url_for('visitor_appointments'))
        
        try:
            if visitor_id_card:
                blacklisted = Blacklist.query.filter_by(
                    id_card=visitor_id_card, 
                    is_active=True
                ).first()
                if blacklisted and blacklisted.is_valid():
                    log_system_event('WARNING', 'Visitor', 'Blacklisted Appointment Attempt', 
                                    current_user.id, get_client_ip(), 
                                    f'Attempt to create appointment for blacklisted visitor: {visitor_name}')
                    flash(f'访客 {visitor_name} 在黑名单中，无法预约。原因：{blacklisted.reason}', 'danger')
                    return redirect(url_for('visitor_appointments'))
            
            appointment = VisitorAppointment(
                resident_id=current_user.id,
                visitor_name=visitor_name,
                visitor_phone=visitor_phone,
                visitor_id_card=visitor_id_card,
                purpose=purpose,
                visit_date=datetime.strptime(visit_date, '%Y-%m-%d').date(),
                start_time=datetime.strptime(start_time, '%H:%M').time(),
                end_time=datetime.strptime(end_time, '%H:%M').time()
            )
            db.session.add(appointment)
            db.session.commit()
            
            log_system_event('INFO', 'Visitor', 'Appointment Created', 
                            current_user.id, get_client_ip(), 
                            f'Visitor appointment created for {visitor_name}')
            
            flash('访客预约提交成功，等待管理员审批。', 'success')
        except Exception as e:
            db.session.rollback()
            log_system_event('ERROR', 'Visitor', 'Appointment Failed', 
                            current_user.id, get_client_ip(), 
                            f'Failed to create visitor appointment: {str(e)}')
            flash('提交预约失败，请稍后重试。', 'danger')
        
        return redirect(url_for('visitor_appointments'))
    
    if current_user.is_admin():
        appointments = VisitorAppointment.query.order_by(
            VisitorAppointment.visit_date.desc()
        ).all()
    else:
        appointments = VisitorAppointment.query.filter_by(
            resident_id=current_user.id
        ).order_by(VisitorAppointment.visit_date.desc()).all()
    
    return render_template('visitor_appointments.html', 
                          title='访客预约', 
                          appointments=appointments, 
                          today=datetime.now().date())

@app.route('/visitor_appointments/<int:appointment_id>/approve', methods=['POST'])
@admin_required
def approve_visitor(appointment_id):
    appointment = VisitorAppointment.query.get_or_404(appointment_id)
    
    if appointment.status != 'pending':
        flash('该预约已处理。', 'info')
        return redirect(url_for('visitor_appointments'))
    
    try:
        appointment.status = 'approved'
        appointment.approved_by = current_user.id
        password_plain = None
        
        default_device = Device.query.filter_by(device_type='door').first()
        if default_device:
            password_plain = generate_temp_password_secure(
                length=app.config['TEMP_PASSWORD_LENGTH'],
                numeric_only=True
            )
            password_hash = hash_temp_password(password_plain)
            
            expires_at = datetime.combine(appointment.visit_date, appointment.end_time)
            
            temp_password = TempPassword(
                user_id=appointment.resident_id,
                password=password_hash,
                password_plain=password_plain,
                device_id=default_device.id,
                expires_at=expires_at,
                purpose=f'访客预约: {appointment.visitor_name}',
                visitor_name=appointment.visitor_name
            )
            db.session.add(temp_password)
            db.session.flush()
            appointment.temp_password_id = temp_password.id
        
        db.session.commit()
        
        log_system_event('INFO', 'Visitor', 'Appointment Approved', 
                        current_user.id, get_client_ip(), 
                        f'Visitor appointment for {appointment.visitor_name} approved by {current_user.username}')
        
        flash_msg = f'访客 {appointment.visitor_name} 的预约已批准。'
        if password_plain:
            flash_msg += f' 临时密码: {password_plain}'
        flash(flash_msg, 'success')
    except Exception as e:
        db.session.rollback()
        log_system_event('ERROR', 'Visitor', 'Approval Failed', 
                        current_user.id, get_client_ip(), 
                        f'Failed to approve visitor appointment: {str(e)}')
        flash('审批失败，请稍后重试。', 'danger')
    
    return redirect(url_for('visitor_appointments'))

@app.route('/visitor_appointments/<int:appointment_id>/reject', methods=['POST'])
@admin_required
def reject_visitor(appointment_id):
    appointment = VisitorAppointment.query.get_or_404(appointment_id)
    
    if appointment.status != 'pending':
        flash('该预约已处理。', 'info')
        return redirect(url_for('visitor_appointments'))
    
    try:
        appointment.status = 'rejected'
        db.session.commit()
        
        log_system_event('INFO', 'Visitor', 'Appointment Rejected', 
                        current_user.id, get_client_ip(), 
                        f'Visitor appointment for {appointment.visitor_name} rejected by {current_user.username}')
        
        flash(f'访客 {appointment.visitor_name} 的预约已拒绝。', 'warning')
    except Exception as e:
        db.session.rollback()
        log_system_event('ERROR', 'Visitor', 'Rejection Failed', 
                        current_user.id, get_client_ip(), 
                        f'Failed to reject visitor appointment: {str(e)}')
        flash('操作失败，请稍后重试。', 'danger')
    
    return redirect(url_for('visitor_appointments'))

@app.route('/inspections', methods=['GET', 'POST'])
@login_required
def inspections():
    if request.method == 'POST':
        if not current_user.is_admin():
            flash('您没有权限执行此操作。', 'danger')
            return redirect(url_for('index'))
        
        device_id = request.form.get('device_id')
        status = request.form.get('status')
        notes = request.form.get('notes', '').strip()
        next_inspection_date_str = request.form.get('next_inspection_date')
        
        if not all([device_id, status]):
            flash('请填写所有必填项。', 'danger')
            return redirect(url_for('inspections'))
        
        try:
            inspection = InspectionRecord(
                device_id=device_id,
                inspector_id=current_user.id,
                inspection_date=datetime.utcnow().date(),
                inspection_time=datetime.utcnow().time(),
                status=status,
                notes=notes
            )
            
            if next_inspection_date_str:
                inspection.next_inspection_date = datetime.strptime(
                    next_inspection_date_str, '%Y-%m-%d'
                ).date()
            
            db.session.add(inspection)
            db.session.commit()
            
            log_system_event('INFO', 'Inspection', 'Record Created', 
                            current_user.id, get_client_ip(), 
                            f'Inspection record created for device ID {device_id}')
            
            flash('设备巡检记录已添加。', 'success')
        except Exception as e:
            db.session.rollback()
            log_system_event('ERROR', 'Inspection', 'Creation Failed', 
                            current_user.id, get_client_ip(), 
                            f'Failed to create inspection record: {str(e)}')
            flash('添加巡检记录失败，请稍后重试。', 'danger')
        
        return redirect(url_for('inspections'))
    
    page = request.args.get('page', 1, type=int)
    inspections_list = InspectionRecord.query.order_by(
        InspectionRecord.inspection_date.desc()
    ).paginate(page=page, per_page=app.config['ITEMS_PER_PAGE'], error_out=False)
    
    devices = Device.query.all()
    return render_template('inspections.html', 
                          title='设备巡检', 
                          inspections=inspections_list, 
                          devices=devices)

@app.route('/blacklist', methods=['GET', 'POST'])
@admin_required
def blacklist():
    if request.method == 'POST':
        name = request.form.get('name', '').strip()
        id_card = request.form.get('id_card', '').strip()
        phone = request.form.get('phone', '').strip()
        reason = request.form.get('reason', '').strip()
        expires_at_str = request.form.get('expires_at')
        
        if not all([name, reason]):
            flash('请填写姓名和列入原因。', 'danger')
            return redirect(url_for('blacklist'))
        
        if id_card and not validate_id_card(id_card):
            flash('请输入有效的身份证号码。', 'danger')
            return redirect(url_for('blacklist'))
        
        if phone and not validate_phone(phone):
            flash('请输入有效的手机号码。', 'danger')
            return redirect(url_for('blacklist'))
        
        try:
            if id_card:
                existing = Blacklist.query.filter_by(
                    id_card=id_card, 
                    is_active=True
                ).first()
                if existing:
                    flash('该人员已在黑名单中。', 'warning')
                    return redirect(url_for('blacklist'))
            
            expires_at = None
            if expires_at_str:
                try:
                    expires_at = datetime.strptime(expires_at_str, '%Y-%m-%dT%H:%M')
                except ValueError:
                    try:
                        expires_at = datetime.strptime(expires_at_str, '%Y-%m-%d %H:%M')
                    except ValueError:
                        flash('日期时间格式无效。', 'danger')
                        return redirect(url_for('blacklist'))
            
            blacklist_item = Blacklist(
                name=name,
                id_card=id_card if id_card else None,
                phone=phone if phone else None,
                reason=reason,
                added_by=current_user.id,
                expires_at=expires_at
            )
            db.session.add(blacklist_item)
            db.session.commit()
            
            log_system_event('INFO', 'Blacklist', 'Entry Added', 
                            current_user.id, get_client_ip(), 
                            f'Blacklist entry added: {name}')
            
            flash(f'{name} 已添加到黑名单。', 'success')
        except Exception as e:
            db.session.rollback()
            log_system_event('ERROR', 'Blacklist', 'Add Failed', 
                            current_user.id, get_client_ip(), 
                            f'Failed to add blacklist entry: {str(e)}')
            flash('添加黑名单失败，请稍后重试。', 'danger')
        
        return redirect(url_for('blacklist'))
    
    blacklist_items = Blacklist.query.order_by(Blacklist.added_at.desc()).all()
    return render_template('blacklist.html', title='黑名单管理', blacklist=blacklist_items)

@app.route('/blacklist/<int:item_id>/toggle', methods=['POST'])
@admin_required
def toggle_blacklist(item_id):
    item = Blacklist.query.get_or_404(item_id)
    
    try:
        item.is_active = not item.is_active
        db.session.commit()
        
        status = '已启用' if item.is_active else '已禁用'
        log_system_event('INFO', 'Blacklist', 'Entry Toggled', 
                        current_user.id, get_client_ip(), 
                        f'Blacklist entry {item.name} {status} by {current_user.username}')
        
        flash(f'黑名单条目 {item.name} {status}。', 'success')
    except Exception as e:
        db.session.rollback()
        log_system_event('ERROR', 'Blacklist', 'Toggle Failed', 
                        current_user.id, get_client_ip(), 
                        f'Failed to toggle blacklist entry: {str(e)}')
        flash('操作失败，请稍后重试。', 'danger')
    
    return redirect(url_for('blacklist'))

@app.template_filter('datetime_format')
def datetime_format(value, format='%Y-%m-%d %H:%M:%S'):
    if value is None:
        return ''
    return value.strftime(format)

@app.template_filter('time_remaining')
def time_remaining(value):
    if value is None:
        return '已过期'
    now = datetime.utcnow()
    if now >= value:
        return '已过期'
    delta = value - now
    days = delta.days
    hours = delta.seconds // 3600
    minutes = (delta.seconds % 3600) // 60
    
    if days > 0:
        return f'{days}天 {hours}小时'
    elif hours > 0:
        return f'{hours}小时 {minutes}分钟'
    else:
        return f'{minutes}分钟'

@app.template_filter('status_badge')
def status_badge(value):
    badges = {
        'success': 'success',
        'denied': 'danger',
        'failed': 'warning',
        'online': 'success',
        'offline': 'secondary',
        'maintenance': 'warning',
        'pending': 'warning',
        'approved': 'success',
        'rejected': 'danger',
        'completed': 'info',
        'cancelled': 'secondary',
        'normal': 'success',
        'need_maintenance': 'warning',
        'faulty': 'danger'
    }
    return badges.get(value, 'secondary')

@app.errorhandler(404)
def page_not_found(e):
    log_system_event('WARNING', 'Error', '404 Not Found', 
                    current_user.id if current_user.is_authenticated else None, 
                    get_client_ip(), 
                    f'Page not found: {request.url}')
    flash('您访问的页面不存在。', 'warning')
    return redirect(url_for('index'))

@app.errorhandler(500)
def internal_server_error(e):
    log_system_event('ERROR', 'Error', '500 Internal Error', 
                    current_user.id if current_user.is_authenticated else None, 
                    get_client_ip(), 
                    f'Internal server error: {request.url}')
    flash('服务器内部错误，请稍后重试。', 'danger')
    return redirect(url_for('index'))

@app.errorhandler(403)
def forbidden(e):
    log_system_event('WARNING', 'Security', '403 Forbidden', 
                    current_user.id if current_user.is_authenticated else None, 
                    get_client_ip(), 
                    f'Forbidden access: {request.url}')
    flash('您没有权限访问此资源。', 'danger')
    return redirect(url_for('index'))

if __name__ == '__main__':
    create_database()
    app.run(debug=True, port=5000, host='0.0.0.0')
