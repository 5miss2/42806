from flask import Flask, render_template, redirect, url_for, flash, request
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, BooleanField, SubmitField, SelectField, TextAreaField, DateTimeField
from wtforms.validators import DataRequired, Email, EqualTo, Length, ValidationError
from datetime import datetime, timedelta
import random
import string
from config import Config

app = Flask(__name__)
app.config.from_object(Config)
db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = '请先登录以访问此页面。'

# 数据库模型
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False)
    password_hash = db.Column(db.String(256), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    phone = db.Column(db.String(20))
    full_name = db.Column(db.String(64))
    room_number = db.Column(db.String(20))
    role = db.Column(db.String(20), default='resident')  # admin, resident, visitor
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # 关系
    access_logs = db.relationship('AccessLog', backref='user', lazy='dynamic')
    temp_passwords = db.relationship('TempPassword', backref='user', lazy='dynamic')
    visitor_appointments = db.relationship('VisitorAppointment', backref='resident', lazy='dynamic')
    
    def set_password(self, password):
        from werkzeug.security import generate_password_hash
        self.password_hash = generate_password_hash(password)
    
    def check_password(self, password):
        from werkzeug.security import check_password_hash
        return check_password_hash(self.password_hash, password)
    
    def is_admin(self):
        return self.role == 'admin'
    
    def __repr__(self):
        return f'<User {self.username}>'

class Device(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.String(64), unique=True, nullable=False)
    name = db.Column(db.String(128), nullable=False)
    location = db.Column(db.String(256))
    device_type = db.Column(db.String(20), default='door')  # door, intercom, camera
    status = db.Column(db.String(20), default='online')  # online, offline, maintenance
    last_heartbeat = db.Column(db.DateTime, default=datetime.utcnow)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # 关系
    access_logs = db.relationship('AccessLog', backref='device', lazy='dynamic')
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
    access_type = db.Column(db.String(20), default='normal')  # normal, temp_password, remote, visitor
    access_method = db.Column(db.String(20), default='card')  # card, password, face, remote, app
    access_status = db.Column(db.String(20), default='success')  # success, denied, failed
    access_time = db.Column(db.DateTime, default=datetime.utcnow)
    details = db.Column(db.Text)
    temp_password_id = db.Column(db.Integer, db.ForeignKey('temp_password.id'), nullable=True)
    
    def __repr__(self):
        return f'<AccessLog {self.id} - {self.access_time}>'

class TempPassword(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    password = db.Column(db.String(20), nullable=False)
    device_id = db.Column(db.Integer, db.ForeignKey('device.id'))
    is_used = db.Column(db.Boolean, default=False)
    expires_at = db.Column(db.DateTime, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    used_at = db.Column(db.DateTime, nullable=True)
    
    # 关系
    access_logs = db.relationship('AccessLog', backref='temp_password_ref', lazy='dynamic')
    device = db.relationship('Device', backref='temp_passwords', lazy=True)
    
    def is_valid(self):
        if self.is_used:
            return False
        return datetime.utcnow() < self.expires_at
    
    def __repr__(self):
        return f'<TempPassword {self.id} - {self.password}>'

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
    status = db.Column(db.String(20), default='pending')  # pending, approved, rejected, completed, cancelled
    temp_password_id = db.Column(db.Integer, db.ForeignKey('temp_password.id'), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # 关系
    temp_password_ref = db.relationship('TempPassword', backref='visitor_appointments', lazy=True)
    
    def __repr__(self):
        return f'<VisitorAppointment {self.id} - {self.visitor_name}>'

class InspectionRecord(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    device_id = db.Column(db.Integer, db.ForeignKey('device.id'))
    inspector_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    inspection_date = db.Column(db.Date, default=datetime.utcnow().date)
    inspection_time = db.Column(db.Time, default=datetime.utcnow().time)
    status = db.Column(db.String(20), default='normal')  # normal, need_maintenance, faulty
    notes = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    # 关系
    inspector = db.relationship('User', backref='inspection_records', lazy=True)
    
    def __repr__(self):
        return f'<InspectionRecord {self.id} - {self.inspection_date}>'

class Blacklist(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(64), nullable=False)
    id_card = db.Column(db.String(20), unique=True)
    phone = db.Column(db.String(20))
    reason = db.Column(db.Text, nullable=False)
    added_by = db.Column(db.Integer, db.ForeignKey('user.id'))
    added_at = db.Column(db.DateTime, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=True)
    is_active = db.Column(db.Boolean, default=True)
    
    # 关系
    added_by_user = db.relationship('User', backref='blacklist_entries', lazy=True)
    
    def is_valid(self):
        if not self.is_active:
            return False
        if self.expires_at and datetime.utcnow() > self.expires_at:
            return False
        return True
    
    def __repr__(self):
        return f'<Blacklist {self.id} - {self.name}>'

# Flask-Login 用户加载
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

# 表单
class LoginForm(FlaskForm):
    username = StringField('用户名', validators=[DataRequired()])
    password = PasswordField('密码', validators=[DataRequired()])
    remember_me = BooleanField('记住我')
    submit = SubmitField('登录')

class RegistrationForm(FlaskForm):
    username = StringField('用户名', validators=[DataRequired(), Length(min=4, max=64)])
    email = StringField('邮箱', validators=[DataRequired(), Email()])
    password = PasswordField('密码', validators=[DataRequired(), Length(min=6)])
    password2 = PasswordField('确认密码', validators=[DataRequired(), EqualTo('password')])
    full_name = StringField('姓名', validators=[DataRequired()])
    phone = StringField('电话', validators=[DataRequired()])
    room_number = StringField('房间号', validators=[DataRequired()])
    submit = SubmitField('注册')
    
    def validate_username(self, username):
        user = User.query.filter_by(username=username.data).first()
        if user:
            raise ValidationError('用户名已被使用。')
    
    def validate_email(self, email):
        user = User.query.filter_by(email=email.data).first()
        if user:
            raise ValidationError('邮箱已被注册。')

# 辅助函数
def generate_temp_password(length=6):
    """生成临时密码"""
    return ''.join(random.choices(string.digits, k=length))

def create_database():
    """创建数据库表"""
    with app.app_context():
        db.create_all()
        # 创建默认管理员
        admin = User.query.filter_by(username='admin').first()
        if not admin:
            admin = User(
                username='admin',
                email='admin@building.com',
                full_name='系统管理员',
                role='admin'
            )
            admin.set_password('admin123')
            db.session.add(admin)
            
            # 创建示例设备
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
            print('数据库初始化完成！')
            print('默认管理员账号: admin / admin123')

# 路由
@app.route('/')
@app.route('/index')
@login_required
def index():
    """首页/仪表板"""
    # 获取统计数据
    total_users = User.query.filter_by(is_active=True).count()
    total_devices = Device.query.count()
    online_devices = Device.query.filter(Device.last_heartbeat > datetime.utcnow() - timedelta(minutes=5)).count()
    today_access = AccessLog.query.filter(
        AccessLog.access_time >= datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    ).count()
    
    # 最近的开门记录
    recent_logs = AccessLog.query.order_by(AccessLog.access_time.desc()).limit(10).all()
    
    return render_template('index.html', 
                          title='楼宇对讲与门禁管理系统',
                          total_users=total_users,
                          total_devices=total_devices,
                          online_devices=online_devices,
                          today_access=today_access,
                          recent_logs=recent_logs)

@app.route('/login', methods=['GET', 'POST'])
def login():
    """登录页面"""
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(username=form.username.data).first()
        if user is None or not user.check_password(form.password.data):
            flash('用户名或密码无效。', 'danger')
            return redirect(url_for('login'))
        
        if not user.is_active:
            flash('您的账户已被禁用。', 'danger')
            return redirect(url_for('login'))
        
        login_user(user, remember=form.remember_me.data)
        next_page = request.args.get('next')
        if not next_page or url_parse(next_page).netloc != '':
            next_page = url_for('index')
        flash(f'欢迎回来, {user.full_name}!', 'success')
        return redirect(next_page)
    
    return render_template('login.html', title='登录', form=form)

@app.route('/logout')
@login_required
def logout():
    """登出"""
    logout_user()
    flash('您已成功登出。', 'info')
    return redirect(url_for('login'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    """注册页面"""
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    
    form = RegistrationForm()
    if form.validate_on_submit():
        user = User(
            username=form.username.data,
            email=form.email.data,
            full_name=form.full_name.data,
            phone=form.phone.data,
            room_number=form.room_number.data
        )
        user.set_password(form.password.data)
        db.session.add(user)
        db.session.commit()
        flash('恭喜您，注册成功！请登录。', 'success')
        return redirect(url_for('login'))
    
    return render_template('register.html', title='注册', form=form)

# 用户管理
@app.route('/users')
@login_required
def users():
    """用户列表"""
    if not current_user.is_admin():
        flash('您没有权限访问此页面。', 'danger')
        return redirect(url_for('index'))
    
    users = User.query.order_by(User.created_at.desc()).all()
    return render_template('users.html', title='用户管理', users=users)

@app.route('/users/<int:user_id>/toggle_active')
@login_required
def toggle_user_active(user_id):
    """切换用户激活状态"""
    if not current_user.is_admin():
        flash('您没有权限执行此操作。', 'danger')
        return redirect(url_for('index'))
    
    user = User.query.get_or_404(user_id)
    if user.username == 'admin':
        flash('不能禁用管理员账户。', 'warning')
        return redirect(url_for('users'))
    
    user.is_active = not user.is_active
    db.session.commit()
    status = '已启用' if user.is_active else '已禁用'
    flash(f'用户 {user.full_name} {status}。', 'success')
    return redirect(url_for('users'))

# 设备管理
@app.route('/devices')
@login_required
def devices():
    """设备列表"""
    devices = Device.query.order_by(Device.created_at.desc()).all()
    return render_template('devices.html', title='设备管理', devices=devices)

# 开门记录
@app.route('/access_logs')
@login_required
def access_logs():
    """开门记录"""
    page = request.args.get('page', 1, type=int)
    logs = AccessLog.query.order_by(AccessLog.access_time.desc()).paginate(
        page=page, per_page=app.config['ITEMS_PER_PAGE'], error_out=False
    )
    return render_template('access_logs.html', title='开门记录', logs=logs)

# 远程开门
@app.route('/remote_open', methods=['GET', 'POST'])
@login_required
def remote_open():
    """远程开门"""
    if request.method == 'POST':
        device_id = request.form.get('device_id')
        device = Device.query.get(device_id)
        
        if not device:
            flash('设备不存在。', 'danger')
            return redirect(url_for('remote_open'))
        
        if not device.is_online():
            flash('设备不在线，无法远程开门。', 'warning')
            return redirect(url_for('remote_open'))
        
        # 记录开门日志
        log = AccessLog(
            user_id=current_user.id,
            device_id=device.id,
            access_type='remote',
            access_method='remote',
            access_status='success',
            details=f'{current_user.full_name} 通过远程控制打开了 {device.name}'
        )
        db.session.add(log)
        db.session.commit()
        
        flash(f'成功远程打开 {device.name}！', 'success')
        return redirect(url_for('remote_open'))
    
    devices = Device.query.filter_by(device_type='door').all()
    return render_template('remote_open.html', title='远程开门', devices=devices)

# 临时密码
@app.route('/temp_passwords', methods=['GET', 'POST'])
@login_required
def temp_passwords():
    """临时密码管理"""
    if request.method == 'POST':
        device_id = request.form.get('device_id')
        device = Device.query.get(device_id)
        
        if not device:
            flash('设备不存在。', 'danger')
            return redirect(url_for('temp_passwords'))
        
        # 生成临时密码
        password = generate_temp_password(app.config['TEMP_PASSWORD_LENGTH'])
        expires_at = datetime.utcnow() + timedelta(hours=app.config['TEMP_PASSWORD_EXPIRY_HOURS'])
        
        temp_password = TempPassword(
            user_id=current_user.id,
            password=password,
            device_id=device.id,
            expires_at=expires_at
        )
        db.session.add(temp_password)
        db.session.commit()
        
        flash(f'临时密码生成成功：{password}，有效期 {app.config["TEMP_PASSWORD_EXPIRY_HOURS"]} 小时。', 'success')
        return redirect(url_for('temp_passwords'))
    
    # 获取当前用户的临时密码
    if current_user.is_admin():
        temp_passwords = TempPassword.query.order_by(TempPassword.created_at.desc()).all()
    else:
        temp_passwords = TempPassword.query.filter_by(user_id=current_user.id).order_by(TempPassword.created_at.desc()).all()
    
    devices = Device.query.filter_by(device_type='door').all()
    return render_template('temp_passwords.html', title='临时密码', temp_passwords=temp_passwords, devices=devices)

# 访客预约
@app.route('/visitor_appointments', methods=['GET', 'POST'])
@login_required
def visitor_appointments():
    """访客预约管理"""
    if request.method == 'POST':
        visitor_name = request.form.get('visitor_name')
        visitor_phone = request.form.get('visitor_phone')
        visitor_id_card = request.form.get('visitor_id_card')
        purpose = request.form.get('purpose')
        visit_date = request.form.get('visit_date')
        start_time = request.form.get('start_time')
        end_time = request.form.get('end_time')
        
        # 检查黑名单
        if visitor_id_card:
            blacklisted = Blacklist.query.filter_by(id_card=visitor_id_card, is_active=True).first()
            if blacklisted and blacklisted.is_valid():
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
        
        flash('访客预约提交成功，等待管理员审批。', 'success')
        return redirect(url_for('visitor_appointments'))
    
    # 获取预约列表
    if current_user.is_admin():
        appointments = VisitorAppointment.query.order_by(VisitorAppointment.visit_date.desc()).all()
    else:
        appointments = VisitorAppointment.query.filter_by(resident_id=current_user.id).order_by(VisitorAppointment.visit_date.desc()).all()
    
    return render_template('visitor_appointments.html', title='访客预约', appointments=appointments, today=datetime.now().date())

# 管理员审批访客预约
@app.route('/visitor_appointments/<int:appointment_id>/approve')
@login_required
def approve_visitor(appointment_id):
    """审批访客预约"""
    if not current_user.is_admin():
        flash('您没有权限执行此操作。', 'danger')
        return redirect(url_for('index'))
    
    appointment = VisitorAppointment.query.get_or_404(appointment_id)
    appointment.status = 'approved'
    
    # 自动生成临时密码
    default_device = Device.query.filter_by(device_type='door').first()
    if default_device:
        password = generate_temp_password(app.config['TEMP_PASSWORD_LENGTH'])
        # 设置有效期为预约时间
        expires_at = datetime.combine(appointment.visit_date, appointment.end_time)
        temp_password = TempPassword(
            user_id=appointment.resident_id,
            password=password,
            device_id=default_device.id,
            expires_at=expires_at
        )
        db.session.add(temp_password)
        db.session.flush()  # 获取ID
        appointment.temp_password_id = temp_password.id
    
    db.session.commit()
    flash(f'访客 {appointment.visitor_name} 的预约已批准。', 'success')
    return redirect(url_for('visitor_appointments'))

@app.route('/visitor_appointments/<int:appointment_id>/reject')
@login_required
def reject_visitor(appointment_id):
    """拒绝访客预约"""
    if not current_user.is_admin():
        flash('您没有权限执行此操作。', 'danger')
        return redirect(url_for('index'))
    
    appointment = VisitorAppointment.query.get_or_404(appointment_id)
    appointment.status = 'rejected'
    db.session.commit()
    flash(f'访客 {appointment.visitor_name} 的预约已拒绝。', 'warning')
    return redirect(url_for('visitor_appointments'))

# 设备巡检
@app.route('/inspections', methods=['GET', 'POST'])
@login_required
def inspections():
    """设备巡检记录"""
    if request.method == 'POST':
        if not current_user.is_admin():
            flash('您没有权限执行此操作。', 'danger')
            return redirect(url_for('index'))
        
        device_id = request.form.get('device_id')
        status = request.form.get('status')
        notes = request.form.get('notes')
        
        inspection = InspectionRecord(
            device_id=device_id,
            inspector_id=current_user.id,
            status=status,
            notes=notes
        )
        db.session.add(inspection)
        db.session.commit()
        
        flash('设备巡检记录已添加。', 'success')
        return redirect(url_for('inspections'))
    
    # 获取巡检记录
    page = request.args.get('page', 1, type=int)
    inspections = InspectionRecord.query.order_by(InspectionRecord.inspection_date.desc()).paginate(
        page=page, per_page=app.config['ITEMS_PER_PAGE'], error_out=False
    )
    
    devices = Device.query.all()
    return render_template('inspections.html', title='设备巡检', inspections=inspections, devices=devices)

# 黑名单管理
@app.route('/blacklist', methods=['GET', 'POST'])
@login_required
def blacklist():
    """黑名单管理"""
    if not current_user.is_admin():
        flash('您没有权限访问此页面。', 'danger')
        return redirect(url_for('index'))
    
    if request.method == 'POST':
        name = request.form.get('name')
        id_card = request.form.get('id_card')
        phone = request.form.get('phone')
        reason = request.form.get('reason')
        expires_at_str = request.form.get('expires_at')
        
        # 检查是否已在黑名单
        if id_card:
            existing = Blacklist.query.filter_by(id_card=id_card, is_active=True).first()
            if existing:
                flash('该人员已在黑名单中。', 'warning')
                return redirect(url_for('blacklist'))
        
        expires_at = None
        if expires_at_str:
            expires_at = datetime.strptime(expires_at_str, '%Y-%m-%d %H:%M')
        
        blacklist_item = Blacklist(
            name=name,
            id_card=id_card,
            phone=phone,
            reason=reason,
            added_by=current_user.id,
            expires_at=expires_at
        )
        db.session.add(blacklist_item)
        db.session.commit()
        
        flash(f'{name} 已添加到黑名单。', 'success')
        return redirect(url_for('blacklist'))
    
    # 获取黑名单列表
    blacklist_items = Blacklist.query.order_by(Blacklist.added_at.desc()).all()
    return render_template('blacklist.html', title='黑名单管理', blacklist=blacklist_items)

@app.route('/blacklist/<int:item_id>/toggle')
@login_required
def toggle_blacklist(item_id):
    """切换黑名单状态"""
    if not current_user.is_admin():
        flash('您没有权限执行此操作。', 'danger')
        return redirect(url_for('index'))
    
    item = Blacklist.query.get_or_404(item_id)
    item.is_active = not item.is_active
    db.session.commit()
    
    status = '已启用' if item.is_active else '已禁用'
    flash(f'黑名单条目 {item.name} {status}。', 'success')
    return redirect(url_for('blacklist'))

# 过滤器
@app.template_filter('datetime_format')
def datetime_format(value, format='%Y-%m-%d %H:%M:%S'):
    """格式化日期时间"""
    if value is None:
        return ''
    return value.strftime(format)

@app.template_filter('status_badge')
def status_badge(value):
    """状态徽章"""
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

from urllib.parse import urlparse

if __name__ == '__main__':
    create_database()
    app.run(debug=True, port=5000)
