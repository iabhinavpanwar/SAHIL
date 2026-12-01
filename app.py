from flask import Flask, request, jsonify, session, redirect, url_for, render_template, Response
from functools import wraps
from dotenv import load_dotenv
load_dotenv()
from pymongo import MongoClient
from bson import ObjectId, errors as bson_errors
from datetime import datetime, timezone, timedelta
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.exceptions import HTTPException
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from PIL import Image
import bleach, atexit, os, logging, secrets, re, io, hashlib, json

app = Flask(__name__)

@app.errorhandler(Exception)
def handle_exception(e):
    if isinstance(e, HTTPException):
        if request.path.startswith('/api/'):
            return jsonify({'error': e.description, 'code': e.code}), e.code
        return e
    logger.exception('Unhandled exception on %s %s', request.method, request.path)
    if request.path.startswith('/api/'):
        return jsonify({'error': 'Internal server error'}), 500
    return 'Internal Server Error', 500

# -- SESSION REMINDER SCHEDULER ------------------------------------------------------------------
try:
    from apscheduler.schedulers.background import BackgroundScheduler
    _scheduler = BackgroundScheduler(daemon=True)
    _scheduler_available = True
except ImportError:
    _scheduler = None
    _scheduler_available = False
_secret_key = os.environ.get('SECRET_KEY')
if not _secret_key:
    raise RuntimeError('SECRET_KEY environment variable is not set')
app.secret_key = _secret_key

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('FLASK_ENV') == 'production',
    PERMANENT_SESSION_LIFETIME=timedelta(days=30),
    MAX_CONTENT_LENGTH=10 * 1024 * 1024,  # 10 MB upload limit
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

limiter = Limiter(key_func=get_remote_address, app=app, default_limits=[])

@app.after_request
def set_security_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'SAMEORIGIN'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://fonts.googleapis.com https://www.googletagmanager.com https://cdn.jsdelivr.net https://unpkg.com; "
        "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://fonts.googleapis.com https://fonts.gstatic.com; "
        "font-src 'self' data: https://cdnjs.cloudflare.com https://fonts.gstatic.com; "
        "img-src 'self' data: blob: https:; "
        "frame-src https://www.youtube.com https://www.youtube-nocookie.com https://www.instagram.com https://calendly.com https://maps.google.com https://maps.app.goo.gl https://www.google.com/maps/; "
        "connect-src 'self' https://cdn.jsdelivr.net https://fonts.googleapis.com https://fonts.gstatic.com;"
    )
    return response

ADMIN_USERNAME = os.environ.get('ADMIN_USERNAME')
_admin_password = os.environ.get('ADMIN_PASSWORD')
if not ADMIN_USERNAME or not _admin_password:
    raise RuntimeError('ADMIN_USERNAME and ADMIN_PASSWORD environment variables must be set')
ADMIN_PASSWORD_HASH = generate_password_hash(_admin_password)
del _admin_password

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('logged_in'):
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

_IST = timedelta(hours=5, minutes=30)

def to_ist(dt):
    """Convert UTC datetime to IST and format with AM/PM."""
    if not dt:
        return ''
    if isinstance(dt, str):
        for fmt in ('%Y-%m-%d %H:%M', '%Y-%m-%dT%H:%M:%S', '%Y-%m-%dT%H:%M:%S.%f'):
            try:
                dt = datetime.strptime(dt[:19], fmt[:len(fmt)])
                break
            except ValueError:
                continue
        else:
            return dt  # return as-is if unparseable
    if not isinstance(dt, datetime):
        return str(dt)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    ist = dt + _IST
    return ist.strftime('%d %b %Y, %I:%M %p')

def safe_oid(oid):
    try:
        return ObjectId(oid)
    except (bson_errors.InvalidId, TypeError):
        return None

def hex_to_rgb_str(hex_color):
    """Convert '#rrggbb' to 'r, g, b' for use in CSS rgba(var(--primary-rgb), …)."""
    h = (hex_color or '#e8ff00').lstrip('#')
    if len(h) != 6:
        return '232, 255, 0'
    try:
        return f'{int(h[0:2], 16)}, {int(h[2:4], 16)}, {int(h[4:6], 16)}'
    except ValueError:
        return '232, 255, 0'

def s(text, max_len=2000):
    return bleach.clean(str(text), tags=[], strip=True)[:max_len]

_YT_ID = re.compile(
    r'(?:youtube(?:-nocookie)?\.com/(?:watch\?(?:.*&)?v=|embed/|shorts/)|youtu\.be/)([A-Za-z0-9_-]{11})'
)
LEAD_STAGES = ('new', 'contacted', 'consult_booked', 'signed', 'lost')

def youtube_embed(url):
    if not url:
        return ''
    m = _YT_ID.search(str(url).strip())
    if not m:
        return ''
    return f'https://www.youtube.com/embed/{m.group(1)}'

_INSTA_RE = re.compile(
    r'instagram\.com/(?:reel|p|tv)/([A-Za-z0-9_-]+)'
)

def parse_video_url(url):
    """Return (embed_url, platform) or (None, None) for unsupported URLs."""
    if not url:
        return None, None
    url = str(url).strip()
    yt = youtube_embed(url)
    if yt:
        return yt, 'youtube'
    m = _INSTA_RE.search(url)
    if m:
        return f'https://www.instagram.com/p/{m.group(1)}/embed/', 'instagram'
    return None, None

def _exercise_video_index():
    by_id, by_name = {}, {}
    if exercises_col is None:
        return by_id, by_name
    for e in exercises_col.find({}, {'name': 1, 'video_url': 1}):
        embed = youtube_embed(e.get('video_url', ''))
        if not embed:
            continue
        by_id[str(e['_id'])] = embed
        name = (e.get('name') or '').strip().lower()
        if name:
            by_name[name] = embed
    return by_id, by_name

def _hash_token(token):
    return hashlib.sha256(token.encode('utf-8')).hexdigest()

def _send_whatsapp(message):
    """Send WhatsApp notification to trainer via CallMeBot (free)."""
    cfg = get_config() if config_col is not None else {}
    phone  = (cfg.get('callmebot_phone') or '').strip().replace(' ', '').replace('+', '')
    apikey = (cfg.get('callmebot_apikey') or '').strip()
    if not phone or not apikey:
        return False
    try:
        import urllib.request, urllib.parse
        params = urllib.parse.urlencode({'phone': phone, 'text': message, 'apikey': apikey})
        url = f'https://api.callmebot.com/whatsapp.php?{params}'
        with urllib.request.urlopen(url, timeout=8) as r:
            return r.status == 200
    except Exception as e:
        logger.warning('WhatsApp notify failed: %s', e)
        return False


def _issue_reset_token(user):
    token = secrets.token_urlsafe(32)
    users_col.update_one({'_id': user['_id']}, {'$set': {
        'reset_token_hash': _hash_token(token),
        'reset_token_expires': datetime.now(timezone.utc) + timedelta(hours=1),
    }})
    return token

def _reset_url(token):
    return url_for('reset_password', token=token, _external=True)

def _ist_today():
    return (datetime.now(timezone.utc) + _IST).date()

def _is_trained_log(log):
    return (log.get('steps') or 0) > 0 or (log.get('calories_burned') or 0) > 0

def _compute_adherence(cid):
    trained = set()
    if db is not None:
        for log in db['daily_log'].find({'client_id': cid}, {'date': 1, 'steps': 1, 'calories_burned': 1}):
            if log.get('date') and _is_trained_log(log):
                trained.add(str(log['date'])[:10])
    if sessions_col is not None:
        week_ago = datetime.now(timezone.utc) - timedelta(days=7)
        for sess in sessions_col.find({
            'client_id': cid,
            'status': {'$in': ['confirmed', 'completed']},
            'datetime': {'$gte': week_ago},
        }, {'datetime': 1}):
            dt = sess.get('datetime')
            if not dt:
                continue
            if getattr(dt, 'tzinfo', None) is None:
                dt = dt.replace(tzinfo=timezone.utc)
            trained.add((dt + _IST).strftime('%Y-%m-%d'))
    today = _ist_today()
    week_dates = [(today - timedelta(days=i)).strftime('%Y-%m-%d') for i in range(7)]
    trained_week = sum(1 for d in week_dates if d in trained)
    today_str = today.strftime('%Y-%m-%d')
    yesterday_str = (today - timedelta(days=1)).strftime('%Y-%m-%d')
    streak = 0
    if today_str in trained:
        start = today
    elif yesterday_str in trained:
        start = today - timedelta(days=1)
    else:
        start = None
    if start:
        d = start
        while d.strftime('%Y-%m-%d') in trained:
            streak += 1
            d -= timedelta(days=1)
    return {
        'trained_this_week': trained_week,
        'streak': streak,
        'adherence': round(trained_week / 7 * 100),
    }

def _pdf_canvas(filename, draw_fn):
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas as pdfcanvas
    buf = io.BytesIO()
    c = pdfcanvas.Canvas(buf, pagesize=A4)
    draw_fn(c)
    c.save()
    buf.seek(0)
    safe_name = re.sub(r'[^A-Za-z0-9._-]+', '_', filename)[:80]
    return Response(
        buf.getvalue(),
        mimetype='application/pdf',
        headers={'Content-Disposition': f'attachment; filename="{safe_name}"'},
    )

def _pdf_header(c, title, subtitle=''):
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.colors import HexColor
    w, h = A4
    c.setFillColor(HexColor('#ffffff'))
    c.rect(0, 0, w, h, fill=1, stroke=0)
    c.setFillColor(HexColor('#111111'))
    c.rect(0, h - 80, w, 80, fill=1, stroke=0)
    c.setFillColor(HexColor('#e8ff00'))
    c.rect(0, h - 80, 5, 80, fill=1, stroke=0)
    c.setFillColor(HexColor('#e8ff00'))
    c.setFont('Helvetica-Bold', 20)
    _cfg = get_config()
    _trainer_name = _cfg.get('hero_name', 'Fitness Trainer')
    _trainer_tag  = _cfg.get('site_tagline', 'Personal Training & Nutrition Coaching')
    c.drawString(22, h - 32, _trainer_name)
    c.setFillColor(HexColor('#aaaaaa'))
    c.setFont('Helvetica', 9)
    c.drawString(22, h - 50, _trainer_tag)
    c.setFillColor(HexColor('#ffffff'))
    c.setFont('Helvetica-Bold', 16)
    c.drawRightString(w - 22, h - 34, title.upper())
    if subtitle:
        c.setFillColor(HexColor('#aaaaaa'))
        c.setFont('Helvetica', 9)
        c.drawRightString(w - 22, h - 50, subtitle[:60])
    return w, h

def _pdf_wrap(c, text, x, y, max_width, font='Helvetica', size=10, leading=14, color='#333333'):
    from reportlab.lib.colors import HexColor
    from reportlab.pdfbase.pdfmetrics import stringWidth
    c.setFont(font, size)
    c.setFillColor(HexColor(color))
    words = (text or '').split()
    line = ''
    for word in words:
        trial = (line + ' ' + word).strip()
        if stringWidth(trial, font, size) <= max_width:
            line = trial
        else:
            c.drawString(x, y, line)
            y -= leading
            line = word
            if y < 48:
                c.showPage()
                y = 780
                c.setFont(font, size)
                c.setFillColor(HexColor(color))
    if line:
        c.drawString(x, y, line)
        y -= leading
    return y

# ── MONGODB ───────────────────────────────────────────────────────────────────
MONGO_URI     = os.environ.get('MONGO_URI', '')
MONGO_DB_NAME = os.environ.get('MONGO_DB_NAME', 'fitness_app')

try:
    mongo_client   = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
    mongo_client.admin.command('ping')
    db             = mongo_client[MONGO_DB_NAME]
    config_col     = db['site_config']
    services_col   = db['services']
    testimonials_col = db['testimonials']
    transforms_col = db['transformations']
    blogs_col        = db['blog_posts']
    faqs_col         = db['faqs']
    certs_col        = db['certifications']
    leads_col        = db['leads']
    visits_col       = db['visits']
    gallery_col      = db['gallery']
    users_col        = db['users']
    exercises_col    = db['exercises']
    programs_col     = db['programs']
    checkins_col     = db['check_ins']
    messages_col     = db['messages']
    sessions_col     = db['sessions_book']
    measurements_col = db['measurements']
    payments_col     = db['payments']
    announcements_col= db['announcements']
    push_subs_col    = db['push_subscriptions']
    bugs_col         = db['bug_reports']
    tips_col         = db['daily_tips']
    goals_col        = db['client_goals']
    report_cards_col = db['report_cards']
    supplements_col  = db['supplements']
    # ── GYM FEATURES ──────────────────────────────────────────────────────────
    gym_plans_col        = db['gym_membership_plans']
    gym_subs_col         = db['gym_subscriptions']
    gym_walkins_col      = db['gym_walkins']
    gym_guest_inv_col    = db['gym_guest_invoices']
    gym_announcements_col= db['gym_announcements']
    logger.info("MongoDB connected")
except Exception as e:
    logger.error(f"MongoDB failed: {e}")
    mongo_client = None
    db = config_col = services_col = testimonials_col = transforms_col = None
    blogs_col = faqs_col = certs_col = leads_col = visits_col = gallery_col = None
    users_col = exercises_col = programs_col = checkins_col = None
    messages_col = sessions_col = measurements_col = payments_col = announcements_col = None
    push_subs_col = bugs_col = tips_col = goals_col = report_cards_col = supplements_col = None
    gym_plans_col = gym_subs_col = gym_walkins_col = gym_guest_inv_col = None
    gym_announcements_col = None

atexit.register(lambda: mongo_client.close() if mongo_client else None)

def _send_session_reminders():
    """Send push reminders for sessions starting in ~24 hours."""
    if sessions_col is None:
        return
    window_start = datetime.now(timezone.utc) + timedelta(hours=23)
    window_end   = datetime.now(timezone.utc) + timedelta(hours=25)
    upcoming = sessions_col.find({
        'status': {'$in': ['confirmed', 'pending']},
        'datetime': {'$gte': window_start, '$lte': window_end},
        'reminder_sent': {'$ne': True},
    })
    for sess in upcoming:
        client_id = sess.get('client_id')
        if not client_id:
            continue
        dt_ist = to_ist(sess.get('datetime'))
        _push_notify(str(client_id), '\u23f0 Session Tomorrow',
                     f'{sess.get("session_type", "Session")} at {dt_ist}',
                     '/client/dashboard', 'reminder')
        sessions_col.update_one({'_id': sess['_id']}, {'$set': {'reminder_sent': True}})
        logger.info('Push reminder sent for session %s', sess['_id'])

def _check_membership_expiry():
    """Auto-mark expired memberships and send expiring-soon notifications."""
    if gym_subs_col is None:
        return
    today = datetime.now(timezone.utc).strftime('%Y-%m-%d')
    
    # 1. Mark subscriptions as expired if end_date has passed
    expired = gym_subs_col.update_many(
        {'status': 'active', 'end_date': {'$lt': today}},
        {'$set': {'status': 'expired'}}
    )
    if expired.modified_count > 0:
        logger.info(f'Marked {expired.modified_count} memberships as expired')
    
    # 2. Send expiry warning notifications (7 days before, 3 days before, 1 day before)
    for days_before in [7, 3, 1]:
        warn_date = (datetime.now(timezone.utc) + timedelta(days=days_before)).strftime('%Y-%m-%d')
        expiring = gym_subs_col.find({
            'status': 'active',
            'end_date': warn_date,
            f'expiry_notif_{days_before}d': {'$ne': True},
        })
        for sub in expiring:
            client_id = sub.get('client_id')
            if not client_id:
                continue
            plan_name = sub.get('plan_name', 'Membership')
            end_date_str = sub.get('end_date', '')
            if days_before == 1:
                msg = f'Your {plan_name} expires tomorrow ({end_date_str}). Renew soon to avoid interruption.'
            else:
                msg = f'Your {plan_name} expires in {days_before} days ({end_date_str}). Contact your trainer to renew.'
            _push_notify(str(client_id), '⚠️ Membership Expiring Soon', msg, '/client/dashboard', 'expiry_warning')
            gym_subs_col.update_one(
                {'_id': sub['_id']},
                {'$set': {f'expiry_notif_{days_before}d': True}}
            )
            logger.info(f'Sent {days_before}-day expiry warning to client {client_id}')
    
    # 3. Send "expired today" notification
    just_expired = gym_subs_col.find({
        'status': 'expired',
        'end_date': (datetime.now(timezone.utc) - timedelta(days=1)).strftime('%Y-%m-%d'),
        'expired_notif_sent': {'$ne': True},
    })
    for sub in just_expired:
        client_id = sub.get('client_id')
        if not client_id:
            continue
        plan_name = sub.get('plan_name', 'Membership')
        _push_notify(str(client_id), '❌ Membership Expired',
                     f'Your {plan_name} has expired. Contact your trainer to renew.',
                     '/client/dashboard', 'expired')
        gym_subs_col.update_one({'_id': sub['_id']}, {'$set': {'expired_notif_sent': True}})
        logger.info(f'Sent expired notification to client {client_id}')

# Only start scheduler in the main process (not in gunicorn worker forks)
if _scheduler_available and _scheduler is not None and os.environ.get('SERVER_SOFTWARE', '').startswith('gunicorn') is False:
    _scheduler.add_job(_send_session_reminders, 'interval', hours=1, id='session_reminders')
    _scheduler.add_job(_check_membership_expiry, 'interval', hours=6, id='membership_expiry_check')
    _scheduler.start()
    atexit.register(lambda: _scheduler.shutdown(wait=False) if _scheduler.running else None)

# ── SEED ──────────────────────────────────────────────────────────────────────
def seed():
    if config_col is None:
        return
    if config_col.find_one({'_id': 'main'}):
        return
    config_col.insert_one({
        '_id': 'main',
        'hero_name': 'Your Name',
        'hero_tagline': 'Transform Your Body. Transform Your Life.',
        'hero_cta': 'Book Free Consultation',
        'hero_image': '',
        'stat_years': '5+',
        'stat_clients': '200+',
        'stat_transformations': '150+',
        'about_bio': 'Certified fitness trainer passionate about helping people achieve their goals.',
        'about_video': '',
        'contact_email': 'sahil@example.com',
        'contact_phone': '+91 9999999999',
        'contact_whatsapp': '+91 9999999999',
        'contact_address': 'New Delhi, India',
        'contact_hours': 'Mon–Sat: 6am–9pm',
        'contact_maps_embed': '',
        'social_instagram': '',
        'social_youtube': '',
        'social_facebook': '',
        'calendly_url': '',
        'lead_magnet_title': 'Free 7-Day Workout Plan',
        'lead_magnet_pdf': '',
        'newsletter_active': True,
        'site_tagline': 'Personal Training & Nutrition Coaching',
        'hero_badge_text': 'Available for New Clients',
        'hero_eyebrow': 'Personal Fitness Trainer',
        'hero_trust_count': '100+',
        'hero_trust_text': 'clients',
        'about_role_label': 'Certified Personal Trainer',
        'about_badge_label': 'Years Coaching',
        'why_1_title': 'Personalised Plans',
        'why_1_desc': 'Every program is built around your body, goals, and lifestyle.',
        'why_2_title': 'Proven Results',
        'why_2_desc': '150+ documented transformations with measurable progress.',
        'why_3_title': '24/7 Support',
        'why_3_desc': 'Direct access via WhatsApp for questions, check-ins, and motivation.',
        'why_4_title': 'Certified Expert',
        'why_4_desc': 'Nationally certified with 5+ years of hands-on coaching experience.',
        'cta_eyebrow': 'Limited Spots Available',
        'cta_heading': 'Ready to Start Your Transformation?',
        'cta_subtext': "Book a free consultation and let's build your plan together.",
        'services_lead': 'Choose the program that fits your goals — from one-on-one coaching to fully managed transformation plans. Every package is tailored to you.',
        'services_billing_note': 'All plans include a <strong>free consultation</strong> &amp; personalized onboarding.',
        'trust_1': 'Money-back guarantee',
        'trust_2': 'Cancel anytime',
        'trust_3': '24/7 WhatsApp support',
        'trust_4': '200+ happy clients',
        'services_cta_heading': 'Not Sure Which Plan Is Right For You?',
        'services_cta_text': "Book a free consultation and I'll help you choose the perfect program for your goals.",
        'contact_eyebrow': "Let's Talk",
        'contact_heading': 'Book Your Free Consultation',
        'contact_lead': "Have a question about training, nutrition, or which program fits you best? Send a message — I usually reply within 24 hours.",
        'contact_info_sub': "Reach out through any channel below — or fill in the form and I'll get back to you personally.",
        'contact_form_sub': "Fill in the details below and I'll get back to you personally within 24 hours.",
        'callmebot_phone': '',
        'callmebot_apikey': '',
        'footer_cta_heading': 'Ready to <span>Transform</span>?',
        'footer_cta_sub': 'Join 100+ clients who have already changed their lives.',
        'seo_title': 'Your Name — Personal Fitness Trainer',
        'seo_desc': 'Transform your body with expert personal training.',
        # ── section labels / eyebrows ──────────────────────────────────────
        'hero_see_results_btn': 'See Results',
        'view_all_programs_btn': 'View All Programs',
        'view_all_transforms_btn': 'View All Transformations',
        'whatsapp_btn_text': 'WhatsApp Me',
        'whatsapp_default_message': 'Hi! I am interested in your training programs.',
        'feature_1': 'Strength Training',
        'feature_2': 'Fat Loss',
        'feature_3': 'Cardio & Endurance',
        'feature_4': 'Nutrition Plans',
        'feature_5': 'Mental Fitness',
        'feature_6': 'Competition Prep',
        'feature_7': 'Online Coaching',
        'feature_8': 'Group Sessions',
        'services_eyebrow': 'What I Offer',
        'services_heading': 'Training Programs',
        'transformations_eyebrow': 'Before & After',
        'transformations_heading': 'Real Transformations',
        'transformations_subtext': "These aren't filters — these are results from real people who committed to the process.",
        'testimonials_eyebrow': 'Client Stories',
        'testimonials_heading': 'Real Results, Real People',
        'about_eyebrow': 'Get To Know Me',
        'certs_eyebrow': 'Credentials',
        'certs_heading': 'Certifications & Qualifications',
        'gallery_eyebrow': 'In Action',
        'gallery_heading': 'Photo Gallery',
        'view_gallery_btn': 'View Full Gallery',
        'stat_years_label': 'Years Experience',
        'stat_clients_label': 'Clients Trained',
        'stat_transforms_label': 'Transformations',
        'services_page_eyebrow': 'Training Programs',
        'services_page_heading': 'Services & Pricing',
        'price_suffix': '/ plan',
        'faq_eyebrow': 'Questions',
        'faq_heading': 'Frequently Asked',
        'services_empty_text': 'Get in touch for current availability and pricing.',
        'contact_info_heading': 'Get In Touch',
        'contact_form_heading': 'Send a Message',
        'contact_submit_text': 'Send Message',
        'calendly_btn_text': 'Book on Calendly',
        'contact_goal_placeholder': 'Select a goal',
        'contact_goal_1': 'Weight Loss',
        'contact_goal_2': 'Muscle Gain',
        'contact_goal_3': 'Strength Training',
        'contact_goal_4': 'General Fitness',
        'contact_goal_5': 'Sports Performance',
        'contact_goal_6': 'Rehabilitation',
        'contact_goal_7': 'Nutrition Coaching',
        'blog_eyebrow': 'Tips & Guides',
        'blog_heading': 'Fitness Blog',
        'blog_lead': 'Actionable training advice, nutrition strategies, and mindset tips — written to help you get results faster.',
        'blog_featured_label': 'Featured',
        'blog_read_article_text': 'Read Article',
        'blog_read_more_text': 'Read More',
        'blog_empty_text': 'Blog posts coming soon. Check back for training tips and nutrition guides.',
        'community_eyebrow': 'Fitness Community',
        'community_heading': 'Train Together. <span style="color:var(--primary)">Grow Together.</span>',
        'community_subtext': 'Share your wins, ask questions, and motivate each other.',
        'community_members_label': 'Members',
        'community_posts_label': 'Posts',
        'community_compose_placeholder': 'Share a win, ask a question, or motivate the community…',
        'community_login_nudge': 'Join the conversation — <strong>log in</strong> to post and interact with the community.',
        'community_empty_feed': 'No posts yet. Be the first to share something!',
        'newsletter_heading': 'Free Workout Plan',
        'newsletter_btn_text': 'Get It Free',
        'newsletter_trust_text': 'No spam. Unsubscribe anytime.',
        'footer_links_heading': 'Quick Links',
        'footer_contact_heading': 'Get In Touch',
        'footer_made_text': 'Made with ♥ for fitness',
    })
    logger.info("Seeded site_config")

seed()

# ── VISITOR LOGGING ───────────────────────────────────────────────────────────
SKIP = {
    '/static',
    '/api',
    '/favicon',
    '/manifest.json',
    '/sw.js',
    '/robots.txt',
    '/sitemap.xml',
    '/privacy',
    '/terms',
}

@app.before_request
def log_visit():
    if visits_col is None:
        return
    if any(request.path.startswith(p) for p in SKIP):
        return
    try:
        visits_col.insert_one({
            'ip':   request.headers.get('X-Forwarded-For', request.remote_addr).split(',')[0].strip()[:45],
            'path': request.path[:200],
            'ua':   request.headers.get('User-Agent', '')[:200],
            'ref':  request.headers.get('Referer', '')[:300],
            'ts':   datetime.now(timezone.utc),
        })
    except Exception as e:
        logger.debug('Visit log skipped: %s', e)

# ── PUBLIC PAGES ──────────────────────────────────────────────────────────────
def get_config():
    if config_col is None:
        return {}
    cfg = config_col.find_one({'_id': 'main'}, {'_id': 0}) or {}
    # Ensure theme_color is always present and derive its RGB triplet
    color = cfg.get('theme_color') or '#e8ff00'
    cfg['theme_color'] = color
    cfg['theme_color_rgb'] = hex_to_rgb_str(color)
    return cfg

@app.context_processor
def inject_globals():
    return {'now': datetime.now(timezone.utc), 'cfg': get_config()}

@app.route('/')
def index():
    cfg   = get_config()
    if cfg.get('hero_video'):
        cfg['hero_video'] = youtube_embed(cfg['hero_video'])
    tests = list(testimonials_col.find({'active': True}).sort('order', 1)) if testimonials_col is not None else []
    svcs  = list(services_col.find({}).sort('order', 1)) if services_col is not None else []
    trans = list(transforms_col.find({}).sort('order', 1)) if transforms_col is not None else []
    for t in tests: t['_id'] = str(t['_id'])
    for s in svcs:  s['_id'] = str(s['_id'])
    for t in trans: t['_id'] = str(t['_id'])
    return render_template('index.html', cfg=cfg, testimonials=tests, services=svcs, transformations=trans)

@app.route('/about')
def about():
    cfg   = get_config()
    if cfg.get('about_video'):
        cfg['about_video'] = youtube_embed(cfg['about_video'])
    certs = list(certs_col.find({}).sort('order', 1)) if certs_col is not None else []
    imgs  = list(gallery_col.find({'type': 'about'}).sort('order', 1)) if gallery_col is not None else []
    for c in certs: c['_id'] = str(c['_id'])
    for i in imgs:  i['_id'] = str(i['_id'])
    return render_template('about.html', cfg=cfg, certs=certs, gallery=imgs)

@app.route('/services')
def services():
    cfg  = get_config()
    svcs = list(services_col.find({}).sort('order', 1)) if services_col is not None else []
    faqs = list(faqs_col.find({'section': 'services'}).sort('order', 1)) if faqs_col is not None else []
    for s in svcs: s['_id'] = str(s['_id'])
    for f in faqs: f['_id'] = str(f['_id'])
    return render_template('services.html', cfg=cfg, services=svcs, faqs=faqs)

@app.route('/transformations')
def transformations():
    cfg    = get_config()
    goal   = request.args.get('goal', '')
    query  = {'goal': goal} if goal else {}
    items  = list(transforms_col.find(query).sort('order', 1)) if transforms_col is not None else []
    for i in items: i['_id'] = str(i['_id'])
    return render_template('transformations.html', cfg=cfg, items=items, active_goal=goal)

@app.route('/blog')
def blog():
    cfg   = get_config()
    tag   = request.args.get('tag', '')
    query = {'published': True, 'tags': tag} if tag else {'published': True}
    posts = list(blogs_col.find(query).sort('date', -1)) if blogs_col is not None else []
    for p in posts:
        p['_id']  = str(p['_id'])
        p['date'] = p['date'].strftime('%d %b %Y') if p.get('date') else ''
    return render_template('blog.html', cfg=cfg, posts=posts, active_tag=tag)

@app.route('/blog/<post_id>')
def blog_post(post_id):
    cfg = get_config()
    oid = safe_oid(post_id)
    if not oid:
        return redirect(url_for('blog'))
    post = blogs_col.find_one({'_id': oid}) if blogs_col is not None else None
    if not post:
        return redirect(url_for('blog'))
    post['_id']  = str(post['_id'])
    post['date'] = post['date'].strftime('%d %b %Y') if post.get('date') else ''
    return render_template('blog_post.html', cfg=cfg, post=post)

_maps_embed_cache = {}

def _maps_embed_url(url):
    """Resolve any Google Maps URL to the keyless embeddable /maps/embed form."""
    if not url:
        return ''
    url = url.strip()
    if url in _maps_embed_cache:
        return _maps_embed_cache[url]
    result = _resolve_maps_embed(url)
    _maps_embed_cache[url] = result
    return result

def _resolve_maps_embed(url):
    if not url:
        return ''
    # If user pasted the full iframe HTML, extract the src
    m = re.search(r'src="(https://[^"]+)"', url)
    if m:
        url = m.group(1)
    if '/maps/embed' in url:
        return url
    # Follow short links to get the real URL (GET follows redirects, HEAD may not)
    if 'maps.app.goo.gl' in url or 'goo.gl' in url or 'maps.google' in url:
        try:
            import urllib.request
            req = urllib.request.Request(
                url, headers={'User-Agent': 'Mozilla/5.0'})
            with urllib.request.urlopen(req, timeout=8) as r:
                url = r.url
        except Exception as e:
            logger.warning('Maps URL resolve failed: %s', e)
    # Extract pb= parameter and build keyless embed URL
    m = re.search(r'[?&](pb=[^&\s]+)', url)
    if m:
        return f'https://www.google.com/maps/embed?{m.group(1)}'
    # Extract @lat,lng,zoom
    m = re.search(r'@(-?[\d.]+),(-?[\d.]+),([\d.]+)z', url)
    if m:
        lat, lng, zoom = m.group(1), m.group(2), m.group(3)
        return (
            f'https://www.google.com/maps/embed?pb=!1m14!1m12!1m3!1d10000'
            f'!2d{lng}!3d{lat}!2m3!1f0!2f0!3f0!3m2!1i1024!2i768!4f{zoom}'
            f'!5e0!3m2!1sen!2sin!4v0'
        )
    logger.warning('Could not convert maps URL to embed: %s', url)
    return ''

@app.route('/contact')
def contact():
    cfg  = get_config()
    if cfg.get('contact_maps_embed'):
        cfg['contact_maps_embed'] = _maps_embed_url(cfg['contact_maps_embed'])
    faqs = list(faqs_col.find({'section': {'$in': ['contact', 'general']}}).sort('order', 1)) if faqs_col is not None else []
    for f in faqs: f['_id'] = str(f['_id'])
    return render_template('contact.html', cfg=cfg, faqs=faqs)

@app.route('/gallery')
def gallery():
    cfg   = get_config()
    items = list(gallery_col.find({}).sort('order', 1)) if gallery_col is not None else []
    for i in items:
        i['_id'] = str(i['_id'])
        if i.get('media_type') == 'video' and i.get('video_url'):
            i['video_embed'] = youtube_embed(i['video_url'])
    return render_template('gallery.html', cfg=cfg, images=items)

# ── AUTH ──────────────────────────────────────────────────────────────────────
@app.route('/login', methods=['GET', 'POST'])
@limiter.limit('10 per minute')
def login():
    error = None
    if request.method == 'POST':
        u = request.form.get('username', '').strip()
        p = request.form.get('password', '')
        if u == ADMIN_USERNAME and check_password_hash(ADMIN_PASSWORD_HASH, p):
            session.permanent = True
            session['logged_in'] = True
            return redirect(url_for('admin'))
        error = 'Invalid credentials'
    return render_template('login.html', error=error)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/admin')
@login_required
def admin():
    return render_template('admin.html')

# ── CLIENT AUTH ───────────────────────────────────────────────────────────────
def client_login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('client_id'):
            return redirect(url_for('client_login'))
        return f(*args, **kwargs)
    return decorated

@app.route('/register', methods=['GET', 'POST'])
@limiter.limit('5 per hour')
def register():
    if session.get('client_id'):
        return redirect(url_for('client_dashboard'))
    error = None
    if request.method == 'POST':
        name     = s(request.form.get('name', '').strip(), 100)
        email    = s(request.form.get('email', '').strip().lower(), 200)
        password = request.form.get('password', '')
        if not name or not email or not password:
            error = 'All fields are required'
        elif len(password) < 6:
            error = 'Password must be at least 6 characters'
        elif users_col is None:
            error = 'Service unavailable'
        elif users_col.find_one({'email': email}):
            error = 'Email already registered'
        else:
            users_col.insert_one({
                'name':     name,
                'email':    email,
                'password': generate_password_hash(password),
                'role':     'client',
                'active':   True,
                'joined':   datetime.now(timezone.utc),
            })
            _send_whatsapp(f"New client registered: {name} ({email})")
            return redirect(url_for('client_login', registered='1'))
    return render_template('register.html', error=error)

@app.route('/client/login', methods=['GET', 'POST'])
@limiter.limit('10 per minute')
def client_login():
    if session.get('client_id'):
        return redirect(url_for('client_dashboard'))
    error = None
    if request.method == 'POST':
        email    = s(request.form.get('email', '').strip().lower(), 200)
        password = request.form.get('password', '')
        user     = users_col.find_one({'email': email, 'role': 'client'}) if users_col is not None else None
        if user and user.get('active') and check_password_hash(user['password'], password):
            session.permanent = True
            session['client_id']   = str(user['_id'])
            session['client_name'] = user['name']
            return redirect(url_for('client_dashboard'))
        error = 'Invalid email or password'
    registered = request.args.get('registered')
    reset_ok = request.args.get('reset')
    return render_template('client_login.html', error=error, registered=registered, reset_ok=reset_ok)

@app.route('/client/forgot-password', methods=['GET', 'POST'])
@limiter.limit('5 per hour')
def forgot_password():
    sent = False
    reset_link = None
    if request.method == 'POST':
        email = s(request.form.get('email', '').strip().lower(), 200)
        sent = True
        if email and users_col is not None:
            user = users_col.find_one({'email': email, 'role': 'client', 'active': True})
            if user:
                token = _issue_reset_token(user)
                reset_link = _reset_url(token)
    return render_template('forgot_password.html', sent=sent, reset_link=reset_link)

@app.route('/client/reset-password/<token>', methods=['GET', 'POST'])
@limiter.limit('10 per hour')
def reset_password(token):
    if users_col is None:
        return render_template('reset_password.html', error='Service unavailable', token=token)
    token_hash = _hash_token(token)
    user = users_col.find_one({
        'role': 'client',
        'reset_token_hash': token_hash,
        'reset_token_expires': {'$gt': datetime.now(timezone.utc)},
    })
    if not user:
        return render_template('reset_password.html', error='This reset link is invalid or has expired.', token=token, invalid=True)
    error = None
    if request.method == 'POST':
        password = request.form.get('password', '')
        confirm  = request.form.get('confirm', '')
        if len(password) < 6:
            error = 'Password must be at least 6 characters'
        elif password != confirm:
            error = 'Passwords do not match'
        else:
            users_col.update_one({'_id': user['_id']}, {'$set': {
                'password': generate_password_hash(password),
            }, '$unset': {
                'reset_token_hash': '',
                'reset_token_expires': '',
            }})
            return redirect(url_for('client_login', reset='1'))
    return render_template('reset_password.html', error=error, token=token)

@app.route('/client/logout')
def client_logout():
    session.pop('client_id', None)
    session.pop('client_name', None)
    return redirect(url_for('client_login'))

@app.route('/client/dashboard')
@client_login_required
def client_dashboard():
    cfg  = get_config()
    user = users_col.find_one({'_id': safe_oid(session['client_id'])}) if users_col is not None else None
    if not user:
        session.pop('client_id', None)
        return redirect(url_for('client_login'))
    user['_id'] = str(user['_id'])
    return render_template('client_dashboard.html', cfg=cfg, user=user)

# ── PUBLIC APIs ───────────────────────────────────────────────────────────────
@app.route('/api/contact', methods=['POST'])
@limiter.limit('5 per hour')
def submit_contact():
    if leads_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d = request.json or {}
    name  = s(d.get('name', ''),    100)
    email = s(d.get('email', ''),   200)
    goal  = s(d.get('goal', ''),    200)
    msg   = s(d.get('message', ''), 2000)
    phone = s(d.get('phone', ''),   20)
    if not name or not email or not msg:
        return jsonify({'error': 'Name, email and message required'}), 400
    leads_col.insert_one({
        'name': name, 'email': email, 'goal': goal,
        'message': msg, 'phone': phone, 'type': 'contact',
        'stage': 'new', 'read': False, 'date': datetime.now(timezone.utc)
    })
    _send_whatsapp(
        f"New enquiry from {name}\nPhone: {phone or 'N/A'}\nEmail: {email}\nGoal: {goal or 'N/A'}\nMsg: {msg[:200]}"
    )
    return jsonify({'status': 'sent'})

@app.route('/api/newsletter', methods=['POST'])
@limiter.limit('3 per hour')
def newsletter_signup():
    if leads_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    cfg = get_config()
    if not cfg.get('newsletter_active', True):
        return jsonify({'error': 'Newsletter signups are currently disabled'}), 403
    email = s((request.json or {}).get('email', ''), 200)
    if not email or '@' not in email:
        return jsonify({'error': 'Valid email required'}), 400
    if leads_col.find_one({'email': email, 'type': 'newsletter'}):
        return jsonify({'status': 'already_subscribed'})
    leads_col.insert_one({'email': email, 'type': 'newsletter', 'date': datetime.now(timezone.utc)})
    pdf_url = cfg.get('lead_magnet_pdf', '').strip()
    return jsonify({'status': 'subscribed', 'pdf_url': pdf_url or None})

@app.route('/api/testimonials')
def get_testimonials():
    if testimonials_col is None:
        return jsonify([]), 500
    items = list(testimonials_col.find({'active': True}, {'_id': 0}).sort('order', 1))
    return jsonify(items)

@app.route('/api/services')
def get_services():
    if services_col is None:
        return jsonify([]), 500
    items = list(services_col.find({}, {'_id': 0}).sort('order', 1))
    return jsonify(items)

@app.route('/api/blogs')
def get_blogs():
    if blogs_col is None:
        return jsonify([]), 500
    items = list(blogs_col.find({'published': True}).sort('date', -1).limit(20))
    for i in items:
        i['_id']  = str(i['_id'])
        i['date'] = i['date'].strftime('%d %b %Y') if i.get('date') else ''
        i.pop('body', None)
    return jsonify(items)

# ── ADMIN API — CONFIG ────────────────────────────────────────────────────────
@app.route('/api/admin/theme_color', methods=['GET'])
def get_theme_color():
    cfg = get_config()
    return jsonify({'color': cfg.get('theme_color', '#e8ff00')})

@app.route('/api/admin/theme_color', methods=['POST'])
@login_required
def set_theme_color():
    if config_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    color = s((request.json or {}).get('color', ''), 20)
    import re as _re
    if not _re.match(r'^#[0-9a-fA-F]{6}$', color):
        return jsonify({'error': 'Invalid hex color'}), 400
    config_col.update_one({'_id': 'main'}, {'$set': {'theme_color': color}}, upsert=True)
    return jsonify({'status': 'ok', 'color': color})

@app.route('/api/admin/config', methods=['GET'])
@login_required
def admin_get_config():
    return jsonify(get_config())

@app.route('/api/admin/config', methods=['POST'])
@login_required
def admin_update_config():
    if config_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d = request.json or {}
    allowed = {
        'hero_name','hero_tagline','hero_cta','hero_image','hero_video','hero_video_mp4',
        'stat_years','stat_clients','stat_transformations',
        'about_bio','about_photo','about_video',
        'contact_email','contact_phone','contact_whatsapp',
        'contact_address','contact_hours','contact_maps_embed',
        'social_instagram','social_youtube','social_facebook',
        'calendly_url','lead_magnet_title','lead_magnet_pdf',
        'newsletter_active','seo_title','seo_desc',
        'callmebot_phone','callmebot_apikey',
        'site_tagline','hero_badge_text','hero_eyebrow','hero_trust_count','hero_trust_text',
        'about_role_label','about_badge_label',
        'why_1_title','why_1_desc','why_2_title','why_2_desc',
        'why_3_title','why_3_desc','why_4_title','why_4_desc',
        'cta_eyebrow','cta_heading','cta_subtext',
        'services_lead','services_billing_note',
        'trust_1','trust_2','trust_3','trust_4',
        'services_cta_heading','services_cta_text',
        'contact_eyebrow','contact_heading','contact_lead',
        'contact_info_sub','contact_form_sub',
        'footer_cta_heading','footer_cta_sub',
        # section labels / eyebrows / UI text
        'hero_see_results_btn','view_all_programs_btn','view_all_transforms_btn',
        'whatsapp_btn_text','whatsapp_default_message',
        'feature_1','feature_2','feature_3','feature_4',
        'feature_5','feature_6','feature_7','feature_8',
        'services_eyebrow','services_heading',
        'transformations_eyebrow','transformations_heading','transformations_subtext',
        'testimonials_eyebrow','testimonials_heading',
        'about_eyebrow','certs_eyebrow','certs_heading',
        'gallery_eyebrow','gallery_heading','view_gallery_btn',
        'stat_years_label','stat_clients_label','stat_transforms_label',
        'services_page_eyebrow','services_page_heading',
        'price_suffix','faq_eyebrow','faq_heading','services_empty_text',
        'contact_info_heading','contact_form_heading','contact_submit_text',
        'calendly_btn_text','contact_goal_placeholder',
        'contact_goal_1','contact_goal_2','contact_goal_3','contact_goal_4',
        'contact_goal_5','contact_goal_6','contact_goal_7',
        'blog_eyebrow','blog_heading','blog_lead',
        'blog_featured_label','blog_read_article_text','blog_read_more_text','blog_empty_text',
        'community_eyebrow','community_heading','community_subtext',
        'community_members_label','community_posts_label',
        'community_compose_placeholder','community_login_nudge','community_empty_feed',
        'newsletter_heading','newsletter_btn_text','newsletter_trust_text',
        'footer_links_heading','footer_contact_heading','footer_made_text',
    }
    update = {k: s(str(v), 2000) if isinstance(v, str) else v for k, v in d.items() if k in allowed}
    if not update:
        return jsonify({'error': 'Nothing to update'}), 400
    config_col.update_one({'_id': 'main'}, {'$set': update}, upsert=True)
    return jsonify({'status': 'updated'})

# ── ADMIN API — SERVICES ──────────────────────────────────────────────────────
@app.route('/api/admin/services', methods=['GET'])
@login_required
def admin_get_services():
    if services_col is None:
        return jsonify([]), 500
    items = list(services_col.find({}).sort('order', 1))
    for i in items: i['_id'] = str(i['_id'])
    return jsonify(items)

@app.route('/api/admin/services', methods=['POST'])
@login_required
def admin_add_service():
    if services_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d = request.json or {}
    title = s(d.get('title', ''), 200)
    if not title:
        return jsonify({'error': 'title required'}), 400
    top   = services_col.find_one(sort=[('order', -1)])
    order = (top['order'] + 1) if top else 0
    result = services_col.insert_one({
        'title':    title,
        'subtitle': s(d.get('subtitle', ''), 300),
        'price':    s(d.get('price', ''), 100),
        'features': [s(f, 200) for f in d.get('features', []) if f][:20],
        'badge':    s(d.get('badge', ''), 50),
        'cta':      s(d.get('cta', 'Get Started'), 100),
        'order':    order,
    })
    return jsonify({'status': 'added', '_id': str(result.inserted_id)})

@app.route('/api/admin/services/<sid>', methods=['PUT'])
@login_required
def admin_update_service(sid):
    if services_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(sid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    d = request.json or {}
    services_col.update_one({'_id': oid}, {'$set': {
        'title':    s(d.get('title', ''), 200),
        'subtitle': s(d.get('subtitle', ''), 300),
        'price':    s(d.get('price', ''), 100),
        'features': [s(f, 200) for f in d.get('features', []) if f][:20],
        'badge':    s(d.get('badge', ''), 50),
        'cta':      s(d.get('cta', 'Get Started'), 100),
    }})
    return jsonify({'status': 'updated'})

@app.route('/api/admin/services/<sid>', methods=['DELETE'])
@login_required
def admin_delete_service(sid):
    if services_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(sid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    services_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

# ── ADMIN API — TESTIMONIALS ──────────────────────────────────────────────────
@app.route('/api/admin/testimonials', methods=['GET'])
@login_required
def admin_get_testimonials():
    if testimonials_col is None:
        return jsonify([]), 500
    items = list(testimonials_col.find({}).sort('order', 1))
    for i in items: i['_id'] = str(i['_id'])
    return jsonify(items)

@app.route('/api/admin/testimonials', methods=['POST'])
@login_required
def admin_add_testimonial():
    if testimonials_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d = request.json or {}
    name = s(d.get('name', ''), 100)
    text = s(d.get('text', ''), 1000)
    if not name or not text:
        return jsonify({'error': 'name and text required'}), 400
    top   = testimonials_col.find_one(sort=[('order', -1)])
    order = (top['order'] + 1) if top else 0
    result = testimonials_col.insert_one({
        'name':   name,
        'text':   text,
        'rating': max(1, min(5, int(d.get('rating', 5)))),
        'goal':   s(d.get('goal', ''), 100),
        'photo':  s(d.get('photo', ''), 500),
        'active': bool(d.get('active', True)),
        'order':  order,
    })
    return jsonify({'status': 'added', '_id': str(result.inserted_id)})

@app.route('/api/admin/testimonials/<tid>', methods=['PUT'])
@login_required
def admin_update_testimonial(tid):
    if testimonials_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(tid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    d = request.json or {}
    testimonials_col.update_one({'_id': oid}, {'$set': {
        'name':   s(d.get('name', ''), 100),
        'text':   s(d.get('text', ''), 1000),
        'rating': max(1, min(5, int(d.get('rating', 5)))),
        'goal':   s(d.get('goal', ''), 100),
        'photo':  s(d.get('photo', ''), 500),
        'active': bool(d.get('active', True)),
    }})
    return jsonify({'status': 'updated'})

@app.route('/api/admin/testimonials/<tid>', methods=['DELETE'])
@login_required
def admin_delete_testimonial(tid):
    if testimonials_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(tid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    testimonials_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

# ── ADMIN API — TRANSFORMATIONS ───────────────────────────────────────────────
@app.route('/api/admin/transformations', methods=['GET'])
@login_required
def admin_get_transforms():
    if transforms_col is None:
        return jsonify([]), 500
    items = list(transforms_col.find({}).sort('order', 1))
    for i in items: i['_id'] = str(i['_id'])
    return jsonify(items)

@app.route('/api/admin/transformations', methods=['POST'])
@login_required
def admin_add_transform():
    if transforms_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d = request.json or {}
    before = s(d.get('before_img', ''), 500)
    after  = s(d.get('after_img', ''), 500)
    if not before or not after:
        return jsonify({'error': 'before_img and after_img required'}), 400
    top   = transforms_col.find_one(sort=[('order', -1)])
    order = (top['order'] + 1) if top else 0
    result = transforms_col.insert_one({
        'before_img':  before,
        'after_img':   after,
        'client_name': s(d.get('client_name', ''), 100),
        'goal':        s(d.get('goal', ''), 100),
        'timeframe':   s(d.get('timeframe', ''), 100),
        'program':     s(d.get('program', ''), 200),
        'story':       s(d.get('story', ''), 1000),
        'order':       order,
    })
    return jsonify({'status': 'added', '_id': str(result.inserted_id)})

@app.route('/api/admin/transformations/<tid>', methods=['PUT'])
@login_required
def admin_update_transform(tid):
    if transforms_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(tid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    d = request.json or {}
    transforms_col.update_one({'_id': oid}, {'$set': {
        'before_img':  s(d.get('before_img', ''), 500),
        'after_img':   s(d.get('after_img', ''), 500),
        'client_name': s(d.get('client_name', ''), 100),
        'goal':        s(d.get('goal', ''), 100),
        'timeframe':   s(d.get('timeframe', ''), 100),
        'program':     s(d.get('program', ''), 200),
        'story':       s(d.get('story', ''), 1000),
    }})
    return jsonify({'status': 'updated'})

@app.route('/api/admin/transformations/<tid>', methods=['DELETE'])
@login_required
def admin_delete_transform(tid):
    if transforms_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(tid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    transforms_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

# ── ADMIN API — BLOG ──────────────────────────────────────────────────────────
@app.route('/api/admin/blogs', methods=['GET'])
@login_required
def admin_get_blogs():
    if blogs_col is None:
        return jsonify([]), 500
    items = list(blogs_col.find({}).sort('date', -1))
    for i in items:
        i['_id']  = str(i['_id'])
        i['date'] = i['date'].strftime('%d %b %Y') if i.get('date') else ''
    return jsonify(items)

@app.route('/api/admin/blogs', methods=['POST'])
@login_required
def admin_add_blog():
    if blogs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d     = request.json or {}
    title = s(d.get('title', ''), 200)
    body  = s(d.get('body', ''), 10000)
    if not title or not body:
        return jsonify({'error': 'title and body required'}), 400
    result = blogs_col.insert_one({
        'title':     title,
        'excerpt':   s(d.get('excerpt', ''), 400),
        'body':      body,
        'thumb':     s(d.get('thumb', ''), 500),
        'tags':      [s(t, 50) for t in d.get('tags', []) if t][:10],
        'category':  s(d.get('category', ''), 100),
        'published': bool(d.get('published', False)),
        'date':      datetime.now(timezone.utc),
    })
    return jsonify({'status': 'added', '_id': str(result.inserted_id)})

@app.route('/api/admin/blogs/<bid>', methods=['PUT'])
@login_required
def admin_update_blog(bid):
    if blogs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(bid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    d = request.json or {}
    blogs_col.update_one({'_id': oid}, {'$set': {
        'title':     s(d.get('title', ''), 200),
        'excerpt':   s(d.get('excerpt', ''), 400),
        'body':      s(d.get('body', ''), 10000),
        'thumb':     s(d.get('thumb', ''), 500),
        'tags':      [s(t, 50) for t in d.get('tags', []) if t][:10],
        'category':  s(d.get('category', ''), 100),
        'published': bool(d.get('published', False)),
    }})
    return jsonify({'status': 'updated'})

@app.route('/api/admin/blogs/<bid>', methods=['DELETE'])
@login_required
def admin_delete_blog(bid):
    if blogs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(bid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    blogs_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

# ── ADMIN API — FAQs ──────────────────────────────────────────────────────────
@app.route('/api/admin/faqs', methods=['GET'])
@login_required
def admin_get_faqs():
    if faqs_col is None:
        return jsonify([]), 500
    items = list(faqs_col.find({}).sort('order', 1))
    for i in items: i['_id'] = str(i['_id'])
    return jsonify(items)

@app.route('/api/admin/faqs', methods=['POST'])
@login_required
def admin_add_faq():
    if faqs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d = request.json or {}
    q = s(d.get('question', ''), 300)
    a = s(d.get('answer', ''), 1000)
    if not q or not a:
        return jsonify({'error': 'question and answer required'}), 400
    top   = faqs_col.find_one(sort=[('order', -1)])
    order = (top['order'] + 1) if top else 0
    result = faqs_col.insert_one({
        'question': q, 'answer': a,
        'section':  s(d.get('section', 'general'), 50),
        'order':    order,
    })
    return jsonify({'status': 'added', '_id': str(result.inserted_id)})

@app.route('/api/admin/faqs/<fid>', methods=['PUT'])
@login_required
def admin_update_faq(fid):
    if faqs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(fid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    d = request.json or {}
    faqs_col.update_one({'_id': oid}, {'$set': {
        'question': s(d.get('question', ''), 300),
        'answer':   s(d.get('answer', ''), 1000),
        'section':  s(d.get('section', 'general'), 50),
    }})
    return jsonify({'status': 'updated'})

@app.route('/api/admin/faqs/<fid>', methods=['DELETE'])
@login_required
def admin_delete_faq(fid):
    if faqs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(fid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    faqs_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

# ── ADMIN API — CERTIFICATIONS ────────────────────────────────────────────────
@app.route('/api/admin/certs', methods=['GET'])
@login_required
def admin_get_certs():
    if certs_col is None:
        return jsonify([]), 500
    items = list(certs_col.find({}).sort('order', 1))
    for i in items: i['_id'] = str(i['_id'])
    return jsonify(items)

@app.route('/api/admin/certs', methods=['POST'])
@login_required
def admin_add_cert():
    if certs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d    = request.json or {}
    name = s(d.get('name', ''), 200)
    if not name:
        return jsonify({'error': 'name required'}), 400
    top   = certs_col.find_one(sort=[('order', -1)])
    order = (top['order'] + 1) if top else 0
    result = certs_col.insert_one({
        'name':  name,
        'org':   s(d.get('org', ''), 200),
        'year':  s(d.get('year', ''), 10),
        'badge': s(d.get('badge', ''), 500),
        'order': order,
    })
    return jsonify({'status': 'added', '_id': str(result.inserted_id)})

@app.route('/api/admin/certs/<cid>', methods=['PUT'])
@login_required
def admin_update_cert(cid):
    if certs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(cid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    d = request.json or {}
    certs_col.update_one({'_id': oid}, {'$set': {
        'name':  s(d.get('name', ''), 200),
        'org':   s(d.get('org', ''), 200),
        'year':  s(d.get('year', ''), 10),
        'badge': s(d.get('badge', ''), 500),
    }})
    return jsonify({'status': 'updated'})

@app.route('/api/admin/certs/<cid>', methods=['DELETE'])
@login_required
def admin_delete_cert(cid):
    if certs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(cid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    certs_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

# ── ADMIN API — GALLERY ───────────────────────────────────────────────────────
@app.route('/api/admin/gallery', methods=['GET'])
@login_required
def admin_get_gallery():
    if gallery_col is None:
        return jsonify([]), 500
    items = list(gallery_col.find({}).sort('order', 1))
    for i in items: i['_id'] = str(i['_id'])
    return jsonify(items)

@app.route('/api/admin/gallery', methods=['POST'])
@login_required
def admin_add_gallery():
    if gallery_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d          = request.json or {}
    media_type = s(d.get('media_type', 'image'), 10)
    if media_type == 'video':
        video_url = s(d.get('video_url', ''), 500)
        if not video_url:
            return jsonify({'error': 'video_url required'}), 400
        url = ''
    else:
        url = s(d.get('url', ''), 500)
        if not url:
            return jsonify({'error': 'url required'}), 400
        video_url = ''
    top   = gallery_col.find_one(sort=[('order', -1)])
    order = (top['order'] + 1) if top else 0
    result = gallery_col.insert_one({
        'url':        url,
        'video_url':  video_url,
        'media_type': media_type,
        'caption':    s(d.get('caption', ''), 200),
        'type':       s(d.get('type', 'general'), 50),
        'order':      order,
    })
    return jsonify({'status': 'added', '_id': str(result.inserted_id)})

@app.route('/api/admin/gallery/<gid>', methods=['PUT'])
@login_required
def admin_update_gallery(gid):
    if gallery_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(gid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    d = request.json or {}
    gallery_col.update_one({'_id': oid}, {'$set': {
        'caption':   s(d.get('caption', ''), 200),
        'type':      s(d.get('type', 'general'), 50),
        'video_url': s(d.get('video_url', ''), 500),
    }})
    return jsonify({'status': 'updated'})

@app.route('/api/admin/gallery/<gid>', methods=['DELETE'])
@login_required
def admin_delete_gallery(gid):
    if gallery_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(gid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    gallery_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

# ── ADMIN API — LEADS & VISITS ────────────────────────────────────────────────
@app.route('/api/admin/leads')
@login_required
def admin_get_leads():
    if leads_col is None:
        return jsonify([]), 500
    items = list(leads_col.find({}).sort('date', -1))
    for i in items:
        i['_id']  = str(i['_id'])
        i['date'] = to_ist(i.get('date'))
        if i.get('type') == 'contact':
            i['stage'] = i.get('stage') if i.get('stage') in LEAD_STAGES else 'new'
    return jsonify(items)

@app.route('/api/admin/leads/<lid>/stage', methods=['POST'])
@login_required
def admin_set_lead_stage(lid):
    if leads_col is None:
        return jsonify({}), 500
    oid = safe_oid(lid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    stage = s((request.json or {}).get('stage', ''), 30)
    if stage not in LEAD_STAGES:
        return jsonify({'error': 'Invalid stage'}), 400
    leads_col.update_one({'_id': oid}, {'$set': {'stage': stage, 'read': True}})
    return jsonify({'status': 'ok', 'stage': stage})

@app.route('/api/admin/leads/<lid>/read', methods=['POST'])
@login_required
def admin_mark_lead_read(lid):
    if leads_col is None:
        return jsonify({}), 500
    oid = safe_oid(lid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    leads_col.update_one({'_id': oid}, {'$set': {'read': True}})
    return jsonify({'status': 'ok'})

@app.route('/api/admin/leads/<lid>', methods=['DELETE'])
@login_required
def admin_delete_lead(lid):
    if leads_col is None:
        return jsonify({}), 500
    oid = safe_oid(lid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    leads_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

@app.route('/api/admin/visits/stats')
@login_required
def admin_visit_stats():
    if visits_col is None:
        return jsonify({}), 500
    today = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    return jsonify({
        'total':      visits_col.count_documents({}),
        'today':      visits_col.count_documents({'ts': {'$gte': today}}),
        'week':       visits_col.count_documents({'ts': {'$gte': today - timedelta(days=7)}}),
        'unique_ips': len(visits_col.distinct('ip')),
        'clients':    users_col.count_documents({'role': 'client'}) if users_col is not None else 0,
        'checkins_pending': checkins_col.count_documents({'reviewed': False}) if checkins_col is not None else 0,
    })

# ── CLIENT API — STATS ───────────────────────────────────────────────────────
@app.route('/api/client/stats')
@client_login_required
def client_stats():
    cid = session['client_id']
    checkin_count  = checkins_col.count_documents({'client_id': cid}) if checkins_col is not None else 0
    latest = measurements_col.find_one({'client_id': cid, 'weight': {'$exists': True}}, sort=[('date', -1)]) if measurements_col is not None else None
    latest_weight  = latest['weight'] if latest else None
    pending_feedback = checkins_col.count_documents({'client_id': cid, 'reviewed': True, 'feedback': {'$ne': ''}, 'feedback_seen': {'$ne': True}}) if checkins_col is not None else 0
    adherence = _compute_adherence(cid)
    return jsonify({
        'checkins':        checkin_count,
        'latest_weight':   latest_weight,
        'new_feedback':    pending_feedback,
        **adherence,
    })

# ── CLIENT API — CHECK-INS ───────────────────────────────────────────────────
@app.route('/api/client/checkins', methods=['GET'])
@client_login_required
def client_get_checkins():
    if checkins_col is None:
        return jsonify([]), 500
    items = list(checkins_col.find({'client_id': session['client_id']}).sort('date', -1))
    for i in items:
        i['_id']  = str(i['_id'])
        i['date'] = (i['date'].replace(tzinfo=timezone.utc) + _IST).strftime('%d %b %Y') if i.get('date') else ''
    # mark all reviewed feedback as seen
    checkins_col.update_many(
        {'client_id': session['client_id'], 'reviewed': True, 'feedback': {'$ne': ''}, 'feedback_seen': {'$ne': True}},
        {'$set': {'feedback_seen': True}}
    )
    return jsonify(items)

@app.route('/api/client/checkins', methods=['POST'])
@client_login_required
@limiter.limit('5 per day')
def client_submit_checkin():
    if checkins_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d = request.json or {}
    weight = d.get('weight', '')
    notes  = s(d.get('notes', ''), 1000)
    try:
        energy    = max(1, min(10, int(d.get('energy', 5))))
        sleep     = max(1, min(10, int(d.get('sleep', 5))))
        adherence = max(1, min(10, int(d.get('adherence', 5))))
    except (ValueError, TypeError):
        return jsonify({'error': 'Invalid rating values'}), 400
    result = checkins_col.insert_one({
        'client_id':   session['client_id'],
        'client_name': session.get('client_name', ''),
        'weight':      s(str(weight), 20),
        'energy':      energy,
        'sleep':       sleep,
        'adherence':   adherence,
        'notes':       notes,
        'feedback':    '',
        'reviewed':    False,
        'date':        datetime.now(timezone.utc),
    })
    _push_notify('admin', '📋 New Check-In',
                 f"{session.get('client_name', 'A client')} submitted a check-in",
                 '/admin', 'checkin')
    return jsonify({'status': 'submitted', '_id': str(result.inserted_id)})

# ── ADMIN API — CHECK-INS ─────────────────────────────────────────────────────
@app.route('/api/admin/checkins', methods=['GET'])
@login_required
def admin_get_checkins():
    if checkins_col is None:
        return jsonify([]), 500
    items = list(checkins_col.find({}).sort('date', -1))
    for i in items:
        i['_id']  = str(i['_id'])
        i['date'] = to_ist(i.get('date'))
    return jsonify(items)

@app.route('/api/admin/checkins/<cid>/feedback', methods=['POST'])
@login_required
def admin_checkin_feedback(cid):
    if checkins_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(cid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    feedback = s((request.json or {}).get('feedback', ''), 1000)
    checkins_col.update_one({'_id': oid}, {'$set': {'feedback': feedback, 'reviewed': True}})
    checkin_doc = checkins_col.find_one({'_id': oid}) if checkins_col is not None else None
    if checkin_doc and feedback:
        _push_notify(checkin_doc.get('client_id', ''), '\U0001f4ac Trainer Feedback', feedback[:80], '/client/dashboard', 'feedback')
    return jsonify({'status': 'ok'})

@app.route('/api/admin/checkins/<cid>', methods=['DELETE'])
@login_required
def admin_delete_checkin(cid):
    if checkins_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(cid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    checkins_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

# ── CLIENT API — MESSAGES ───────────────────────────────────────────────────
@app.route('/api/client/messages', methods=['GET'])
@client_login_required
def client_get_messages():
    if messages_col is None:
        return jsonify([]), 500
    cid = session['client_id']
    # mark all trainer messages as read by client
    messages_col.update_many(
        {'client_id': cid, 'sender': 'trainer', 'read_by_client': False},
        {'$set': {'read_by_client': True}}
    )
    items = list(messages_col.find({'client_id': cid}).sort('date', 1))
    for i in items:
        i['_id']  = str(i['_id'])
        i['date'] = to_ist(i.get('date'))
    return jsonify(items)

@app.route('/api/client/messages/unread_count')
@client_login_required
def client_unread_message_count():
    if messages_col is None:
        return jsonify({'count': 0})
    count = messages_col.count_documents({
        'client_id': session['client_id'],
        'sender': 'trainer',
        'read_by_client': False,
    })
    return jsonify({'count': count})

@app.route('/api/client/messages', methods=['POST'])
@client_login_required
@limiter.limit('30 per hour')
def client_send_message():
    if messages_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    image_url = None
    if request.content_type and 'multipart' in request.content_type:
        text = s((request.form.get('text') or ''), 2000)
        file = request.files.get('file')
        if file:
            image_url, err = _handle_upload(file)
            if err:
                return jsonify({'error': err}), 400
    else:
        text = s((request.json or {}).get('text', ''), 2000)
    if not text and not image_url:
        return jsonify({'error': 'Message cannot be empty'}), 400
    result = messages_col.insert_one({
        'client_id':       session['client_id'],
        'client_name':     session.get('client_name', ''),
        'sender':          'client',
        'text':            text,
        'image_url':       image_url,
        'date':            datetime.now(timezone.utc),
        'read_by_trainer': False,
        'read_by_client':  True,
    })
    if text:
        _push_notify('admin', '💬 New Message',
                     f"{session.get('client_name', 'A client')}: {text[:80]}",
                     '/admin', 'message')
    return jsonify({'status': 'sent', '_id': str(result.inserted_id)})

# ── ADMIN API — MESSAGES ───────────────────────────────────────────────────
@app.route('/api/admin/messages')
@login_required
def admin_get_message_threads():
    if messages_col is None:
        return jsonify([]), 500
    # get latest message per client
    pipeline = [
        {'$sort': {'date': -1}},
        {'$group': {
            '_id': '$client_id',
            'client_name':  {'$first': '$client_name'},
            'last_message': {'$first': '$text'},
            'last_date':    {'$first': '$date'},
            'unread':       {'$sum': {'$cond': [{'$eq': ['$read_by_trainer', False]}, 1, 0]}},
        }},
        {'$sort': {'last_date': -1}}
    ]
    threads = list(messages_col.aggregate(pipeline))
    for t in threads:
        t['last_date'] = to_ist(t.get('last_date'))
    return jsonify(threads)

@app.route('/api/admin/messages/<client_id>')
@login_required
def admin_get_thread(client_id):
    if messages_col is None:
        return jsonify([]), 500
    messages_col.update_many(
        {'client_id': client_id, 'read_by_trainer': False},
        {'$set': {'read_by_trainer': True}}
    )
    # mark trainer messages as read by client when client opens their thread
    # (admin opening thread = trainer side, not client side � no change needed here)
    items = list(messages_col.find({'client_id': client_id}).sort('date', 1))
    for i in items:
        i['_id']  = str(i['_id'])
        i['date'] = to_ist(i.get('date'))
    return jsonify(items)

@app.route('/api/admin/messages/<client_id>', methods=['POST'])
@login_required
def admin_reply_message(client_id):
    if messages_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    image_url = None
    if request.content_type and 'multipart' in request.content_type:
        text = s((request.form.get('text') or ''), 2000)
        file = request.files.get('file')
        if file:
            image_url, err = _handle_upload(file)
            if err:
                return jsonify({'error': err}), 400
    else:
        text = s((request.json or {}).get('text', ''), 2000)
    if not text and not image_url:
        return jsonify({'error': 'Message cannot be empty'}), 400
    client = users_col.find_one({'_id': safe_oid(client_id)}) if users_col is not None else None
    result = messages_col.insert_one({
        'client_id':      client_id,
        'client_name':    client['name'] if client else '',
        'sender':         'trainer',
        'text':           text,
        'image_url':      image_url,
        'date':           datetime.now(timezone.utc),
        'read_by_trainer': True,
        'read_by_client':  False,
    })
    if text:
        _push_notify(client_id, '\U0001f4ac New Message', text[:80], '/client/dashboard', 'message')
    return jsonify({'status': 'sent', '_id': str(result.inserted_id)})

@app.route('/api/client/messages/<mid>', methods=['DELETE'])
@client_login_required
def client_delete_message(mid):
    if messages_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(mid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    messages_col.delete_one({'_id': oid, 'client_id': session['client_id'], 'sender': 'client'})
    return jsonify({'status': 'deleted'})

@app.route('/api/admin/messages/msg/<mid>', methods=['DELETE'])
@login_required
def admin_delete_message(mid):
    if messages_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(mid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    messages_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

# ── CLIENT API — PROGRESS TRACKING ─────────────────────────────────────────
@app.route('/api/client/progress', methods=['GET'])
@client_login_required
def client_get_progress():
    if measurements_col is None:
        return jsonify([]), 500
    items = list(measurements_col.find({'client_id': session['client_id']}).sort('date', -1).limit(60))
    for i in items:
        i['_id']  = str(i['_id'])
        i['date'] = (i['date'].replace(tzinfo=timezone.utc) + _IST).strftime('%d %b %Y') if i.get('date') else ''
    return jsonify(items)

@app.route('/api/client/progress', methods=['POST'])
@client_login_required
def client_log_progress():
    if measurements_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d = request.json or {}
    entry = {
        'client_id':   session['client_id'],
        'client_name': session.get('client_name', ''),
        'date':        datetime.now(timezone.utc),
        'notes':       s(d.get('notes', ''), 500),
    }
    for field in ['weight', 'chest', 'waist', 'hips', 'arms', 'thighs', 'body_fat']:
        val = d.get(field, '')
        if val != '' and val is not None:
            try:
                entry[field] = round(float(val), 1)
            except (ValueError, TypeError):
                pass
    if len(entry) <= 4:
        return jsonify({'error': 'At least one measurement required'}), 400
    result = measurements_col.insert_one(entry)
    _push_notify('admin', '📏 New Measurements',
                 f"{session.get('client_name', 'A client')} logged body measurements",
                 '/admin', 'progress')
    return jsonify({'status': 'logged', '_id': str(result.inserted_id)})

@app.route('/api/client/progress/<pid>', methods=['DELETE'])
@client_login_required
def client_delete_progress(pid):
    if measurements_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(pid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    measurements_col.delete_one({'_id': oid, 'client_id': session['client_id']})
    return jsonify({'status': 'deleted'})

# ── ADMIN API — EXERCISES ────────────────────────────────────────────────────
@app.route('/api/admin/exercises', methods=['GET'])
@login_required
def admin_get_exercises():
    if exercises_col is None:
        return jsonify([]), 500
    items = list(exercises_col.find({}).sort('name', 1))
    for i in items: i['_id'] = str(i['_id'])
    return jsonify(items)

@app.route('/api/admin/exercises', methods=['POST'])
@login_required
def admin_add_exercise():
    if exercises_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d    = request.json or {}
    name = s(d.get('name', ''), 200)
    if not name:
        return jsonify({'error': 'name required'}), 400
    result = exercises_col.insert_one({
        'name':        name,
        'muscle':      s(d.get('muscle', ''), 100),
        'equipment':   s(d.get('equipment', ''), 100),
        'description': s(d.get('description', ''), 1000),
        'video_url':   s(d.get('video_url', ''), 500),
        'difficulty':  s(d.get('difficulty', 'intermediate'), 50),
    })
    return jsonify({'status': 'added', '_id': str(result.inserted_id)})

@app.route('/api/admin/exercises/<eid>', methods=['PUT'])
@login_required
def admin_update_exercise(eid):
    if exercises_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(eid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    d = request.json or {}
    exercises_col.update_one({'_id': oid}, {'$set': {
        'name':        s(d.get('name', ''), 200),
        'muscle':      s(d.get('muscle', ''), 100),
        'equipment':   s(d.get('equipment', ''), 100),
        'description': s(d.get('description', ''), 1000),
        'video_url':   s(d.get('video_url', ''), 500),
        'difficulty':  s(d.get('difficulty', 'intermediate'), 50),
    }})
    return jsonify({'status': 'updated'})

@app.route('/api/admin/exercises/<eid>', methods=['DELETE'])
@login_required
def admin_delete_exercise(eid):
    if exercises_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(eid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    exercises_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

# ── ADMIN API — WORKOUT PROGRAMS ──────────────────────────────────────────────
@app.route('/api/admin/programs', methods=['GET'])
@login_required
def admin_get_programs():
    if programs_col is None:
        return jsonify([]), 500
    items = list(programs_col.find({}).sort('created', -1))
    for i in items:
        i['_id']     = str(i['_id'])
        i['created'] = i['created'].strftime('%d %b %Y') if i.get('created') else ''
    return jsonify(items)

@app.route('/api/admin/programs', methods=['POST'])
@login_required
def admin_add_program():
    if programs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d    = request.json or {}
    name = s(d.get('name', ''), 200)
    if not name:
        return jsonify({'error': 'name required'}), 400
    # days: list of {day_label, exercises: [{exercise_id, sets, reps, weight, rest, notes}]}
    days = []
    for day in d.get('days', []):
        exs = []
        for ex in day.get('exercises', []):
            exs.append({
                'exercise_id':   s(str(ex.get('exercise_id', '')), 50),
                'exercise_name': s(ex.get('exercise_name', ''), 200),
                'sets':  s(str(ex.get('sets', '')), 20),
                'reps':  s(str(ex.get('reps', '')), 20),
                'weight': s(str(ex.get('weight', '')), 20),
                'rest':  s(str(ex.get('rest', '')), 20),
                'notes': s(ex.get('notes', ''), 300),
            })
        days.append({'day_label': s(day.get('day_label', ''), 100), 'exercises': exs})
    result = programs_col.insert_one({
        'name':        name,
        'description': s(d.get('description', ''), 500),
        'days':        days,
        'created':     datetime.now(timezone.utc),
    })
    return jsonify({'status': 'added', '_id': str(result.inserted_id)})

@app.route('/api/admin/programs/<pid>', methods=['PUT'])
@login_required
def admin_update_program(pid):
    if programs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(pid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    d    = request.json or {}
    name = s(d.get('name', ''), 200)
    if not name:
        return jsonify({'error': 'name required'}), 400
    days = []
    for day in d.get('days', []):
        exs = []
        for ex in day.get('exercises', []):
            exs.append({
                'exercise_id':   s(str(ex.get('exercise_id', '')), 50),
                'exercise_name': s(ex.get('exercise_name', ''), 200),
                'sets':  s(str(ex.get('sets', '')), 20),
                'reps':  s(str(ex.get('reps', '')), 20),
                'weight': s(str(ex.get('weight', '')), 20),
                'rest':  s(str(ex.get('rest', '')), 20),
                'notes': s(ex.get('notes', ''), 300),
            })
        days.append({'day_label': s(day.get('day_label', ''), 100), 'exercises': exs})
    programs_col.update_one({'_id': oid}, {'$set': {
        'name': name,
        'description': s(d.get('description', ''), 500),
        'days': days,
    }})
    return jsonify({'status': 'updated'})

@app.route('/api/admin/programs/<pid>', methods=['DELETE'])
@login_required
def admin_delete_program(pid):
    if programs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(pid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    programs_col.delete_one({'_id': oid})
    if users_col is not None:
        users_col.update_many(
            {'assigned_program_id': str(oid)},
            {'$unset': {'assigned_program_id': '', 'assigned_program_name': ''}}
        )
    return jsonify({'status': 'deleted'})

@app.route('/api/admin/programs/<pid>/assign', methods=['POST'])
@login_required
def admin_assign_program(pid):
    if users_col is None or programs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    client_id = s((request.json or {}).get('client_id', ''), 50)
    if not client_id:
        return jsonify({'error': 'client_id required'}), 400
    oid = safe_oid(pid)
    if not oid:
        return jsonify({'error': 'Invalid program id'}), 400
    program = programs_col.find_one({'_id': oid})
    if not program:
        return jsonify({'error': 'Program not found'}), 404
    users_col.update_one(
        {'_id': safe_oid(client_id)},
        {'$set': {'assigned_program_id': str(oid), 'assigned_program_name': program['name']}}
    )
    _push_notify(client_id, '\U0001f4aa New Workout Program', f'Your trainer assigned: {program["name"]}', '/client/dashboard', 'program')
    return jsonify({'status': 'assigned'})

# ── CLIENT API — WORKOUT PROGRAM ──────────────────────────────────────────────
@app.route('/api/client/program')
@client_login_required
def client_get_program():
    if users_col is None or programs_col is None:
        return jsonify({}), 500
    user = users_col.find_one({'_id': safe_oid(session['client_id'])})
    if not user or not user.get('assigned_program_id'):
        return jsonify({})
    oid = safe_oid(user['assigned_program_id'])
    program = programs_col.find_one({'_id': oid}) if oid else None
    if not program:
        return jsonify({})
    program['_id'] = str(program['_id'])
    program.pop('created', None)
    by_id, by_name = _exercise_video_index()
    for day in program.get('days') or []:
        for ex in day.get('exercises') or []:
            embed = by_id.get(ex.get('exercise_id', '')) or by_name.get((ex.get('exercise_name') or '').strip().lower(), '')
            if embed:
                ex['video_embed'] = embed
    return jsonify(program)

# ── ADMIN API — NUTRITION ────────────────────────────────────────────────────
@app.route('/api/admin/meal_plans', methods=['GET'])
@login_required
def admin_get_meal_plans():
    if db is None:
        return jsonify([]), 500
    items = list(db['meal_plans'].find({}).sort('created', -1))
    for i in items:
        i['_id']     = str(i['_id'])
        i['created'] = i['created'].strftime('%d %b %Y') if i.get('created') else ''
    return jsonify(items)

@app.route('/api/admin/meal_plans', methods=['POST'])
@login_required
def admin_add_meal_plan():
    if db is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d    = request.json or {}
    name = s(d.get('name', ''), 200)
    if not name:
        return jsonify({'error': 'name required'}), 400
    meals = []
    for meal in d.get('meals', []):
        items_list = []
        for item in meal.get('items', []):
            items_list.append({
                'name':     s(item.get('name', ''), 200),
                'amount':   s(item.get('amount', ''), 100),
                'calories': s(str(item.get('calories', '')), 20),
                'protein':  s(str(item.get('protein', '')), 20),
                'carbs':    s(str(item.get('carbs', '')), 20),
                'fats':     s(str(item.get('fats', '')), 20),
            })
        meals.append({'meal_label': s(meal.get('meal_label', ''), 100), 'items': items_list})
    macros = d.get('macros', {})
    result = db['meal_plans'].insert_one({
        'name':        name,
        'description': s(d.get('description', ''), 500),
        'meals':       meals,
        'macros': {
            'calories': s(str(macros.get('calories', '')), 20),
            'protein':  s(str(macros.get('protein', '')), 20),
            'carbs':    s(str(macros.get('carbs', '')), 20),
            'fats':     s(str(macros.get('fats', '')), 20),
        },
        'created': datetime.now(timezone.utc),
    })
    return jsonify({'status': 'added', '_id': str(result.inserted_id)})

@app.route('/api/admin/meal_plans/<pid>', methods=['PUT'])
@login_required
def admin_update_meal_plan(pid):
    if db is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(pid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    d    = request.json or {}
    name = s(d.get('name', ''), 200)
    if not name:
        return jsonify({'error': 'name required'}), 400
    meals = []
    for meal in d.get('meals', []):
        items_list = []
        for item in meal.get('items', []):
            items_list.append({
                'name':     s(item.get('name', ''), 200),
                'amount':   s(item.get('amount', ''), 100),
                'calories': s(str(item.get('calories', '')), 20),
                'protein':  s(str(item.get('protein', '')), 20),
                'carbs':    s(str(item.get('carbs', '')), 20),
                'fats':     s(str(item.get('fats', '')), 20),
            })
        meals.append({'meal_label': s(meal.get('meal_label', ''), 100), 'items': items_list})
    macros = d.get('macros', {})
    db['meal_plans'].update_one({'_id': oid}, {'$set': {
        'name':        name,
        'description': s(d.get('description', ''), 500),
        'meals':       meals,
        'macros': {
            'calories': s(str(macros.get('calories', '')), 20),
            'protein':  s(str(macros.get('protein', '')), 20),
            'carbs':    s(str(macros.get('carbs', '')), 20),
            'fats':     s(str(macros.get('fats', '')), 20),
        },
    }})
    return jsonify({'status': 'updated'})

@app.route('/api/admin/meal_plans/<pid>', methods=['DELETE'])
@login_required
def admin_delete_meal_plan(pid):
    if db is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(pid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    db['meal_plans'].delete_one({'_id': oid})
    if users_col is not None:
        users_col.update_many(
            {'assigned_meal_plan_id': str(oid)},
            {'$unset': {'assigned_meal_plan_id': '', 'assigned_meal_plan_name': ''}}
        )
    return jsonify({'status': 'deleted'})

@app.route('/api/admin/meal_plans/<pid>/assign', methods=['POST'])
@login_required
def admin_assign_meal_plan(pid):
    if users_col is None or db is None:
        return jsonify({'error': 'DB unavailable'}), 500
    client_id = s((request.json or {}).get('client_id', ''), 50)
    if not client_id:
        return jsonify({'error': 'client_id required'}), 400
    oid = safe_oid(pid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    plan = db['meal_plans'].find_one({'_id': oid})
    if not plan:
        return jsonify({'error': 'Plan not found'}), 404
    users_col.update_one(
        {'_id': safe_oid(client_id)},
        {'$set': {'assigned_meal_plan_id': str(oid), 'assigned_meal_plan_name': plan['name']}}
    )
    _push_notify(client_id, '\U0001f957 New Meal Plan', f'Your trainer assigned: {plan["name"]}', '/client/dashboard', 'meal')
    return jsonify({'status': 'assigned'})

# ── CLIENT API — NUTRITION ────────────────────────────────────────────────────
@app.route('/api/client/meal_plan')
@client_login_required
def client_get_meal_plan():
    if users_col is None or db is None:
        return jsonify({}), 500
    user = users_col.find_one({'_id': safe_oid(session['client_id'])})
    if not user or not user.get('assigned_meal_plan_id'):
        return jsonify({})
    oid  = safe_oid(user['assigned_meal_plan_id'])
    plan = db['meal_plans'].find_one({'_id': oid}) if oid else None
    if not plan:
        return jsonify({})
    plan['_id'] = str(plan['_id'])
    plan.pop('created', None)
    return jsonify(plan)

def _assigned_program(user):
    oid = safe_oid(user.get('assigned_program_id'))
    return programs_col.find_one({'_id': oid}) if oid and programs_col is not None else None

def _assigned_meal_plan(user):
    if db is None:
        return None
    oid = safe_oid(user.get('assigned_meal_plan_id'))
    return db['meal_plans'].find_one({'_id': oid}) if oid else None

@app.route('/api/lead_magnet_pdf')
def lead_magnet_pdf_redirect():
    cfg = get_config()
    pdf_url = cfg.get('lead_magnet_pdf', '').strip()
    if not pdf_url:
        return jsonify({'error': 'Not available'}), 404
    return redirect(pdf_url)

@app.route('/api/client/program/pdf')
@client_login_required
def client_program_pdf():
    user = users_col.find_one({'_id': safe_oid(session['client_id'])}) if users_col is not None else None
    program = _assigned_program(user) if user else None
    if not program:
        return jsonify({'error': 'No program assigned'}), 404
    client_name = (user or {}).get('name', 'Client')

    def draw(c):
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.colors import HexColor
        w, h = _pdf_header(c, program.get('name') or 'Workout Program', client_name)
        y = h - 100
        desc = program.get('description') or ''
        if desc:
            y = _pdf_wrap(c, desc, 36, y, w - 72, size=10, color='#555555')
            y -= 6
        for day in program.get('days') or []:
            if y < 90:
                c.showPage()
                y = h - 50
            c.setFillColor(HexColor('#e8ff00'))
            c.setFont('Helvetica-Bold', 12)
            c.drawString(36, y, (day.get('day_label') or 'Day')[:60])
            y -= 18
            for ex in day.get('exercises') or []:
                if y < 60:
                    c.showPage()
                    y = h - 50
                name = ex.get('exercise_name') or 'Exercise'
                bits = [b for b in [
                    f"{ex.get('sets')} sets" if ex.get('sets') else '',
                    f"{ex.get('reps')} reps" if ex.get('reps') else '',
                    f"{ex.get('weight')} kg" if ex.get('weight') else '',
                    f"rest {ex.get('rest')}" if ex.get('rest') else '',
                ] if b]
                line = name + (('  �  ' + ', '.join(bits)) if bits else '')
                y = _pdf_wrap(c, line, 48, y, w - 84, font='Helvetica-Bold', size=10, color='#111111')
                if ex.get('notes'):
                    y = _pdf_wrap(c, ex['notes'], 48, y, w - 84, size=9, color='#666666')
            y -= 8
        c.setFillColor(HexColor('#999999'))
        c.setFont('Helvetica', 8)
        c.drawString(36, 28, 'For gym use � Sahil Panwar')

    return _pdf_canvas((program.get('name') or 'workout') + '.pdf', draw)

@app.route('/api/client/meal_plan/pdf')
@client_login_required
def client_meal_plan_pdf():
    user = users_col.find_one({'_id': safe_oid(session['client_id'])}) if users_col is not None else None
    plan = _assigned_meal_plan(user) if user else None
    if not plan:
        return jsonify({'error': 'No meal plan assigned'}), 404
    client_name = (user or {}).get('name', 'Client')

    def draw(c):
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.colors import HexColor
        w, h = _pdf_header(c, plan.get('name') or 'Meal Plan', client_name)
        y = h - 100
        macros = plan.get('macros') or {}
        macro_line = '  �  '.join([b for b in [
            f"{macros.get('calories')} kcal" if macros.get('calories') else '',
            f"P {macros.get('protein')}g" if macros.get('protein') else '',
            f"C {macros.get('carbs')}g" if macros.get('carbs') else '',
            f"F {macros.get('fats')}g" if macros.get('fats') else '',
        ] if b])
        if macro_line:
            y = _pdf_wrap(c, macro_line, 36, y, w - 72, font='Helvetica-Bold', size=11, color='#333333')
            y -= 4
        if plan.get('description'):
            y = _pdf_wrap(c, plan['description'], 36, y, w - 72, size=10, color='#555555')
            y -= 6
        for meal in plan.get('meals') or []:
            if y < 90:
                c.showPage()
                y = h - 50
            c.setFillColor(HexColor('#e8ff00'))
            c.setFont('Helvetica-Bold', 12)
            c.drawString(36, y, (meal.get('meal_label') or 'Meal')[:60])
            y -= 16
            for item in meal.get('items') or []:
                if y < 60:
                    c.showPage()
                    y = h - 50
                name = item.get('name') or 'Food'
                if item.get('amount'):
                    name += f" ({item['amount']})"
                bits = [b for b in [
                    f"{item.get('calories')} kcal" if item.get('calories') else '',
                    f"P{item.get('protein')}g" if item.get('protein') else '',
                    f"C{item.get('carbs')}g" if item.get('carbs') else '',
                    f"F{item.get('fats')}g" if item.get('fats') else '',
                ] if b]
                line = name + (('  �  ' + ', '.join(bits)) if bits else '')
                y = _pdf_wrap(c, line, 48, y, w - 84, size=10, color='#111111')
            y -= 8
        c.setFillColor(HexColor('#999999'))
        c.setFont('Helvetica', 8)
        c.drawString(36, 28, 'For gym use � Sahil Panwar')

    return _pdf_canvas((plan.get('name') or 'meal-plan') + '.pdf', draw)

@app.route('/api/client/water', methods=['GET'])
@client_login_required
def client_get_water():
    if db is None:
        return jsonify({'glasses': 0}), 500
    today = _ist_today().strftime('%Y-%m-%d')
    rec   = db['water_log'].find_one({'client_id': session['client_id'], 'date': today})
    return jsonify({'glasses': rec['glasses'] if rec else 0})

@app.route('/api/client/water', methods=['POST'])
@client_login_required
def client_log_water():
    if db is None:
        return jsonify({'error': 'DB unavailable'}), 500
    try:
        glasses = max(0, min(20, int((request.json or {}).get('glasses', 0))))
    except (ValueError, TypeError):
        return jsonify({'error': 'Invalid value'}), 400
    today = _ist_today().strftime('%Y-%m-%d')
    db['water_log'].update_one(
        {'client_id': session['client_id'], 'date': today},
        {'$set': {'glasses': glasses, 'client_id': session['client_id'], 'date': today}},
        upsert=True
    )
    return jsonify({'status': 'ok', 'glasses': glasses})

# ── ADMIN API — CLIENT PROGRESS ───────────────────────────────────────────────
@app.route('/api/admin/clients')
@login_required
def admin_get_clients():
    if users_col is None:
        return jsonify([]), 500
    items = list(users_col.find({'role': 'client'}, {'password': 0}).sort('joined', -1))
    for i in items:
        i['_id']    = str(i['_id'])
        i['joined'] = i['joined'].strftime('%d %b %Y') if i.get('joined') else ''
    return jsonify(items)

@app.route('/api/admin/clients/<cid>/active', methods=['POST'])
@login_required
def admin_set_client_active(cid):
    if users_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(cid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    active = bool((request.json or {}).get('active', True))
    users_col.update_one({'_id': oid, 'role': 'client'}, {'$set': {'active': active}})
    return jsonify({'status': 'updated', 'active': active})

@app.route('/api/admin/clients/<cid>/gender', methods=['POST'])
@login_required
def admin_set_client_gender(cid):
    if users_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(cid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    gender = s((request.json or {}).get('gender', ''), 10)
    if gender not in ('male', 'female'):
        return jsonify({'error': 'Invalid gender'}), 400
    users_col.update_one({'_id': oid}, {'$set': {'gender': gender}})
    return jsonify({'status': 'updated'})

@app.route('/api/admin/clients/<cid>/reset-link', methods=['POST'])
@login_required
def admin_client_reset_link(cid):
    if users_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(cid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    user = users_col.find_one({'_id': oid, 'role': 'client'})
    if not user:
        return jsonify({'error': 'Client not found'}), 404
    token = _issue_reset_token(user)
    link = _reset_url(token)
    return jsonify({'url': link})

@app.route('/api/admin/clients/<cid>/password', methods=['POST'])
@login_required
def admin_set_client_password(cid):
    if users_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(cid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    password = (request.json or {}).get('password', '')
    if len(password) < 6:
        return jsonify({'error': 'Password must be at least 6 characters'}), 400
    users_col.update_one({'_id': oid, 'role': 'client'}, {'$set': {
        'password': generate_password_hash(password),
    }, '$unset': {
        'reset_token_hash': '',
        'reset_token_expires': '',
    }})
    return jsonify({'status': 'updated'})

@app.route('/api/admin/clients/<cid>/progress')
@login_required
def admin_client_progress(cid):
    if measurements_col is None:
        return jsonify([]), 500
    items = list(measurements_col.find({'client_id': cid}).sort('date', -1).limit(60))
    for i in items:
        i['_id']  = str(i['_id'])
        i['date'] = i['date'].strftime('%d %b %Y') if i.get('date') else ''
    return jsonify(items)

# ── CLIENT API — SESSION BOOKING ────────────────────────────────────────────
@app.route('/api/client/sessions', methods=['GET'])
@client_login_required
def client_get_sessions():
    if sessions_col is None:
        return jsonify([]), 500
    items = list(sessions_col.find({'client_id': session['client_id']}).sort('datetime', -1))
    for i in items:
        i['_id'] = str(i['_id'])
        i['datetime'] = to_ist(i.get('datetime'))
    return jsonify(items)

@app.route('/api/client/sessions', methods=['POST'])
@client_login_required
@limiter.limit('10 per day')
def client_book_session():
    if sessions_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d = request.json or {}
    date_str = s(d.get('date', ''), 20)
    time_str = s(d.get('time', ''), 10)
    stype    = s(d.get('session_type', 'In-Person'), 100)
    notes    = s(d.get('notes', ''), 500)
    if not date_str or not time_str:
        return jsonify({'error': 'Date and time required'}), 400
    try:
        dt = datetime.strptime(f'{date_str} {time_str}', '%Y-%m-%d %H:%M')
        # User inputs time in IST; convert to UTC for storage
        dt = dt.replace(tzinfo=timezone.utc) - _IST
    except ValueError:
        return jsonify({'error': 'Invalid date/time format'}), 400
    result = sessions_col.insert_one({
        'client_id':    session['client_id'],
        'client_name':  session.get('client_name', ''),
        'datetime':     dt,
        'session_type': stype,
        'notes':        notes,
        'status':       'pending',
        'created':      datetime.now(timezone.utc),
    })
    _push_notify('admin', '📅 New Session Request',
                 f"{session.get('client_name', 'A client')} booked {stype} on {to_ist(dt)}",
                 '/admin', 'session')
    return jsonify({'status': 'booked', '_id': str(result.inserted_id)})

@app.route('/api/client/sessions/<sid>', methods=['DELETE'])
@client_login_required
def client_cancel_session(sid):
    if sessions_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(sid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    sessions_col.delete_one({'_id': oid, 'client_id': session['client_id']})
    return jsonify({'status': 'cancelled'})

# ── ADMIN API — SESSIONS ──────────────────────────────────────────────────────
@app.route('/api/admin/sessions', methods=['POST'])
@login_required
def admin_create_session():
    if sessions_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d = request.json or {}
    date_str    = s(d.get('date', ''), 20)
    time_str    = s(d.get('time', ''), 10)
    stype       = s(d.get('session_type', 'In-Person'), 100)
    notes       = s(d.get('notes', ''), 500)
    client_name = s(d.get('client_name', 'Walk-in'), 200)
    client_id   = s(d.get('client_id', ''), 50) or None
    status      = s(d.get('status', 'confirmed'), 20)
    if status not in ('confirmed', 'pending', 'completed'):
        status = 'confirmed'
    if not date_str or not time_str:
        return jsonify({'error': 'Date and time required'}), 400
    try:
        dt = datetime.strptime(f'{date_str} {time_str}', '%Y-%m-%d %H:%M')
        dt = dt.replace(tzinfo=timezone.utc) - _IST  # input is IST, store as UTC
    except ValueError:
        return jsonify({'error': 'Invalid date/time format'}), 400
    result = sessions_col.insert_one({
        'client_id':     client_id,
        'client_name':   client_name,
        'datetime':      dt,
        'session_type':  stype,
        'notes':         notes,
        'status':        status,
        'created':       datetime.now(timezone.utc),
        'admin_created': True,
    })
    if client_id:
        dt_ist = to_ist(dt)
        _push_notify(client_id, '📅 Session Booked', f'{stype} on {dt_ist}', '/client/dashboard', 'session')
    return jsonify({'status': 'created', '_id': str(result.inserted_id)})

@app.route('/api/admin/sessions')
@login_required
def admin_get_sessions():
    if sessions_col is None:
        return jsonify([]), 500
    items = list(sessions_col.find({}).sort('created', -1))
    for i in items:
        i['_id']      = str(i['_id'])
        try:
            i['datetime'] = to_ist(i.get('datetime'))
        except Exception:
            i['datetime'] = str(i.get('datetime', ''))
    return jsonify(items)

@app.route('/api/admin/sessions/<sid>', methods=['POST'])
@login_required
def admin_update_session_status(sid):
    if sessions_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(sid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    status_val = s((request.json or {}).get('status', ''), 20)
    if status_val not in ('confirmed', 'cancelled', 'pending', 'completed'):
        return jsonify({'error': 'Invalid status'}), 400
    sessions_col.update_one({'_id': oid}, {'$set': {'status': status_val}})
    sess_doc = sessions_col.find_one({'_id': oid})
    if sess_doc and sess_doc.get('client_id'):
        dt_ist = to_ist(sess_doc.get('datetime'))
        _push_notify(str(sess_doc['client_id']), f'\U0001f4c5 Session {status_val.capitalize()}', f'{sess_doc.get("session_type", "Session")} on {dt_ist}', '/client/dashboard', 'session')
    return jsonify({'status': 'updated'})

@app.route('/api/admin/sessions/<sid>', methods=['DELETE'])
@login_required
def admin_delete_session(sid):
    if sessions_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(sid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    sessions_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

# ── ADMIN API — PAYMENTS / INVOICES ─────────────────────────────────────────
@app.route('/api/admin/invoices', methods=['GET'])
@login_required
def admin_get_invoices():
    if payments_col is None:
        return jsonify([]), 200
    docs = list(payments_col.find({}).sort('created', -1))
    for d in docs:
        d['_id'] = str(d['_id'])
    return jsonify(docs)

@app.route('/api/admin/invoices', methods=['POST'])
@login_required
def admin_create_invoice():
    if payments_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    b = request.json or {}
    client_id   = s(b.get('client_id', ''), 100)
    client_name = s(b.get('client_name', ''), 200)
    amount      = b.get('amount', 0)
    description = s(b.get('description', ''), 500)
    due_date    = s(b.get('due_date', ''), 20)
    if not client_id or not amount:
        return jsonify({'error': 'client_id and amount required'}), 400
    doc = {
        'client_id':   client_id,
        'client_name': client_name,
        'amount':      float(amount),
        'description': description,
        'due_date':    due_date,
        'status':      'unpaid',
        'created':     datetime.now(timezone.utc).strftime('%Y-%m-%d'),
    }
    result = payments_col.insert_one(doc)
    doc['_id'] = str(result.inserted_id)
    _push_notify(client_id, '\U0001f4cb New Invoice', f'New invoice raised', '/client/dashboard', 'invoice')

    return jsonify(doc), 201

@app.route('/api/admin/invoices/<iid>/mark_paid', methods=['POST'])
@login_required
def admin_mark_paid(iid):
    if payments_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(iid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    b = request.json or {}
    payments_col.update_one({'_id': oid}, {'$set': {
        'status':          'paid',
        'paid_date':       datetime.now(timezone.utc).strftime('%Y-%m-%d'),
        'payment_method':  s(b.get('method', 'UPI'), 50),
        'transaction_ref': s(b.get('ref', ''), 200),
    }})
    paid_inv = payments_col.find_one({'_id': oid})
    if paid_inv:
        _push_notify(paid_inv.get('client_id', ''), '\u2705 Payment Confirmed', 'Payment received. Thank you!', '/client/dashboard', 'payment')

    return jsonify({'status': 'updated'})

@app.route('/api/admin/invoices/<iid>', methods=['DELETE'])
@login_required
def admin_delete_invoice(iid):
    if payments_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(iid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    payments_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

# ── CLIENT API — SELF PROGRESS PHOTOS ────────────────────────────────────────
@app.route('/api/client/progress_photos', methods=['GET'])
@client_login_required
def client_get_progress_photos():
    if db is None:
        return jsonify([]), 500
    items = list(db['client_self_photos'].find({'client_id': session['client_id']}).sort('date', -1))
    for i in items:
        i['_id'] = str(i['_id'])
        i['date'] = to_ist(i.get('date'))
    return jsonify(items)

@app.route('/api/client/progress_photos', methods=['POST'])
@client_login_required
@limiter.limit('30 per hour')
def client_upload_progress_photo():
    if db is None:
        return jsonify({'error': 'DB unavailable'}), 500
    url, err = _handle_upload(request.files.get('file'))
    if err:
        return jsonify({'error': err}), 400
    caption = s((request.form.get('caption') or ''), 200)
    db['client_self_photos'].insert_one({
        'client_id': session['client_id'],
        'url': url,
        'caption': caption,
        'date': datetime.now(timezone.utc),
    })
    return jsonify({'status': 'uploaded', 'url': url})

@app.route('/api/client/progress_photos/<pid>', methods=['DELETE'])
@client_login_required
def client_delete_progress_photo(pid):
    if db is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(pid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    db['client_self_photos'].delete_one({'_id': oid, 'client_id': session['client_id']})
    return jsonify({'status': 'deleted'})

# ── CLIENT API — INVOICES ─────────────────────────────────────────────────────
@app.route('/api/client/invoices', methods=['GET'])
@client_login_required
def client_get_invoices():
    if payments_col is None:
        return jsonify([]), 200
    cid  = session.get('client_id')
    docs = list(payments_col.find({'client_id': cid}).sort('created', -1))
    for d in docs:
        d['_id'] = str(d['_id'])
    return jsonify(docs)

# ── RUN ───────────────────────────────────────────────────────────────────────

@app.route('/api/client/profile/avatar', methods=['POST'])
@client_login_required
@limiter.limit('10 per hour')
def client_upload_avatar():
    if users_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    url, err = _handle_upload(request.files.get('file'))
    if err:
        return jsonify({'error': err}), 400
    users_col.update_one({'_id': safe_oid(session['client_id'])}, {'$set': {'avatar_url': url}})
    return jsonify({'url': url})

@app.route('/api/client/profile', methods=['POST'])
@client_login_required
def client_update_profile():
    if users_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d = request.json or {}
    gender = s(d.get('gender', ''), 10)
    if gender not in ('male', 'female'):
        return jsonify({'error': 'Invalid gender'}), 400
    users_col.update_one({'_id': safe_oid(session['client_id'])}, {'$set': {'gender': gender}})
    return jsonify({'status': 'updated'})

# -- CLIENT API � FITNESS PROFILE ---------------------------------------------
@app.route('/api/client/fitness_profile', methods=['GET'])
@client_login_required
def client_get_fitness_profile():
    if users_col is None:
        return jsonify({}), 500
    doc = users_col.find_one({'_id': safe_oid(session['client_id'])}, {'fitness_profile': 1})
    return jsonify(doc.get('fitness_profile', {}) if doc else {})

@app.route('/api/client/fitness_profile', methods=['POST'])
@client_login_required
def client_save_fitness_profile():
    if users_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d = request.json or {}
    try:
        height = round(float(d.get('height', 0)), 1)
        age    = int(d.get('age', 0))
        weight = round(float(d.get('weight', 0)), 1)
    except (ValueError, TypeError):
        return jsonify({'error': 'Invalid numbers'}), 400
    activity = s(d.get('activity', 'moderate'), 20)
    if activity not in ('sedentary','light','moderate','active','very_active'):
        activity = 'moderate'
    goal = s(d.get('goal', 'maintain'), 20)
    if goal not in ('lose','gain','maintain'):
        goal = 'maintain'
    profile = {
        'height':          height,
        'age':             age,
        'weight':          weight,
        'activity':        activity,
        'goal':            goal,
        'target_weight':   round(float(d.get('target_weight', weight)), 1),
        'weekly_goal_kg':  round(float(d.get('weekly_goal_kg', 0.5)), 2),
    }
    users_col.update_one({'_id': safe_oid(session['client_id'])}, {'$set': {'fitness_profile': profile}})
    return jsonify({'status': 'saved', 'profile': profile})

# -- CLIENT API � WORKOUT COMPLETION LOG -------------------------------------
@app.route('/api/client/workout_log', methods=['GET'])
@client_login_required
def client_get_workout_log():
    if db is None:
        return jsonify([]), 500
    items = list(db['workout_log'].find({'client_id': session['client_id']}).sort('date', -1).limit(60))
    for i in items:
        i['_id'] = str(i['_id'])
    return jsonify(items)

@app.route('/api/client/workout_log', methods=['POST'])
@client_login_required
def client_log_workout():
    if db is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d = request.json or {}
    date_str = s(d.get('date', ''), 12) or _ist_today().strftime('%Y-%m-%d')
    program_id   = s(d.get('program_id', ''), 50)
    day_label    = s(d.get('day_label', ''), 100)
    notes        = s(d.get('notes', ''), 500)
    db['workout_log'].update_one(
        {'client_id': session['client_id'], 'date': date_str, 'day_label': day_label},
        {'$set': {
            'client_id':  session['client_id'],
            'date':       date_str,
            'program_id': program_id,
            'day_label':  day_label,
            'notes':      notes,
            'updated':    datetime.now(timezone.utc),
        }},
        upsert=True
    )
    return jsonify({'status': 'logged'})

# -- CLIENT API  DAILY LOG ----------------------------------------------------
@app.route('/api/client/daily_log', methods=['GET'])
@client_login_required
def client_get_daily_log():
    if db is None:
        return jsonify([]), 500
    items = list(db['daily_log'].find({'client_id': session['client_id']}).sort('date', -1).limit(90))
    for i in items:
        i['_id'] = str(i['_id'])
    return jsonify(items)

@app.route('/api/client/daily_log', methods=['POST'])
@client_login_required
@limiter.limit('20 per hour')
def client_save_daily_log():
    if db is None:
        return jsonify({'error': 'DB unavailable'}), 500
    # support both multipart (with photo) and JSON
    if request.content_type and 'multipart' in request.content_type:
        d = request.form
        photo_url = None
        file = request.files.get('photo')
        if file and file.filename:
            photo_url, err = _handle_upload(file)
            if err:
                return jsonify({'error': err}), 400
    else:
        d = request.json or {}
        photo_url = None
    date_str = s(d.get('date', ''), 12)
    if not date_str:
        date_str = _ist_today().strftime('%Y-%m-%d')
    try:
        steps         = max(0, int(d.get('steps', 0) or 0))
        cal_in        = max(0, int(d.get('calories_in', 0) or 0))
        cal_burn      = max(0, int(d.get('calories_burned', 0) or 0))
        water         = max(0, min(20, int(d.get('water', 0) or 0)))
        weight        = round(float(d.get('weight', 0)), 1) if d.get('weight') else None
        workout_done  = str(d.get('workout_done', 'false')).lower() in ('true', '1', 'yes')
        workout_mins  = max(0, int(d.get('workout_duration', 0) or 0))
    except (ValueError, TypeError):
        return jsonify({'error': 'Invalid values'}), 400
    update_doc = {
        'client_id':        session['client_id'],
        'client_name':      session.get('client_name', ''),
        'date':             date_str,
        'steps':            steps,
        'calories_in':      cal_in,
        'calories_burned':  cal_burn,
        'water':            water,
        'weight':           weight,
        'workout_done':     workout_done,
        'workout_duration': workout_mins,
        'updated':          datetime.now(timezone.utc),
    }
    if photo_url:
        update_doc['photo_url'] = photo_url
    db['daily_log'].update_one(
        {'client_id': session['client_id'], 'date': date_str},
        {'$set': update_doc},
        upsert=True
    )
    return jsonify({'status': 'saved'})

# -- ADMIN API  CLIENT DAILY UPDATES ------------------------------------------
@app.route('/api/admin/clients/<cid>/daily_updates')
@login_required
def admin_client_daily_updates(cid):
    if db is None:
        return jsonify([]), 500
    items = list(db['daily_log'].find({'client_id': cid}).sort('date', -1).limit(60))
    for i in items:
        i['_id'] = str(i['_id'])
    return jsonify(items)

# -- COMMUNITY LEADERBOARD -----------------------------------------------------
@app.route('/api/community/leaderboard')
def community_leaderboard():
    if db is None:
        return jsonify([]), 500
    now = datetime.now(timezone.utc)
    month_start_str = now.strftime('%Y-%m-01')
    pipeline = [
        {'$match': {
            'workout_done': True,
            'date': {'$gte': month_start_str},
        }},
        {'$group': {
            '_id':            '$client_id',
            'client_name':    {'$first': '$client_name'},
            'workout_count':  {'$sum': 1},
            'total_duration': {'$sum': '$workout_duration'},
        }},
        {'$sort': {'workout_count': -1, 'total_duration': -1}},
        {'$limit': 10},
    ]
    rows = list(db['daily_log'].aggregate(pipeline))
    result = []
    for i, r in enumerate(rows):
        name = r.get('client_name') or ''
        avatar = ''
        if users_col is not None:
            u = users_col.find_one({'_id': safe_oid(r['_id'])}, {'name': 1, 'avatar_url': 1})
            if u:
                name = name or u.get('name', 'Member')
                avatar = u.get('avatar_url', '') or ''
        result.append({
            'rank':           i + 1,
            'client_name':    name or 'Member',
            'avatar_url':     avatar,
            'workout_count':  r['workout_count'],
            'total_duration': r['total_duration'],
        })
    return jsonify(result)

@app.route('/api/client/daily_log/<date_str>', methods=['DELETE'])
@client_login_required
def client_delete_daily_log(date_str):
    if db is None:
        return jsonify({'error': 'DB unavailable'}), 500
    db['daily_log'].delete_one({'client_id': session['client_id'], 'date': date_str})
    return jsonify({'status': 'deleted'})

# -- ADMIN API � INACTIVE CLIENTS (registered before /<cid> routes) ----------
@app.route('/api/admin/clients/inactive')
@login_required
def admin_inactive_clients_early():
    if users_col is None or checkins_col is None:
        return jsonify([]), 500
    clients = list(users_col.find({'role': 'client', 'active': True}, {'password': 0, 'reset_token_hash': 0, 'reset_token_expires': 0}))
    cutoff = datetime.now(timezone.utc) - timedelta(days=7)
    pipeline = [
        {'$sort': {'date': -1}},
        {'$group': {'_id': '$client_id', 'last_date': {'$first': '$date'}}}
    ]
    last_checkins = {r['_id']: r['last_date'] for r in checkins_col.aggregate(pipeline)}
    inactive = []
    for c in clients:
        cid = str(c['_id'])
        last = last_checkins.get(cid)
        if last is not None and last.tzinfo is None:
            last = last.replace(tzinfo=timezone.utc)
        if last is None or last < cutoff:
            days_ago = (datetime.now(timezone.utc) - last).days if last else None
            inactive.append({
                '_id': cid,
                'name': c.get('name', ''),
                'email': c.get('email', ''),
                'days_since_checkin': days_ago,
                'never_checked_in': last is None,
            })
    return jsonify(inactive)

# -- ADMIN API � CLIENT NOTES ------------------------------------------------
@app.route('/api/admin/clients/<cid>/notes', methods=['POST'])
@login_required
def admin_set_client_notes(cid):
    if users_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(cid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    notes = s((request.json or {}).get('notes', ''), 2000)
    users_col.update_one({'_id': oid}, {'$set': {'trainer_notes': notes}})
    return jsonify({'status': 'saved'})

# -- ADMIN API � REVENUE STATS -------------------------------------------------
@app.route('/api/admin/invoices/stats')
@login_required
def admin_invoice_stats():
    if payments_col is None:
        return jsonify({}), 500
    from calendar import monthrange
    now = datetime.now(timezone.utc)
    month_str = now.strftime('%Y-%m')
    all_invoices = list(payments_col.find({}))
    total_collected = sum(i['amount'] for i in all_invoices if i.get('status') == 'paid')
    total_outstanding = sum(i['amount'] for i in all_invoices if i.get('status') == 'unpaid')
    month_collected = sum(
        i['amount'] for i in all_invoices
        if i.get('status') == 'paid' and (i.get('paid_date') or '').startswith(month_str)
    )
    unpaid_count = sum(1 for i in all_invoices if i.get('status') == 'unpaid')
    return jsonify({
        'total_collected':   round(total_collected, 2),
        'total_outstanding': round(total_outstanding, 2),
        'month_collected':   round(month_collected, 2),
        'unpaid_count':      unpaid_count,
    })

# -- CLIENT API � INVOICE PDF --------------------------------------------------
@app.route('/api/client/invoices/<iid>/pdf')
@client_login_required
def client_invoice_pdf(iid):
    if payments_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(iid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    inv = payments_col.find_one({'_id': oid, 'client_id': session['client_id']})
    if not inv:
        return jsonify({'error': 'Invoice not found'}), 404

    def draw(c):
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.colors import HexColor

        w, h = _pdf_header(c, 'Invoice', inv.get('client_name', 'Client'))

        inv_id = str(inv['_id'])[-8:].upper()
        status = (inv.get('status') or 'unpaid').upper()
        amount = float(inv.get('amount', 0))
        status_color = '#16a34a' if status == 'PAID' else '#ea580c'

        y = h - 105
        c.setFillColor(HexColor('#111111'))
        c.setFont('Helvetica-Bold', 12)
        c.drawString(36, y, 'Invoice  #INV-' + inv_id)
        badge_w = 58
        c.setFillColor(HexColor(status_color))
        c.roundRect(w - 36 - badge_w, y - 5, badge_w, 18, 4, fill=1, stroke=0)
        c.setFillColor(HexColor('#ffffff'))
        c.setFont('Helvetica-Bold', 9)
        c.drawCentredString(w - 36 - badge_w / 2, y + 1, status)
        y -= 24

        c.setStrokeColor(HexColor('#e5e7eb'))
        c.setLineWidth(0.5)
        c.line(36, y, w - 36, y)
        y -= 20

        col2_x = w / 2 + 10
        c.setFillColor(HexColor('#6b7280'))
        c.setFont('Helvetica-Bold', 8)
        c.drawString(36, y, 'BILL TO')
        c.drawString(col2_x, y, 'INVOICE DETAILS')
        y -= 16

        c.setFillColor(HexColor('#111111'))
        c.setFont('Helvetica-Bold', 12)
        c.drawString(36, y, inv.get('client_name') or 'Client')
        c.setFillColor(HexColor('#374151'))
        c.setFont('Helvetica', 10)
        c.drawString(col2_x, y, 'Date Issued:')
        c.setFont('Helvetica-Bold', 10)
        c.drawString(col2_x + 85, y, inv.get('created') or '-')
        y -= 16

        c.setFillColor(HexColor('#374151'))
        c.setFont('Helvetica', 10)
        c.drawString(col2_x, y, 'Due Date:')
        c.setFont('Helvetica-Bold', 10)
        c.drawString(col2_x + 85, y, inv.get('due_date') or '-')
        y -= 30

        c.setStrokeColor(HexColor('#e5e7eb'))
        c.line(36, y, w - 36, y)
        y -= 16

        c.setFillColor(HexColor('#f3f4f6'))
        c.rect(36, y - 6, w - 72, 22, fill=1, stroke=0)
        c.setFillColor(HexColor('#374151'))
        c.setFont('Helvetica-Bold', 9)
        c.drawString(46, y + 4, 'DESCRIPTION')
        c.drawRightString(w - 46, y + 4, 'AMOUNT')
        y -= 22

        desc = inv.get('description') or 'Coaching Services'
        c.setFillColor(HexColor('#111111'))
        c.setFont('Helvetica', 10)
        c.drawString(46, y, desc[:70])
        c.setFont('Helvetica-Bold', 10)
        c.drawRightString(w - 46, y, 'Rs. {:,.2f}'.format(amount))
        y -= 14
        c.setStrokeColor(HexColor('#e5e7eb'))
        c.setLineWidth(0.3)
        c.line(36, y, w - 36, y)
        y -= 30

        c.setFillColor(HexColor('#111111'))
        c.rect(w - 200, y - 22, 164, 38, fill=1, stroke=0)
        c.setFillColor(HexColor('#9ca3af'))
        c.setFont('Helvetica', 9)
        c.drawString(w - 192, y + 6, 'TOTAL AMOUNT')
        c.setFillColor(HexColor('#e8ff00'))
        c.setFont('Helvetica-Bold', 16)
        c.drawString(w - 192, y - 12, 'Rs. {:,.2f}'.format(amount))
        y -= 60

        if inv.get('paid_date'):
            c.setFillColor(HexColor('#f0fdf4'))
            c.roundRect(36, y - 8, w - 72, 30, 4, fill=1, stroke=0)
            c.setStrokeColor(HexColor('#86efac'))
            c.setLineWidth(0.5)
            c.roundRect(36, y - 8, w - 72, 30, 4, fill=0, stroke=1)
            c.setFillColor(HexColor('#166534'))
            c.setFont('Helvetica-Bold', 9)
            c.drawString(46, y + 10, 'PAYMENT RECEIVED')
            c.setFont('Helvetica', 9)
            method = inv.get('payment_method') or 'UPI'
            ref = inv.get('transaction_ref') or '-'
            c.drawString(46, y - 2, 'Date: {}   Method: {}   Ref: {}'.format(inv.get('paid_date'), method, ref))

        c.setStrokeColor(HexColor('#e5e7eb'))
        c.setLineWidth(0.5)
        c.line(36, 60, w - 36, 60)
        c.setFillColor(HexColor('#9ca3af'))
        c.setFont('Helvetica', 8)
        c.drawString(36, 46, 'Thank you for your trust in ' + get_config().get('hero_name', 'us') + '.')
        c.drawRightString(w - 36, 46, 'This is a computer-generated receipt.')

    filename = f"invoice-{str(inv['_id'])[-6:]}.pdf"
    return _pdf_canvas(filename, draw)

# -- ADMIN API � LEAD NOTES ----------------------------------------------------
@app.route('/api/admin/leads/<lid>/notes', methods=['POST'])
@login_required
def admin_set_lead_notes(lid):
    if leads_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(lid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    notes = s((request.json or {}).get('notes', ''), 2000)
    leads_col.update_one({'_id': oid}, {'$set': {'notes': notes}})
    return jsonify({'status': 'saved'})

# -- ADMIN API � ANNOUNCEMENTS -----------------------------------------------
@app.route('/api/admin/announcements', methods=['GET'])
@login_required
def admin_get_announcements():
    if announcements_col is None:
        return jsonify([]), 500
    items = list(announcements_col.find({}).sort('created', -1))
    for i in items:
        i['_id'] = str(i['_id'])
        i['created'] = to_ist(i.get('created'))
    return jsonify(items)

@app.route('/api/admin/announcements', methods=['POST'])
@login_required
def admin_add_announcement():
    if announcements_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d = request.json or {}
    title = s(d.get('title', ''), 200)
    body  = s(d.get('body', ''), 2000)
    if not title:
        return jsonify({'error': 'title required'}), 400
    result = announcements_col.insert_one({
        'title':   title,
        'body':    body,
        'type':    s(d.get('type', 'info'), 20),
        'active':  bool(d.get('active', True)),
        'created': datetime.now(timezone.utc),
    })
    if bool(d.get('active', True)) and users_col is not None:
        for ann_u in users_col.find({'role': 'client', 'active': True}, {'_id': 1}):
            _push_notify(str(ann_u['_id']), f'\U0001f4e2 {title}', body[:80], '/client/dashboard', 'announcement')
    return jsonify({'status': 'added', '_id': str(result.inserted_id)})

@app.route('/api/admin/announcements/<aid>', methods=['PUT'])
@login_required
def admin_update_announcement(aid):
    if announcements_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(aid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    d = request.json or {}
    announcements_col.update_one({'_id': oid}, {'$set': {
        'title':  s(d.get('title', ''), 200),
        'body':   s(d.get('body', ''), 2000),
        'type':   s(d.get('type', 'info'), 20),
        'active': bool(d.get('active', True)),
    }})
    return jsonify({'status': 'updated'})

@app.route('/api/admin/announcements/<aid>', methods=['DELETE'])
@login_required
def admin_delete_announcement(aid):
    if announcements_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(aid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    announcements_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

@app.route('/api/client/announcements')
@client_login_required
def client_get_announcements():
    if announcements_col is None:
        return jsonify([]), 500
    items = list(announcements_col.find({'active': True}).sort('created', -1).limit(10))
    for i in items:
        i['_id'] = str(i['_id'])
        i['created'] = to_ist(i.get('created'))
    return jsonify(items)

# -- ADMIN � CLIENT DETAIL PAGE -----------------------------------------------
@app.route('/admin/client/<cid>')
@login_required
def admin_client_detail(cid):
    if users_col is None:
        return redirect(url_for('admin'))
    oid = safe_oid(cid)
    if not oid:
        return redirect(url_for('admin'))
    client = users_col.find_one({'_id': oid, 'role': 'client'}, {'password': 0, 'reset_token_hash': 0, 'reset_token_expires': 0})
    if not client:
        return redirect(url_for('admin'))
    client['_id'] = str(client['_id'])
    client['joined'] = client['joined'].strftime('%d %b %Y') if client.get('joined') else ''
    return render_template('admin_client_detail.html', client=client)

# -- MUSCLE MAP ---------------------------------------------------------------
@app.route('/muscle-map')
@client_login_required
def muscle_map():
    user = users_col.find_one({'_id': safe_oid(session['client_id'])}, {'gender': 1}) if users_col is not None else None
    gender = (user or {}).get('gender', 'male')
    return render_template('muscle_map.html', gender=gender)

@app.route('/api/client/muscle-assignments')
@client_login_required
def client_get_muscle_assignments():
    if users_col is None:
        return jsonify([]), 200
    cid = session.get('client_id')
    doc = users_col.find_one({'_id': safe_oid(cid)}, {'muscle_assignments': 1})
    assignments = doc.get('muscle_assignments', []) if doc else []
    _, by_name = _exercise_video_index()
    for a in assignments:
        for ex in a.get('exercises') or []:
            embed = youtube_embed(ex.get('video_url', '')) or by_name.get((ex.get('name') or '').strip().lower(), '')
            if embed:
                ex['video_embed'] = embed
    return jsonify(assignments)

@app.route('/api/admin/muscle-assignments/<client_id>', methods=['GET'])
@login_required
def admin_get_muscle_assignments(client_id):
    if users_col is None:
        return jsonify([]), 200
    oid = safe_oid(client_id)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    doc = users_col.find_one({'_id': oid}, {'muscle_assignments': 1})
    return jsonify(doc.get('muscle_assignments', []) if doc else [])

@app.route('/api/admin/muscle-assignments/<client_id>', methods=['POST'])
@login_required
def admin_save_muscle_assignments(client_id):
    if users_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(client_id)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    assignments = (request.json or {}).get('assignments', [])
    clean = []
    for a in assignments[:50]:
        muscle = s(a.get('muscle', ''), 100)
        day    = s(a.get('day', ''), 20)
        exercises = []
        for ex in (a.get('exercises') or [])[:20]:
            exercises.append({
                'name': s(ex.get('name', ''), 200),
                'sets': s(str(ex.get('sets', '')), 10),
                'reps': s(str(ex.get('reps', '')), 10),
                'notes': s(ex.get('notes', ''), 300),
                'video_url': s(ex.get('video_url', ''), 500),
            })
        clean.append({'muscle': muscle, 'day': day, 'exercises': exercises})
    users_col.update_one({'_id': oid}, {'$set': {'muscle_assignments': clean}})
    return jsonify({'status': 'saved'})

# ── IMAGE UPLOAD ─────────────────────────────────────────────────────────────
ALLOWED_MIME = {'image/jpeg', 'image/png', 'image/webp', 'image/gif'}
ALLOWED_VIDEO_MIME = {'video/mp4', 'video/webm'}
MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_VIDEO_BYTES = 50 * 1024 * 1024  # 50 MB

if db is not None:
    community_col = db['community_posts']
    try:
        images_col = db['images']
        images_col.create_index('image_id', unique=True)
    except Exception:
        images_col = None
else:
    images_col = None
    community_col = None

def _compress_image(data, mime):
    ext = 'png' if mime == 'image/png' else 'jpeg'
    img = Image.open(io.BytesIO(data))
    has_alpha = img.mode in ('RGBA', 'LA') or (img.mode == 'P' and 'transparency' in img.info)
    w, h = img.size
    if max(w, h) > 1080:
        ratio = 1080 / max(w, h)
        img = img.resize((int(w * ratio), int(h * ratio)), Image.LANCZOS)
    buf = io.BytesIO()
    if has_alpha or ext == 'png':
        img.convert('RGBA').save(buf, format='PNG', optimize=True)
        return buf.getvalue(), 'image/png'
    img.convert('RGB').save(buf, format='JPEG', quality=82, optimize=True)
    return buf.getvalue(), 'image/jpeg'

def _handle_upload(file):
    if not file or not file.filename:
        return None, 'No file'
    if file.mimetype in ALLOWED_VIDEO_MIME:
        data = file.read(MAX_VIDEO_BYTES + 1)
        if len(data) > MAX_VIDEO_BYTES:
            return None, 'File too large (max 50 MB)'
        ext = 'webm' if file.mimetype == 'video/webm' else 'mp4'
        vid_id = secrets.token_hex(8)
        upload_dir = os.path.join(os.path.dirname(__file__), 'static', 'uploads')
        os.makedirs(upload_dir, exist_ok=True)
        fpath = os.path.join(upload_dir, f'{vid_id}.{ext}')
        with open(fpath, 'wb') as fout:
            fout.write(data)
        return f'/static/uploads/{vid_id}.{ext}', None
    if file.mimetype not in ALLOWED_MIME:
        return None, 'Invalid file type'
    data = file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        return None, 'File too large (max 5 MB)'
    if images_col is None:
        return None, 'DB unavailable'
    data, mime = _compress_image(data, file.mimetype)
    image_id = secrets.token_hex(8)
    images_col.insert_one({'image_id': image_id, 'data': data, 'mime': mime})
    return f'/api/img/{image_id}', None

@app.route('/api/img/<image_id>')
def serve_image(image_id):
    if images_col is None:
        return '', 503
    doc = images_col.find_one({'image_id': image_id}, {'data': 1, 'mime': 1, '_id': 0})
    if not doc:
        return '', 404
    from flask import Response
    data = doc['data']
    mime = doc['mime']
    total = len(data)
    range_header = request.headers.get('Range')
    if range_header and mime.startswith('video/'):
        import re as _re
        m = _re.match(r'bytes=(\d+)-(\d*)', range_header)
        if m:
            start = int(m.group(1))
            end   = int(m.group(2)) if m.group(2) else total - 1
            end   = min(end, total - 1)
            chunk = data[start:end + 1]
            return Response(chunk, status=206, content_type=mime, headers={
                'Content-Range':  f'bytes {start}-{end}/{total}',
                'Accept-Ranges':  'bytes',
                'Content-Length': str(len(chunk)),
                'Cache-Control':  'public, max-age=31536000',
            })
    return Response(data, content_type=mime, headers={
        'Accept-Ranges':  'bytes',
        'Content-Length': str(total),
        'Cache-Control':  'public, max-age=31536000',
    })

@app.route('/api/upload', methods=['POST'])
@login_required
@limiter.limit('60 per hour')
def admin_upload_image():
    url, err = _handle_upload(request.files.get('file'))
    if err:
        return jsonify({'error': err}), 400
    return jsonify({'url': url})

@app.route('/api/client/upload', methods=['POST'])
@client_login_required
@limiter.limit('20 per hour')
def client_upload_image():
    url, err = _handle_upload(request.files.get('file'))
    if err:
        return jsonify({'error': err}), 400
    return jsonify({'url': url})

# -- PWA MANIFEST (dynamic — theme_color from MongoDB cfg) -------------------
@app.route('/manifest.json')
def pwa_manifest():
    cfg = get_config()
    color = cfg.get('theme_color', '#e8ff00')
    name  = cfg.get('hero_name', 'Sahil Panwar')
    manifest = {
        'name':             name,
        'short_name':       name.split()[0] if name else 'Sahil',
        'description':      'Your personal fitness training portal',
        'start_url':        '/client/dashboard',
        'display':          'standalone',
        'background_color': '#0a0a0a',
        'theme_color':      color,
        'orientation':      'portrait-primary',
        'icons': [
            {'src': '/static/IMAGE/favicon.png', 'sizes': '192x192', 'type': 'image/png', 'purpose': 'any'},
            {'src': '/static/IMAGE/favicon.png', 'sizes': '512x512', 'type': 'image/png', 'purpose': 'any'},
            {'src': '/static/IMAGE/favicon.png', 'sizes': '512x512', 'type': 'image/png', 'purpose': 'maskable'},
        ],
        'categories': ['health', 'fitness'],
        'screenshots': [],
    }
    return Response(
        json.dumps(manifest),
        mimetype='application/manifest+json',
        headers={'Cache-Control': 'no-cache'},
    )

@app.route('/sw.js')
def service_worker():
    resp = app.send_static_file('sw.js')
    resp.headers['Service-Worker-Allowed'] = '/'
    resp.headers['Cache-Control'] = 'no-cache'
    return resp

# -- PUSH NOTIFICATIONS --------------------------------------------------------
@app.route('/api/client/push/subscribe', methods=['POST'])
@client_login_required
def client_push_subscribe():
    if push_subs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    sub = request.json or {}
    if not sub.get('endpoint'):
        return jsonify({'error': 'Invalid subscription'}), 400
    cid = session['client_id']
    push_subs_col.update_one(
        {'client_id': cid, 'endpoint': sub['endpoint']},
        {'$set': {'client_id': cid, 'subscription': sub, 'endpoint': sub['endpoint'], 'updated': datetime.now(timezone.utc)}},
        upsert=True
    )
    return jsonify({'status': 'subscribed'})

@app.route('/api/client/push/unsubscribe', methods=['POST'])
@client_login_required
def client_push_unsubscribe():
    if push_subs_col is None:
        return jsonify({'ok': True})
    endpoint = (request.json or {}).get('endpoint', '')
    push_subs_col.delete_many({'client_id': session['client_id'], 'endpoint': endpoint})
    return jsonify({'status': 'unsubscribed'})

@app.route('/api/admin/push/subscribe', methods=['POST'])
@login_required
def admin_push_subscribe():
    if push_subs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    sub = request.json or {}
    if not sub.get('endpoint'):
        return jsonify({'error': 'Invalid subscription'}), 400
    push_subs_col.update_one(
        {'client_id': 'admin', 'endpoint': sub['endpoint']},
        {'$set': {'client_id': 'admin', 'subscription': sub, 'endpoint': sub['endpoint'], 'updated': datetime.now(timezone.utc)}},
        upsert=True
    )
    return jsonify({'status': 'subscribed'})

def _push_notify(client_id, title, body, url='/client/dashboard', tag='spf'):
    """Send Web Push notification to a client (or 'admin') via pywebpush if available."""
    if push_subs_col is None:
        return
    # Persist notification to history for client (skip admin)
    if client_id and client_id != 'admin' and db is not None:
        try:
            db['notifications'].insert_one({
                'client_id': client_id,
                'title': title,
                'body': body,
                'url': url,
                'tag': tag,
                'read': False,
                'created': datetime.now(timezone.utc),
            })
        except Exception as e:
            logger.debug('Notification history save failed: %s', e)
    try:
        from pywebpush import webpush, WebPushException
        vapid_private = os.environ.get('VAPID_PRIVATE_KEY', '')
        vapid_email   = os.environ.get('VAPID_EMAIL', 'mailto:admin@example.com')
        if not vapid_private:
            return
        subs = list(push_subs_col.find({'client_id': client_id}))
        payload = json.dumps({'title': title, 'body': body, 'url': url, 'tag': tag})
        for doc in subs:
            try:
                webpush(
                    subscription_info=doc['subscription'],
                    data=payload,
                    vapid_private_key=vapid_private,
                    vapid_claims={'sub': vapid_email},
                )
            except WebPushException as ex:
                if ex.response and ex.response.status_code in (404, 410):
                    push_subs_col.delete_one({'_id': doc['_id']})
                else:
                    logger.warning('Push failed: %s', ex)
    except ImportError:
        pass
    except Exception as e:
        logger.warning('Push notify error: %s', e)

@app.route('/api/admin/push/send', methods=['POST'])
@login_required
def admin_send_push():
    """Admin sends push to one client or all clients."""
    d = request.json or {}
    title   = s(d.get('title', 'Sahil Panwar'), 100)
    body    = s(d.get('body', ''), 200)
    cid     = d.get('client_id', 'all')
    url     = s(d.get('url', '/client/dashboard'), 200)
    if cid == 'all':
        if users_col is not None:
            for u in users_col.find({'role': 'client', 'active': True}, {'_id': 1}):
                _push_notify(str(u['_id']), title, body, url)
    else:
        _push_notify(cid, title, body, url)
    return jsonify({'status': 'sent'})

@app.route('/api/admin/vapid_public_key')
@login_required
def admin_vapid_public_key():
    return jsonify({'key': os.environ.get('VAPID_PUBLIC_KEY', '')})

@app.route('/api/client/vapid_public_key')
@client_login_required
def client_vapid_public_key():
    return jsonify({'key': os.environ.get('VAPID_PUBLIC_KEY', '')})

# -- DAILY TIPS ----------------------------------------------------------------
@app.route('/api/admin/tips', methods=['GET'])
@login_required
def admin_get_tips():
    if tips_col is None:
        return jsonify([]), 500
    items = list(tips_col.find({}).sort('date', -1).limit(50))
    for i in items:
        i['_id'] = str(i['_id'])
        i['date'] = to_ist(i.get('date'))
    return jsonify(items)

@app.route('/api/admin/tips', methods=['POST'])
@login_required
def admin_add_tip():
    if tips_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d = request.json or {}
    text = s(d.get('text', ''), 500)
    if not text:
        return jsonify({'error': 'text required'}), 400
    result = tips_col.insert_one({
        'text':     text,
        'category': s(d.get('category', 'general'), 50),
        'date':     datetime.now(timezone.utc),
    })
    # push to all clients
    if users_col is not None:
        for u in users_col.find({'role': 'client', 'active': True}, {'_id': 1}):
            _push_notify(str(u['_id']), '?? Daily Tip', text[:80], '/client/dashboard', 'tip')
    return jsonify({'status': 'added', '_id': str(result.inserted_id)})

@app.route('/api/admin/tips/<tid>', methods=['DELETE'])
@login_required
def admin_delete_tip(tid):
    if tips_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(tid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    tips_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

@app.route('/api/client/tips')
@client_login_required
def client_get_tips():
    if tips_col is None:
        return jsonify([]), 200
    items = list(tips_col.find({}).sort('date', -1).limit(10))
    for i in items:
        i['_id'] = str(i['_id'])
        i['date'] = to_ist(i.get('date'))
    return jsonify(items)

# -- GOALS ---------------------------------------------------------------------
@app.route('/api/client/goals', methods=['GET'])
@client_login_required
def client_get_goals():
    if goals_col is None:
        return jsonify([]), 200
    items = list(goals_col.find({'client_id': session['client_id']}).sort('created', -1))
    for i in items:
        i['_id'] = str(i['_id'])
        i['created'] = to_ist(i.get('created'))
    return jsonify(items)

@app.route('/api/client/goals', methods=['POST'])
@client_login_required
def client_set_goal():
    if goals_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d = request.json or {}
    title = s(d.get('title', ''), 200)
    if not title:
        return jsonify({'error': 'title required'}), 400
    result = goals_col.insert_one({
        'client_id':   session['client_id'],
        'client_name': session.get('client_name', ''),
        'title':       title,
        'description': s(d.get('description', ''), 500),
        'target_date': s(d.get('target_date', ''), 20),
        'status':      'pending',
        'approved':    False,
        'progress':    0,
        'created':     datetime.now(timezone.utc),
    })
    # notify admin
    _push_notify('admin', '?? New Client Goal', f"{session.get('client_name','')} set a goal: {title[:60]}", '/admin', 'goal')
    return jsonify({'status': 'added', '_id': str(result.inserted_id)})

@app.route('/api/client/goals/<gid>', methods=['DELETE'])
@client_login_required
def client_delete_goal(gid):
    if goals_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(gid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    goals_col.delete_one({'_id': oid, 'client_id': session['client_id']})
    return jsonify({'status': 'deleted'})

@app.route('/api/admin/goals', methods=['GET'])
@login_required
def admin_get_goals():
    if goals_col is None:
        return jsonify([]), 200
    items = list(goals_col.find({}).sort('created', -1))
    for i in items:
        i['_id'] = str(i['_id'])
        i['created'] = to_ist(i.get('created'))
    return jsonify(items)

@app.route('/api/admin/goals/<gid>', methods=['POST'])
@login_required
def admin_update_goal(gid):
    if goals_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(gid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    d = request.json or {}
    update = {}
    if 'approved' in d:
        update['approved'] = bool(d['approved'])
        update['status'] = 'approved' if d['approved'] else 'rejected'
    if 'progress' in d:
        try:
            update['progress'] = max(0, min(100, int(d['progress'])))
        except (ValueError, TypeError):
            pass
    if 'trainer_note' in d:
        update['trainer_note'] = s(d['trainer_note'], 500)
    if not update:
        return jsonify({'error': 'Nothing to update'}), 400
    goal = goals_col.find_one({'_id': oid})
    goals_col.update_one({'_id': oid}, {'$set': update})
    if goal and 'approved' in d:
        msg = '? Goal approved!' if d['approved'] else '? Goal needs revision'
        _push_notify(goal['client_id'], msg, goal.get('title', '')[:80], '/client/dashboard', 'goal')
    return jsonify({'status': 'updated'})

# -- REPORT CARDS --------------------------------------------------------------
@app.route('/api/admin/report_cards', methods=['POST'])
@login_required
def admin_create_report_card():
    if report_cards_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d = request.json or {}
    client_id = s(d.get('client_id', ''), 50)
    if not client_id:
        return jsonify({'error': 'client_id required'}), 400
    client = users_col.find_one({'_id': safe_oid(client_id)}) if users_col is not None else None
    result = report_cards_col.insert_one({
        'client_id':    client_id,
        'client_name':  client['name'] if client else '',
        'week_of':      s(d.get('week_of', ''), 20),
        'score':        max(1, min(10, int(d.get('score', 7)))),
        'consistency':  max(1, min(10, int(d.get('consistency', 7)))),
        'nutrition':    max(1, min(10, int(d.get('nutrition', 7)))),
        'progress':     max(1, min(10, int(d.get('progress', 7)))),
        'comment':      s(d.get('comment', ''), 1000),
        'created':      datetime.now(timezone.utc),
    })
    _push_notify(client_id, '\U0001f4ca Weekly Report Card', 'Your trainer sent your weekly report!', '/client/dashboard', 'report')
    return jsonify({'status': 'created', '_id': str(result.inserted_id)})

@app.route('/api/admin/report_cards', methods=['GET'])
@login_required
def admin_get_report_cards():
    if report_cards_col is None:
        return jsonify([]), 200
    items = list(report_cards_col.find({}).sort('created', -1).limit(100))
    for i in items:
        i['_id'] = str(i['_id'])
        i['created'] = to_ist(i.get('created'))
    return jsonify(items)

@app.route('/api/client/report_cards', methods=['GET'])
@client_login_required
def client_get_report_cards():
    if report_cards_col is None:
        return jsonify([]), 200
    items = list(report_cards_col.find({'client_id': session['client_id']}).sort('created', -1).limit(20))
    for i in items:
        i['_id'] = str(i['_id'])
        i['created'] = to_ist(i.get('created'))
    return jsonify(items)

# -- CHECKIN REACTIONS ---------------------------------------------------------
@app.route('/api/admin/checkins/<cid>/reaction', methods=['POST'])
@login_required
def admin_checkin_reaction(cid):
    if checkins_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(cid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    reaction = s((request.json or {}).get('reaction', ''), 10)
    VALID = ['??','??','??','??','??','?']
    if reaction not in VALID:
        return jsonify({'error': 'Invalid reaction'}), 400
    checkin = checkins_col.find_one({'_id': oid})
    checkins_col.update_one({'_id': oid}, {'$set': {'reaction': reaction, 'reviewed': True}})
    if checkin:
        _push_notify(checkin['client_id'], f'{reaction} Trainer reacted to your check-in!',
                     'Keep it up!', '/client/dashboard', 'reaction')
    return jsonify({'status': 'ok', 'reaction': reaction})

# -- SUPPLEMENTS ---------------------------------------------------------------
@app.route('/api/admin/supplements/<client_id>', methods=['GET'])
@login_required
def admin_get_supplements(client_id):
    if supplements_col is None:
        return jsonify([]), 200
    items = list(supplements_col.find({'client_id': client_id}))
    for i in items:
        i['_id'] = str(i['_id'])
    return jsonify(items)

@app.route('/api/admin/supplements/<client_id>', methods=['POST'])
@login_required
def admin_save_supplements(client_id):
    if supplements_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    items = (request.json or {}).get('supplements', [])
    clean = []
    for item in items[:20]:
        clean.append({
            'name':   s(item.get('name', ''), 100),
            'dose':   s(item.get('dose', ''), 50),
            'timing': s(item.get('timing', ''), 100),
        })
    supplements_col.delete_many({'client_id': client_id})
    if clean:
        for c in clean:
            c['client_id'] = client_id
        supplements_col.insert_many(clean)
    return jsonify({'status': 'saved'})

@app.route('/api/client/supplements', methods=['GET'])
@client_login_required
def client_get_supplements():
    if supplements_col is None:
        return jsonify([]), 200
    items = list(supplements_col.find({'client_id': session['client_id']}, {'_id': 0, 'client_id': 0}))
    return jsonify(items)

# -- PERSONAL RECORDS (auto-computed) -----------------------------------------
@app.route('/api/client/personal_records')
@client_login_required
def client_personal_records():
    if db is None:
        return jsonify([]), 200
    cid = session['client_id']
    logs = list(db['workout_log'].find({'client_id': cid}))
    # also scan muscle assignments for exercise names
    records = {}
    if users_col is not None:
        doc = users_col.find_one({'_id': safe_oid(cid)}, {'muscle_assignments': 1})
        assignments = (doc or {}).get('muscle_assignments', [])
        for a in assignments:
            for ex in (a.get('exercises') or []):
                name = (ex.get('name') or '').strip()
                if name and ex.get('sets') and ex.get('reps'):
                    key = name.lower()
                    if key not in records:
                        records[key] = {'name': name, 'sets': ex.get('sets'), 'reps': ex.get('reps'), 'source': 'assigned'}
    # scan daily logs for weight PRs
    weight_logs = list(db['daily_log'].find({'client_id': cid, 'weight': {'$exists': True, '$ne': None}}).sort('date', 1))
    if weight_logs:
        best = max(weight_logs, key=lambda x: x.get('weight') or 0)
        records['_weight_pr'] = {'name': 'Heaviest Logged Weight', 'value': best.get('weight'), 'date': best.get('date'), 'source': 'log'}
    return jsonify(list(records.values())[:30])

# -- BADGES / MILESTONES -------------------------------------------------------
@app.route('/api/client/badges')
@client_login_required
def client_get_badges():
    if db is None or checkins_col is None:
        return jsonify([]), 200
    cid = session['client_id']
    badges = []
    checkin_count = checkins_col.count_documents({'client_id': cid})
    log_count = db['daily_log'].count_documents({'client_id': cid})
    photo_count = db['client_self_photos'].count_documents({'client_id': cid}) if db is not None else 0
    # compute streak
    adherence = _compute_adherence(cid)
    streak = adherence.get('streak', 0)

    BADGE_DEFS = [
        ('first_checkin',  '??', 'First Check-In',    'Submitted your first check-in',         checkin_count >= 1),
        ('checkin_5',      '??', '5 Check-Ins',        'Submitted 5 check-ins',                  checkin_count >= 5),
        ('checkin_10',     '??', '10 Check-Ins',       'Submitted 10 check-ins',                 checkin_count >= 10),
        ('first_log',      '??', 'First Log',          'Logged your first training day',         log_count >= 1),
        ('log_7',          '??', '7-Day Streak',       'Trained 7 days in a row',                streak >= 7),
        ('log_30',         '??', '30-Day Streak',      'Trained 30 days in a row',               streak >= 30),
        ('first_photo',    '??', 'Progress Photo',     'Uploaded your first progress photo',     photo_count >= 1),
        ('photo_4',        '??', 'Photo Journey',      'Uploaded 4 progress photos',             photo_count >= 4),
        ('log_14',         '?', '2-Week Streak',      'Trained 14 days in a row',               streak >= 14),
    ]
    for bid, icon, name, desc, earned in BADGE_DEFS:
        badges.append({'id': bid, 'icon': icon, 'name': name, 'desc': desc, 'earned': earned})
    return jsonify(badges)

# -- MEAL CHECKLIST ------------------------------------------------------------
@app.route('/api/client/meal_checklist', methods=['GET'])
@client_login_required
def client_get_meal_checklist():
    if db is None:
        return jsonify({}), 200
    today = (datetime.now(timezone.utc) + _IST).strftime('%Y-%m-%d')
    doc = db['meal_checklist'].find_one({'client_id': session['client_id'], 'date': today})
    return jsonify({'checked': (doc or {}).get('checked', [])})

@app.route('/api/client/meal_checklist', methods=['POST'])
@client_login_required
def client_save_meal_checklist():
    if db is None:
        return jsonify({'error': 'DB unavailable'}), 500
    checked = (request.json or {}).get('checked', [])
    today = (datetime.now(timezone.utc) + _IST).strftime('%Y-%m-%d')
    db['meal_checklist'].update_one(
        {'client_id': session['client_id'], 'date': today},
        {'$set': {'client_id': session['client_id'], 'date': today, 'checked': checked}},
        upsert=True
    )
    return jsonify({'status': 'saved'})

# ── COMMUNITY ────────────────────────────────────────────────────────────────
@app.route('/community')
def community():
    cfg = get_config()
    member_count = users_col.count_documents({'role': 'client', 'active': True}) if users_col is not None else 0
    post_count   = community_col.count_documents({}) if community_col is not None else 0
    members = list(users_col.find(
        {'role': 'client', 'active': True},
        {'name': 1, 'avatar_url': 1}
    ).limit(12)) if users_col is not None else []
    for m in members:
        m['_id'] = str(m['_id'])
    return render_template(
        'community.html',
        cfg=cfg,
        member_count=member_count,
        members=members,
        post_count=post_count,      # ← new
    )

@app.route('/api/community/ping', methods=['POST'])
def community_ping():
    if community_col is None:
        return jsonify({'ok': True})
    uid = session.get('client_id') or request.remote_addr
    community_col.database['_presence'].update_one(
        {'_id': uid},
        {'$set': {'last_seen': datetime.now(timezone.utc)}},
        upsert=True,
    )
    return jsonify({'ok': True})

@app.route('/api/community/active')
def community_active_users():
    if community_col is None:
        return jsonify({'active': 0})
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=5)
    count = community_col.database['_presence'].count_documents(
        {'last_seen': {'$gte': cutoff}}
    )
    return jsonify({'active': count})

@app.route('/api/community/posts', methods=['GET'])
def community_get_posts():
    if community_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    try:
        skip = max(0, int(request.args.get('skip', 0)))
    except (ValueError, TypeError):
        skip = 0
    sort_by = request.args.get('sort', 'newest')
    try:
        total = community_col.count_documents({'hidden': {'$ne': True}})
        if sort_by == 'top':
            pipeline = [
                {'$match': {'hidden': {'$ne': True}}},
                {'$addFields': {'like_count': {'$size': {'$ifNull': ['$likes', []]}}}},
                {'$sort': {'like_count': -1, 'created': -1}},
                {'$skip': skip},
                {'$limit': 10},
            ]
            posts = list(community_col.aggregate(pipeline))
        else:
            posts = list(community_col.find({'hidden': {'$ne': True}}).sort('created', -1).skip(skip).limit(10))
        cid = session.get('client_id', '')
        saved_posts = set()
        if cid and users_col is not None:
            u = users_col.find_one({'_id': safe_oid(cid)}, {'saved_posts': 1})
            saved_posts = set((u or {}).get('saved_posts') or [])
        for p in posts:
            p['_id'] = str(p['_id'])
            raw_dt = p.get('created')
            p['created_iso'] = raw_dt.isoformat() + 'Z' if hasattr(raw_dt, 'isoformat') else ''
            p['created'] = to_ist(raw_dt)
            p['liked'] = cid in (p.get('likes') or [])
            p['like_count'] = len(p.get('likes') or [])
            p['reactions'] = p.get('reactions') or {}
            p['my_reaction'] = (p.get('reactors') or {}).get(cid)
            p['video_embed'] = p.get('video_embed') or ''
            p['video_platform'] = p.get('video_platform') or ''
            p['bookmarked'] = p['_id'] in saved_posts
            p.pop('likes', None)
            p.pop('reactors', None)
            for c in p.get('comments') or []:
                c['_id'] = str(c['_id'])
                raw_c = c.get('created')
                c['created_iso'] = raw_c.isoformat() + 'Z' if hasattr(raw_c, 'isoformat') else ''
                c['created'] = to_ist(raw_c)
        return jsonify({'posts': posts, 'total': total})
    except Exception as e:
        logger.error('community_get_posts error: %s', e)
        return jsonify({'error': 'Server error'}), 500

@app.route('/api/community/posts', methods=['POST'])
@client_login_required
@limiter.limit('20 per hour')
def community_create_post():
    if community_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    try:
        video_embed, video_platform = None, None
        if request.content_type and 'multipart' in request.content_type:
            text = s((request.form.get('text') or ''), 1000)
            image_url = None
            file = request.files.get('image')
            if file and file.filename:
                image_url, err = _handle_upload(file)
                if err:
                    return jsonify({'error': err}), 400
        else:
            body = request.get_json(silent=True) or {}
            text = s(body.get('text', ''), 1000)
            image_url = None
            raw_video = s(body.get('video_url', ''), 300)
            video_embed, video_platform = parse_video_url(raw_video)
        if not text and not image_url and not video_embed:
            return jsonify({'error': 'Post cannot be empty'}), 400
        cid = session.get('client_id')
        if not cid:
            return jsonify({'error': 'Not authenticated'}), 401
        user = users_col.find_one({'_id': safe_oid(cid)}, {'name': 1, 'avatar_url': 1}) if users_col is not None else None
        result = community_col.insert_one({
            'client_id':   cid,
            'author_name': (user or {}).get('name', session.get('client_name', 'Member')),
            'avatar_url':  (user or {}).get('avatar_url', ''),
            'text':          text,
            'image_url':     image_url,
            'video_embed':   video_embed,
            'video_platform': video_platform,
            'likes':         [],
            'comments':    [],
            'created':     datetime.now(timezone.utc),
        })
        # notify @mentions in post text
        for uid in _resolve_mentions(text):
            if uid != cid:
                poster_name = (user or {}).get('name', session.get('client_name', 'Member'))
                _push_notify(uid, f'👋 {poster_name} mentioned you', text[:80], '/community', 'mention')
        return jsonify({'status': 'posted', '_id': str(result.inserted_id)})
    except Exception as e:
        logger.exception('community_create_post error: %s', e)
        return jsonify({'error': 'Server error'}), 500

_MENTION_RE = re.compile(r'@(\w+)')

def _resolve_mentions(text):
    """Return list of client_ids whose name matches @mention tokens in text."""
    if not text or users_col is None:
        return []
    tokens = {t.lower() for t in _MENTION_RE.findall(text)}
    if not tokens:
        return []
    notified = []
    for tok in tokens:
        user = users_col.find_one(
            {'role': 'client', 'active': True,
             'name': re.compile(r'^' + re.escape(tok), re.IGNORECASE)},
            {'_id': 1}
        )
        if user:
            notified.append(str(user['_id']))
    return notified

@app.route('/api/community/posts/<pid>/like', methods=['POST'])
@client_login_required
def community_like_post(pid):
    if community_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(pid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    cid = session['client_id']
    post = community_col.find_one({'_id': oid}, {'likes': 1, 'client_id': 1})
    if not post:
        return jsonify({'error': 'Not found'}), 404
    likes = post.get('likes') or []
    if cid in likes:
        community_col.update_one({'_id': oid}, {'$pull': {'likes': cid}})
        liked = False
        count = len(likes) - 1
    else:
        community_col.update_one({'_id': oid}, {'$addToSet': {'likes': cid}})
        liked = True
        count = len(likes) + 1
        author_id = post.get('client_id')
        if author_id and author_id != cid:
            liker_name = session.get('client_name', 'Someone')
            _push_notify(author_id, '❤️ New Like', f'{liker_name} liked your post', '/community', 'like')
    return jsonify({'liked': liked, 'like_count': count})

@app.route('/api/community/posts/<pid>/react', methods=['POST'])
@client_login_required
@limiter.limit('60 per hour')
def community_react_post(pid):
    if community_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(pid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    emoji = s((request.json or {}).get('emoji', ''), 10)
    VALID = ['🔥', '💪', '👏', '❤️']
    if emoji not in VALID:
        return jsonify({'error': 'Invalid emoji'}), 400
    cid = session['client_id']
    post = community_col.find_one({'_id': oid}, {'reactions': 1, 'reactors': 1})
    if not post:
        return jsonify({'error': 'Not found'}), 404
    reactions = post.get('reactions') or {}
    reactor_key = f'reactors.{cid}'
    existing = (post.get('reactors') or {}).get(cid)
    if existing == emoji:
        # toggle off
        community_col.update_one({'_id': oid}, {
            '$inc': {f'reactions.{emoji}': -1},
            '$unset': {reactor_key: ''},
        })
        reactions[emoji] = max(0, reactions.get(emoji, 1) - 1)
        my_reaction = None
    else:
        update = {'$set': {reactor_key: emoji}, '$inc': {f'reactions.{emoji}': 1}}
        if existing:
            update['$inc'][f'reactions.{existing}'] = -1
        community_col.update_one({'_id': oid}, update)
        if existing:
            reactions[existing] = max(0, reactions.get(existing, 1) - 1)
        reactions[emoji] = reactions.get(emoji, 0) + 1
        my_reaction = emoji
    return jsonify({'reactions': reactions, 'my_reaction': my_reaction})

@app.route('/api/community/posts/<pid>/comments', methods=['POST'])
@client_login_required
@limiter.limit('30 per hour')
def community_add_comment(pid):
    if community_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(pid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    body = request.json or {}
    text = s(body.get('text', ''), 500)
    if not text:
        return jsonify({'error': 'Comment cannot be empty'}), 400
    reply_to = s(body.get('reply_to', ''), 100)   # optional: comment _id being replied to
    reply_to_name = s(body.get('reply_to_name', ''), 100)
    cid = session['client_id']
    user = users_col.find_one({'_id': safe_oid(cid)}, {'name': 1, 'avatar_url': 1}) if users_col is not None else None
    commenter_name = (user or {}).get('name', session.get('client_name', 'Member'))
    comment = {
        '_id':           ObjectId(),
        'client_id':     cid,
        'author_name':   commenter_name,
        'avatar_url':    (user or {}).get('avatar_url', ''),
        'text':          text,
        'reply_to':      reply_to,
        'reply_to_name': reply_to_name,
        'created':       datetime.now(timezone.utc),
    }
    post = community_col.find_one({'_id': oid}, {'client_id': 1, 'text': 1})
    community_col.update_one({'_id': oid}, {'$push': {'comments': comment}})
    # notify post author
    if post and post.get('client_id') and post['client_id'] != cid:
        _push_notify(post['client_id'], '💬 New Comment', f'{commenter_name} commented on your post', '/community', 'comment')
    # notify @mentions in comment text
    for uid in _resolve_mentions(text):
        if uid != cid:
            _push_notify(uid, f'💬 {commenter_name} mentioned you', text[:80], '/community', 'mention')
    comment['_id'] = str(comment['_id'])
    comment['created_iso'] = comment['created'].isoformat() + 'Z'
    comment['created'] = to_ist(comment['created'])
    return jsonify({'status': 'commented', 'comment': comment})

@app.route('/api/community/posts/<pid>/bookmark', methods=['POST'])
@client_login_required
def community_bookmark_post(pid):
    if community_col is None or users_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(pid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    if not community_col.find_one({'_id': oid}):
        return jsonify({'error': 'Not found'}), 404
    cid = session['client_id']
    user = users_col.find_one({'_id': safe_oid(cid)}, {'saved_posts': 1})
    saved = user.get('saved_posts') or [] if user else []
    if pid in saved:
        users_col.update_one({'_id': safe_oid(cid)}, {'$pull': {'saved_posts': pid}})
        return jsonify({'bookmarked': False})
    else:
        users_col.update_one({'_id': safe_oid(cid)}, {'$addToSet': {'saved_posts': pid}})
        return jsonify({'bookmarked': True})

@app.route('/api/community/saved')
@client_login_required
def community_get_saved():
    if community_col is None or users_col is None:
        return jsonify({'posts': []})
    cid = session['client_id']
    user = users_col.find_one({'_id': safe_oid(cid)}, {'saved_posts': 1})
    saved_ids = (user or {}).get('saved_posts') or []
    if not saved_ids:
        return jsonify({'posts': []})
    oids = [safe_oid(pid) for pid in saved_ids if safe_oid(pid)]
    posts = list(community_col.find({'_id': {'$in': oids}, 'hidden': {'$ne': True}}).sort('created', -1))
    saved_set = set(saved_ids)
    for p in posts:
        p['_id'] = str(p['_id'])
        raw_dt = p.get('created')
        p['created_iso'] = raw_dt.isoformat() + 'Z' if hasattr(raw_dt, 'isoformat') else ''
        p['created'] = to_ist(raw_dt)
        p['liked'] = cid in (p.get('likes') or [])
        p['like_count'] = len(p.get('likes') or [])
        p['reactions'] = p.get('reactions') or {}
        p['my_reaction'] = (p.get('reactors') or {}).get(cid)
        p['video_embed'] = p.get('video_embed') or ''
        p['bookmarked'] = True
        p.pop('likes', None)
        p.pop('reactors', None)
        for c in p.get('comments') or []:
            c['_id'] = str(c['_id'])
            raw_c = c.get('created')
            c['created_iso'] = raw_c.isoformat() + 'Z' if hasattr(raw_c, 'isoformat') else ''
            c['created'] = to_ist(raw_c)
    return jsonify({'posts': posts})

@app.route('/api/community/posts/<pid>', methods=['DELETE'])
@client_login_required
def community_delete_post(pid):
    if community_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(pid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    community_col.delete_one({'_id': oid, 'client_id': session['client_id']})
    return jsonify({'status': 'deleted'})

# ── ADMIN API — COMMUNITY MODERATION ─────────────────────────────────────────
@app.route('/api/admin/community/posts')
@login_required
def admin_get_community_posts():
    if community_col is None:
        return jsonify([]), 500
    try:
        skip = max(0, int(request.args.get('skip', 0)))
    except (ValueError, TypeError):
        skip = 0
    try:
        page = max(0, int(request.args.get('page', 0)))
        skip = page * 20
    except (ValueError, TypeError):
        skip = 0
    posts = list(community_col.find({}).sort('created', -1).skip(skip).limit(20))
    total = community_col.count_documents({})
    for p in posts:
        p['_id'] = str(p['_id'])
        p['created'] = to_ist(p.get('created'))
        p['likes'] = p.get('likes') or []
        p['comments'] = p.get('comments') or []
    has_more = (skip + 20) < total
    return jsonify({'posts': posts, 'total': total, 'has_more': has_more})

@app.route('/api/admin/community/posts/<pid>', methods=['DELETE'])
@login_required
def admin_delete_community_post(pid):
    if community_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(pid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    community_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

@app.route('/api/admin/community/posts/<pid>/hide', methods=['POST'])
@login_required
def admin_hide_community_post(pid):
    if community_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(pid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    d = request.json or {}
    hidden = bool(d.get('hidden', True))
    community_col.update_one({'_id': oid}, {'$set': {'hidden': hidden}})
    return jsonify({'status': 'ok', 'hidden': hidden})

# ── CLIENT API — NOTIFICATION HISTORY ────────────────────────────────────────
@app.route('/api/client/notifications')
@client_login_required
def client_get_notifications():
    if db is None:
        return jsonify({'items': [], 'unread_count': 0})
    cid = session['client_id']
    try:
        limit = max(1, min(100, int(request.args.get('limit', 30))))
    except (ValueError, TypeError):
        limit = 30
    unread_only = request.args.get('unread_only') == 'true'
    query = {'client_id': cid}
    if unread_only:
        query['read'] = False
    items = list(db['notifications'].find(query).sort('created', -1).limit(limit))
    for i in items:
        i['_id'] = str(i['_id'])
        i['created'] = to_ist(i.get('created'))
    unread_count = db['notifications'].count_documents({'client_id': cid, 'read': False})
    return jsonify({'items': items, 'unread_count': unread_count})

@app.route('/api/client/notifications/<nid>/read', methods=['POST'])
@client_login_required
def client_mark_notification_read(nid):
    if db is None:
        return jsonify({'ok': True})
    oid = safe_oid(nid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    db['notifications'].update_one(
        {'_id': oid, 'client_id': session['client_id']},
        {'$set': {'read': True}}
    )
    return jsonify({'status': 'ok'})

@app.route('/api/client/notifications/read_all', methods=['POST'])
@client_login_required
def client_mark_all_notifications_read():
    if db is None:
        return jsonify({'ok': True})
    db['notifications'].update_many(
        {'client_id': session['client_id'], 'read': False},
        {'$set': {'read': True}}
    )
    return jsonify({'status': 'ok'})

@app.route('/api/client/notifications/unread_count')
@client_login_required
def client_notification_unread_count():
    if db is None:
        return jsonify({'count': 0})
    count = db['notifications'].count_documents(
        {'client_id': session['client_id'], 'read': False}
    )
    return jsonify({'count': count})

# ── BUG REPORTS ──────────────────────────────────────────────────────────────
@app.route('/bug-report')
def bug_report():
    return render_template('bug_report.html', cfg=get_config())

@app.route('/api/bugs', methods=['POST'])
@limiter.limit('5 per hour')
def submit_bug():
    if bugs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    d = request.json or {}
    name = s(d.get('name', ''), 100)
    desc = s(d.get('description', ''), 2000)
    page = s(d.get('page', ''), 200)
    if not name or not desc or not page:
        return jsonify({'error': 'Name, page and description are required'}), 400
    bug_type = s(d.get('bug_type', 'other'), 30)
    severity = s(d.get('severity', 'low'), 20)
    if severity not in ('low', 'medium', 'high', 'critical'):
        severity = 'low'
    bugs_col.insert_one({
        'name':        name,
        'email':       s(d.get('email', ''), 200),
        'page':        page,
        'bug_type':    bug_type,
        'description': desc,
        'severity':    severity,
        'status':      'open',
        'admin_action': '',
        'date':        datetime.now(timezone.utc),
    })
    _push_notify('admin', '🐛 New Bug Report',
                 f'{name} reported a {severity} issue on {page}: {desc[:60]}',
                 '/admin', 'bug')
    return jsonify({'status': 'submitted'})

@app.route('/api/bugs', methods=['GET'])
def get_bugs_public():
    if bugs_col is None:
        return jsonify({'bugs': [], 'total': 0})
    try:
        skip  = max(0, int(request.args.get('skip', 0)))
        limit = min(20, max(1, int(request.args.get('limit', 10))))
    except (ValueError, TypeError):
        skip, limit = 0, 10
    status_filter = request.args.get('status', '')
    query = {}
    if status_filter in ('open', 'in_progress', 'resolved', 'closed'):
        query['status'] = status_filter
    total = bugs_col.count_documents(query)
    items = list(bugs_col.find(query, {'email': 0}).sort('date', -1).skip(skip).limit(limit))
    for i in items:
        i['_id']  = str(i['_id'])
        i['date'] = to_ist(i.get('date'))
    return jsonify({'bugs': items, 'total': total})

@app.route('/api/admin/bugs', methods=['GET'])
@login_required
def admin_get_bugs():
    if bugs_col is None:
        return jsonify([]), 500
    items = list(bugs_col.find({}).sort('date', -1))
    for i in items:
        i['_id']  = str(i['_id'])
        i['date'] = to_ist(i.get('date'))
    return jsonify(items)

@app.route('/api/admin/bugs/<bid>', methods=['POST'])
@login_required
def admin_update_bug(bid):
    if bugs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(bid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    d = request.json or {}
    status = s(d.get('status', ''), 20)
    if status not in ('open', 'in_progress', 'resolved', 'closed'):
        return jsonify({'error': 'Invalid status'}), 400
    action = s(d.get('admin_action', ''), 1000)
    bugs_col.update_one({'_id': oid}, {'$set': {
        'status':       status,
        'admin_action': action,
        'updated':      datetime.now(timezone.utc),
    }})
    return jsonify({'status': 'updated'})

@app.route('/api/admin/bugs/<bid>', methods=['DELETE'])
@login_required
def admin_delete_bug(bid):
    if bugs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(bid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    bugs_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

# ── LEGAL & UTILITY PAGES ────────────────────────────────────────────────
@app.route('/privacy')
def privacy():
    return render_template('privacy.html', cfg=get_config())

@app.route('/terms')
def terms():
    return render_template('terms.html', cfg=get_config())

@app.errorhandler(404)
def page_not_found(e):
    return render_template('404.html', cfg=get_config()), 404

@app.route('/robots.txt')
def robots_txt():
    lines = [
        'User-agent: *',
        'Allow: /',
        'Disallow: /admin',
        'Disallow: /api/',
        'Disallow: /client/',
        f'Sitemap: {request.url_root}sitemap.xml',
    ]
    return '\n'.join(lines), 200, {'Content-Type': 'text/plain; charset=utf-8'}

@app.route('/sitemap.xml')
def sitemap_xml():
    base = request.url_root.rstrip('/')
    static_urls = [
        ('/', '1.0', 'daily'),
        ('/about', '0.8', 'monthly'),
        ('/services', '0.9', 'monthly'),
        ('/transformations', '0.8', 'weekly'),
        ('/gallery', '0.7', 'weekly'),
        ('/blog', '0.8', 'daily'),
        ('/contact', '0.9', 'monthly'),
        ('/community', '0.6', 'weekly'),
        ('/privacy', '0.3', 'yearly'),
        ('/terms', '0.3', 'yearly'),
    ]
    urls = []
    for path, priority, freq in static_urls:
        urls.append(
            f'  <url>\n'
            f'    <loc>{base}{path}</loc>\n'
            f'    <changefreq>{freq}</changefreq>\n'
            f'    <priority>{priority}</priority>\n'
            f'  </url>'
        )
    if blogs_col is not None:
        for post in blogs_col.find({'published': True}, {'_id': 1, 'date': 1}):
            date_str = post['date'].strftime('%Y-%m-%d') if post.get('date') else ''
            urls.append(
                f'  <url>\n'
                f'    <loc>{base}/blog/{post["_id"]}</loc>\n'
                + (f'    <lastmod>{date_str}</lastmod>\n' if date_str else '') +
                f'    <changefreq>monthly</changefreq>\n'
                f'    <priority>0.6</priority>\n'
                f'  </url>'
            )
    xml = '<?xml version="1.0" encoding="UTF-8"?>\n'
    xml += '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
    xml += '\n'.join(urls)
    xml += '\n</urlset>'
    return xml, 200, {'Content-Type': 'application/xml; charset=utf-8'}

# ═══════════════════════════════════════════════════════════════════════════════
# GYM FEATURES — MEMBERSHIP PLANS, SUBSCRIPTIONS, WALK-INS, GUEST INVOICES
# ═══════════════════════════════════════════════════════════════════════════════

# ── ADMIN — MEMBERSHIP PLANS ─────────────────────────────────────────────────

@app.route('/api/admin/gym/plans', methods=['GET'])
@login_required
def admin_get_gym_plans():
    if gym_plans_col is None:
        return jsonify([]), 200
    docs = list(gym_plans_col.find({}).sort('created', -1))
    for d in docs:
        d['_id'] = str(d['_id'])
    return jsonify(docs)

@app.route('/api/admin/gym/plans', methods=['POST'])
@login_required
def admin_add_gym_plan():
    if gym_plans_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    b = request.json or {}
    name        = s(b.get('name', ''), 200)
    price       = b.get('price', 0)
    duration    = b.get('duration_days', 30)
    description = s(b.get('description', ''), 500)
    session_limit = b.get('session_limit', None)  # None = unlimited
    if not name or not price:
        return jsonify({'error': 'name and price required'}), 400
    doc = {
        'name':          name,
        'price':         float(price),
        'duration_days': int(duration),
        'description':   description,
        'session_limit': int(session_limit) if session_limit else None,
        'active':        True,
        'created':       datetime.now(timezone.utc),
    }
    res = gym_plans_col.insert_one(doc)
    doc['_id'] = str(res.inserted_id)
    return jsonify(doc), 201

@app.route('/api/admin/gym/plans/<pid>', methods=['PUT'])
@login_required
def admin_update_gym_plan(pid):
    if gym_plans_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(pid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    b = request.json or {}
    upd = {}
    if 'name'          in b: upd['name']          = s(b['name'], 200)
    if 'price'         in b: upd['price']          = float(b['price'])
    if 'duration_days' in b: upd['duration_days']  = int(b['duration_days'])
    if 'description'   in b: upd['description']    = s(b['description'], 500)
    if 'session_limit' in b: upd['session_limit']  = int(b['session_limit']) if b['session_limit'] else None
    if 'active'        in b: upd['active']          = bool(b['active'])
    gym_plans_col.update_one({'_id': oid}, {'$set': upd})
    return jsonify({'status': 'updated'})

@app.route('/api/admin/gym/plans/<pid>', methods=['DELETE'])
@login_required
def admin_delete_gym_plan(pid):
    if gym_plans_col is None or gym_subs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(pid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    
    # Check if plan is assigned to any subscriptions
    plan_id_str = str(oid)
    assigned_count = gym_subs_col.count_documents({'plan_id': plan_id_str})
    if assigned_count > 0:
        return jsonify({
            'error': 'Cannot delete plan',
            'message': f'This plan is assigned to {assigned_count} subscription(s). Remove or update those subscriptions first.'
        }), 400
    
    gym_plans_col.delete_one({'_id': oid})
    logger.info(f'Deleted gym plan {pid}')
    return jsonify({'status': 'deleted'})

# ── ADMIN — MEMBER SUBSCRIPTIONS ─────────────────────────────────────────────

@app.route('/api/admin/gym/subscriptions', methods=['GET'])
@login_required
def admin_get_gym_subs():
    if gym_subs_col is None:
        return jsonify([]), 200
    docs = list(gym_subs_col.find({}).sort('start_date', -1))
    for d in docs:
        d['_id'] = str(d['_id'])
    return jsonify(docs)

@app.route('/api/admin/gym/subscriptions/expiring', methods=['GET'])
@login_required
def admin_get_expiring_subs():
    """Get memberships expiring in the next 7 days."""
    if gym_subs_col is None:
        return jsonify([]), 200
    today = datetime.now(timezone.utc).strftime('%Y-%m-%d')
    warn_date = (datetime.now(timezone.utc) + timedelta(days=7)).strftime('%Y-%m-%d')
    docs = list(gym_subs_col.find({
        'status': 'active',
        'end_date': {'$gte': today, '$lte': warn_date}
    }).sort('end_date', 1))
    for d in docs:
        d['_id'] = str(d['_id'])
        # Calculate days remaining
        end_dt = datetime.strptime(d['end_date'], '%Y-%m-%d')
        today_dt = datetime.strptime(today, '%Y-%m-%d')
        d['days_remaining'] = (end_dt - today_dt).days
    return jsonify(docs)

@app.route('/api/admin/gym/subscriptions', methods=['POST'])
@login_required
def admin_add_gym_sub():
    if gym_subs_col is None or gym_plans_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    b = request.json or {}
    client_id   = s(b.get('client_id', ''), 100)
    client_name = s(b.get('client_name', ''), 200)
    plan_id     = s(b.get('plan_id', ''), 100)
    start_date  = s(b.get('start_date', ''), 20) or datetime.now(timezone.utc).strftime('%Y-%m-%d')
    notes       = s(b.get('notes', ''), 500)
    conflict_action = s(b.get('conflict_action', ''), 20)  # 'replace', 'extend', or empty
    
    if not client_id or not plan_id:
        return jsonify({'error': 'client_id and plan_id required'}), 400
    
    # Check for existing active subscription
    existing_active = gym_subs_col.find_one({'client_id': client_id, 'status': 'active'})
    
    if existing_active and not conflict_action:
        # Return conflict error with existing subscription details
        existing_active['_id'] = str(existing_active['_id'])
        return jsonify({
            'error': 'conflict',
            'message': 'Client already has an active subscription',
            'existing_subscription': existing_active
        }), 409
    
    plan = gym_plans_col.find_one({'_id': safe_oid(plan_id)})
    if not plan:
        return jsonify({'error': 'Plan not found'}), 404
    
    start_dt   = datetime.strptime(start_date, '%Y-%m-%d')
    end_dt     = start_dt + timedelta(days=plan['duration_days'])
    
    # Handle conflict actions
    if existing_active:
        if conflict_action == 'replace':
            # Cancel old subscription
            gym_subs_col.update_one(
                {'_id': existing_active['_id']},
                {'$set': {'status': 'cancelled', 'cancelled_reason': 'Replaced with new subscription'}}
            )
            logger.info(f'Cancelled subscription {existing_active["_id"]} for client {client_id} (replaced)')
        
        elif conflict_action == 'extend':
            # Extend existing subscription instead of creating new one
            new_end_dt = datetime.strptime(existing_active['end_date'], '%Y-%m-%d') + timedelta(days=plan['duration_days'])
            gym_subs_col.update_one(
                {'_id': existing_active['_id']},
                {'$set': {
                    'end_date': new_end_dt.strftime('%Y-%m-%d'),
                    'notes': existing_active.get('notes', '') + f'\n[Extended by {plan["duration_days"]} days on {start_date}]'
                }}
            )
            existing_active['_id'] = str(existing_active['_id'])
            existing_active['end_date'] = new_end_dt.strftime('%Y-%m-%d')
            _push_notify(client_id, '🏋️ Membership Extended',
                         f'Your membership has been extended until {new_end_dt.strftime("%d %b %Y")}',
                         '/client/dashboard', 'membership')
            logger.info(f'Extended subscription {existing_active["_id"]} for client {client_id}')
            return jsonify(existing_active), 200
    
    # Create new subscription
    doc = {
        'client_id':    client_id,
        'client_name':  client_name,
        'plan_id':      plan_id,
        'plan_name':    plan['name'],
        'plan_price':   plan['price'],
        'duration_days':plan['duration_days'],
        'session_limit':plan.get('session_limit'),
        'start_date':   start_date,
        'end_date':     end_dt.strftime('%Y-%m-%d'),
        'status':       'active',
        'payment_status': s(b.get('payment_status', 'unpaid'), 50),
        'payment_method': s(b.get('payment_method', ''), 100),
        'notes':        notes,
        'created':      datetime.now(timezone.utc),
    }
    res = gym_subs_col.insert_one(doc)
    doc['_id'] = str(res.inserted_id)
    _push_notify(client_id, '🏋️ Membership Activated',
                 f'{plan["name"]} membership is now active until {end_dt.strftime("%d %b %Y")}',
                 '/client/dashboard', 'membership')
    logger.info(f'Created new subscription {doc["_id"]} for client {client_id}')
    return jsonify(doc), 201

@app.route('/api/admin/gym/subscriptions/<sid>', methods=['PUT'])
@login_required
def admin_update_gym_sub(sid):
    if gym_subs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(sid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    b = request.json or {}
    upd = {}
    if 'status'          in b: upd['status']          = s(b['status'], 50)
    if 'payment_status'  in b: upd['payment_status']  = s(b['payment_status'], 50)
    if 'payment_method'  in b: upd['payment_method']  = s(b['payment_method'], 100)
    if 'end_date'        in b: 
        upd['end_date'] = s(b['end_date'], 20)
        # Reset expiry notification flags when end_date is extended
        upd['expiry_notif_7d'] = False
        upd['expiry_notif_3d'] = False
        upd['expiry_notif_1d'] = False
        upd['expired_notif_sent'] = False
    if 'notes'           in b: upd['notes']            = s(b['notes'], 500)
    gym_subs_col.update_one({'_id': oid}, {'$set': upd})
    logger.info(f'Updated subscription {sid}')
    return jsonify({'status': 'updated'})

@app.route('/api/admin/gym/subscriptions/<sid>', methods=['DELETE'])
@login_required
def admin_delete_gym_sub(sid):
    if gym_subs_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(sid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    gym_subs_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

@app.route('/api/admin/gym/subscriptions/client/<client_id>', methods=['GET'])
@login_required
def admin_get_client_subscription_history(client_id):
    """Get all subscriptions for a specific client (subscription history)"""
    if gym_subs_col is None:
        return jsonify([]), 200
    subs = list(gym_subs_col.find({'client_id': client_id}).sort('start_date', -1))
    for s in subs:
        s['_id'] = str(s['_id'])
    return jsonify(subs)

# ── CLIENT — MEMBERSHIP ───────────────────────────────────────────────────────

@app.route('/api/client/gym/membership', methods=['GET'])
@client_login_required
def client_get_membership():
    if gym_subs_col is None:
        return jsonify(None), 200
    cid = session.get('client_id')
    # Return the most recent active (or most recent) subscription
    sub = gym_subs_col.find_one(
        {'client_id': cid, 'status': 'active'},
        sort=[('start_date', -1)]
    )
    if not sub:
        sub = gym_subs_col.find_one({'client_id': cid}, sort=[('start_date', -1)])
    if not sub:
        return jsonify(None), 200
    sub['_id'] = str(sub['_id'])
    return jsonify(sub)

# ── ADMIN — WALK-IN LOG ───────────────────────────────────────────────────────

@app.route('/api/admin/gym/walkins', methods=['GET'])
@login_required
def admin_get_walkins():
    if gym_walkins_col is None:
        return jsonify([]), 200
    limit = int(request.args.get('limit', 100))
    skip  = int(request.args.get('skip', 0))
    date_filter = request.args.get('date', '')
    start_date = request.args.get('start_date', '')
    end_date = request.args.get('end_date', '')
    
    query = {}
    if date_filter:
        query['date'] = date_filter
    elif start_date and end_date:
        # Date range filter
        query['date'] = {'$gte': start_date, '$lte': end_date}
    elif start_date:
        query['date'] = {'$gte': start_date}
    elif end_date:
        query['date'] = {'$lte': end_date}
    
    docs = list(gym_walkins_col.find(query).sort('checkin_time', -1).skip(skip).limit(limit))
    for d in docs:
        d['_id'] = str(d['_id'])
        d['checkin_time'] = to_ist(d.get('checkin_time'))
    return jsonify(docs)

@app.route('/api/admin/gym/walkins', methods=['POST'])
@login_required
def admin_log_walkin():
    if gym_walkins_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    b = request.json or {}
    entry_type  = s(b.get('entry_type', 'member'), 50)   # member / guest / day_pass
    client_id   = s(b.get('client_id', ''), 100)
    client_name = s(b.get('client_name', ''), 200)
    guest_name  = s(b.get('guest_name', ''), 200)
    guest_phone = s(b.get('guest_phone', ''), 50)
    notes       = s(b.get('notes', ''), 300)
    
    # Auto-fetch client name from database if not provided (for QR scan)
    if entry_type == 'member' and client_id and not client_name and users_col is not None:
        oid = safe_oid(client_id)
        if oid:
            user = users_col.find_one({'_id': oid}, {'name': 1})
            if user:
                client_name = user.get('name', '')
    
    now = datetime.now(timezone.utc)
    doc = {
        'entry_type':   entry_type,
        'client_id':    client_id,
        'client_name':  client_name,
        'guest_name':   guest_name,
        'guest_phone':  guest_phone,
        'checkin_time': now,
        'date':         now.strftime('%Y-%m-%d'),
        'notes':        notes,
        'logged_by':    'admin',
    }
    res = gym_walkins_col.insert_one(doc)
    doc['_id'] = str(res.inserted_id)
    doc['checkin_time'] = to_ist(now)
    return jsonify(doc), 201

@app.route('/api/admin/gym/walkins/<wid>', methods=['DELETE'])
@login_required
def admin_delete_walkin(wid):
    if gym_walkins_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(wid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    gym_walkins_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

# ── CLIENT — SELF CHECK-IN (WALK-IN) ─────────────────────────────────────────

@app.route('/api/client/gym/checkin', methods=['POST'])
@client_login_required
@limiter.limit('10 per hour')
def client_gym_checkin():
    if gym_walkins_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    cid  = session.get('client_id')
    if not cid:
        return jsonify({'error': 'Client ID not found'}), 400
    
    user = None
    name = ''
    if users_col:
        oid = safe_oid(cid)
        if oid:
            user = users_col.find_one({'_id': oid})
            if user:
                name = user.get('name', '')
    
    now  = datetime.now(timezone.utc)
    today = now.strftime('%Y-%m-%d')
    # Prevent duplicate check-in on the same day
    existing = gym_walkins_col.find_one({'client_id': cid, 'date': today, 'logged_by': 'client'})
    if existing:
        return jsonify({'error': 'Already checked in today'}), 400
    doc = {
        'entry_type':   'member',
        'client_id':    cid,
        'client_name':  name,
        'guest_name':   '',
        'guest_phone':  '',
        'checkin_time': now,
        'date':         today,
        'notes':        '',
        'logged_by':    'client',
    }
    try:
        res = gym_walkins_col.insert_one(doc)
        return jsonify({'status': 'checked_in', 'date': today, '_id': str(res.inserted_id)}), 201
    except Exception as e:
        logger.error(f'Client check-in failed: {e}')
        return jsonify({'error': 'Check-in failed'}), 500

@app.route('/api/client/gym/checkin_history', methods=['GET'])
@client_login_required
def client_gym_checkin_history():
    if gym_walkins_col is None:
        return jsonify([]), 200
    cid  = session.get('client_id')
    docs = list(gym_walkins_col.find({'client_id': cid}).sort('checkin_time', -1).limit(60))
    for d in docs:
        d['_id'] = str(d['_id'])
        d['checkin_time'] = to_ist(d.get('checkin_time'))
    return jsonify(docs)

# ── ADMIN — GUEST / DAY-PASS INVOICES ────────────────────────────────────────

@app.route('/api/admin/gym/guest_invoices', methods=['GET'])
@login_required
def admin_get_guest_invoices():
    if gym_guest_inv_col is None:
        return jsonify([]), 200
    docs = list(gym_guest_inv_col.find({}).sort('created', -1))
    for d in docs:
        d['_id'] = str(d['_id'])
    return jsonify(docs)

@app.route('/api/admin/gym/guest_invoices', methods=['POST'])
@login_required
def admin_create_guest_invoice():
    if gym_guest_inv_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    b = request.json or {}
    guest_name  = s(b.get('guest_name', ''), 200)
    guest_phone = s(b.get('guest_phone', ''), 50)
    amount      = b.get('amount', 0)
    purpose     = s(b.get('purpose', 'Day Pass'), 200)
    notes       = s(b.get('notes', ''), 500)
    if not guest_name or not amount:
        return jsonify({'error': 'guest_name and amount required'}), 400
    
    now = datetime.now(timezone.utc)
    today = now.strftime('%Y-%m-%d')
    
    # Create invoice
    doc = {
        'guest_name':  guest_name,
        'guest_phone': guest_phone,
        'amount':      float(amount),
        'purpose':     purpose,
        'notes':       notes,
        'status':      'unpaid',
        'created':     today,
    }
    res = gym_guest_inv_col.insert_one(doc)
    doc['_id'] = str(res.inserted_id)
    
    # Auto-log walk-in entry for this guest
    if gym_walkins_col:
        walkin_doc = {
            'entry_type':   'day_pass' if 'day pass' in purpose.lower() else 'guest',
            'client_id':    '',
            'client_name':  '',
            'guest_name':   guest_name,
            'guest_phone':  guest_phone,
            'checkin_time': now,
            'date':         today,
            'notes':        f'Auto-logged from invoice: {purpose}',
            'logged_by':    'admin',
        }
        try:
            gym_walkins_col.insert_one(walkin_doc)
            logger.info(f'Auto-logged walk-in for guest invoice: {guest_name}')
        except Exception as e:
            logger.warning(f'Failed to auto-log walk-in for guest invoice: {e}')
    
    return jsonify(doc), 201

@app.route('/api/admin/gym/guest_invoices/<iid>/mark_paid', methods=['POST'])
@login_required
def admin_mark_guest_invoice_paid(iid):
    if gym_guest_inv_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(iid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    b = request.json or {}
    gym_guest_inv_col.update_one({'_id': oid}, {'$set': {
        'status':          'paid',
        'paid_date':       datetime.now(timezone.utc).strftime('%Y-%m-%d'),
        'payment_method':  s(b.get('method', 'Cash'), 50),
    }})
    return jsonify({'status': 'updated'})

@app.route('/api/admin/gym/guest_invoices/<iid>', methods=['DELETE'])
@login_required
def admin_delete_guest_invoice(iid):
    if gym_guest_inv_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(iid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    gym_guest_inv_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

# ── GYM ANNOUNCEMENTS ─────────────────────────────────────────────────────────

@app.route('/api/admin/gym/announcements', methods=['GET'])
@login_required
def admin_get_gym_announcements():
    if gym_announcements_col is None:
        return jsonify([]), 200
    docs = list(gym_announcements_col.find({}).sort('created', -1))
    for d in docs:
        d['_id'] = str(d['_id'])
        d['created'] = to_ist(d.get('created'))
    return jsonify(docs)

@app.route('/api/admin/gym/announcements', methods=['POST'])
@login_required
def admin_create_gym_announcement():
    if gym_announcements_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    b = request.json or {}
    title = s(b.get('title', ''), 200)
    message = s(b.get('message', ''), 2000)
    ann_type = s(b.get('type', 'info'), 50)  # info, warning, urgent, holiday
    active = bool(b.get('active', True))
    
    if not title:
        return jsonify({'error': 'Title required'}), 400
    
    doc = {
        'title':   title,
        'message': message,
        'type':    ann_type,
        'active':  active,
        'created': datetime.now(timezone.utc),
    }
    res = gym_announcements_col.insert_one(doc)
    doc['_id'] = str(res.inserted_id)
    doc['created'] = to_ist(doc['created'])
    
    # Send push notification to all gym members
    if active and users_col is not None and gym_subs_col is not None:
        # Get all clients with active gym subscriptions
        active_members = gym_subs_col.find({'status': 'active'}, {'client_id': 1})
        member_ids = set(sub.get('client_id') for sub in active_members if sub.get('client_id'))
        
        icon_map = {'info': 'ℹ️', 'warning': '⚠️', 'urgent': '🚨', 'holiday': '🎉'}
        icon = icon_map.get(ann_type, '📢')
        
        for client_id in member_ids:
            _push_notify(client_id, f'{icon} Gym: {title}', message[:100], '/client/dashboard', 'gym_announcement')
        
        logger.info(f'Sent gym announcement to {len(member_ids)} active members')
    
    return jsonify(doc), 201

@app.route('/api/admin/gym/announcements/<aid>', methods=['PUT'])
@login_required
def admin_update_gym_announcement(aid):
    if gym_announcements_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(aid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    b = request.json or {}
    upd = {}
    if 'title'   in b: upd['title']   = s(b['title'], 200)
    if 'message' in b: upd['message'] = s(b['message'], 2000)
    if 'type'    in b: upd['type']    = s(b['type'], 50)
    if 'active'  in b: upd['active']  = bool(b['active'])
    gym_announcements_col.update_one({'_id': oid}, {'$set': upd})
    return jsonify({'status': 'updated'})

@app.route('/api/admin/gym/announcements/<aid>', methods=['DELETE'])
@login_required
def admin_delete_gym_announcement(aid):
    if gym_announcements_col is None:
        return jsonify({'error': 'DB unavailable'}), 500
    oid = safe_oid(aid)
    if not oid:
        return jsonify({'error': 'Invalid id'}), 400
    gym_announcements_col.delete_one({'_id': oid})
    return jsonify({'status': 'deleted'})

@app.route('/api/client/gym/announcements', methods=['GET'])
@client_login_required
def client_get_gym_announcements():
    if gym_announcements_col is None:
        return jsonify([]), 200
    docs = list(gym_announcements_col.find({'active': True}).sort('created', -1).limit(10))
    for d in docs:
        d['_id'] = str(d['_id'])
        d['created'] = to_ist(d.get('created'))
    return jsonify(docs)

# ═══════════════════════════════════════════════════════════════════════════════
if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    is_production = os.environ.get('FLASK_ENV') == 'production'
    debug = (not is_production) and os.environ.get('FLASK_DEBUG', 'false').lower() == 'true'
    app.run(host='0.0.0.0', port=port, debug=debug)
