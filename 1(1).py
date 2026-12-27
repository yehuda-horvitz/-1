import json
import socket
import sys
import threading
import base64
import os
import time
import hmac
import hashlib
import secrets as secrets_mod
import logging
from collections import defaultdict
from datetime import timedelta
from flask import Flask, render_template_string, request, jsonify, redirect, session, url_for
from flask_socketio import SocketIO, emit

app = Flask(__name__)

# --- אבטחה: קונפיגורציה דרך משתני סביבה במקום קידוד קשיח בקוד ---
# בכל ערך: אם משתנה הסביבה לא מוגדר, נופלים לברירת מחדל אבל מדפיסים אזהרה.
# חשוב לפני פריסה אמיתית: להגדיר CLASSROOM_SECURITY_TOKEN ו-CLASSROOM_ACCESS_PASSWORD
# לערכים ייחודיים משלך, ולוודא שאותו CLASSROOM_SECURITY_TOKEN מוגדר גם בלקוח.
def _load_config_value(env_name, default, label, generate_random=False):
    val = os.environ.get(env_name)
    if val:
        return val
    if generate_random:
        val = secrets_mod.token_hex(32)
        print(f"[!] {env_name} לא הוגדר - נוצר {label} אקראי לריצה הזו (ה-session לא ישרוד restart).")
        print(f"    כדי שיהיה קבוע: export {env_name}=<ערך-קבוע-משלך>")
        return val
    print(f"[!] אזהרה: {env_name} לא הוגדר - משתמש בברירת מחדל לדוגמה עבור {label}.")
    print(f"    לפני פריסה אמיתית: export {env_name}=<ערך-ייחודי-משלך>")
    return default

app.config['SECRET_KEY'] = _load_config_value(
    'CLASSROOM_FLASK_SECRET', None, "Flask session secret", generate_random=True)
app.config['MAX_CONTENT_LENGTH'] = 32 * 1024 * 1024 

# --- אבטחה: הקשחת עוגיית ה-session ---
# HttpOnly מונע גישה ל-cookie מ-JavaScript (מקטין נזק אפשרי מ-XSS).
# SameSite=Lax חשוב במיוחד כאן: הוא מונע מהדפדפן לצרף את עוגיית
# ה-session לבקשות/חיבורי Socket.IO שמקורם באתר אחר (cross-site) -
# בלעדיו, אתר זדוני שהקורבן פתוח בו בטאב אחר יכול לגרום לדפדפן שלו
# לפתוח חיבור Socket.IO לשרת הזה ולעקוף את בדיקת ההרשאה ב-handle_
# socket_connect למטה, כי העוגייה הייתה נשלחת גם מבקשה cross-site.
# SESSION_COOKIE_SECURE נשאר בברירת המחדל (כבוי) כי השרת רץ על HTTP
# רגיל ברשת מקומית; אם תפרסו מאחורי HTTPS יש להפעיל אותו.
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=8)

socketio = SocketIO(app, cors_allowed_origins="*", async_mode='threading')

PORT_DISCOVERY = 15001
PORT_TCP = 5002
SECURITY_TOKEN = _load_config_value(
    'CLASSROOM_SECURITY_TOKEN', "MyClassroomSecured123!", "טוקן אבטחה (Client/Server)")
ACCESS_PASSWORD = _load_config_value(
    'CLASSROOM_ACCESS_PASSWORD', "0153", "סיסמת כניסה לדשבורד")

# --- אבטחה: אכיפת סיסמה חזקה (לא רק אזהרה - סירוב להפעיל) ---
# הסיבה שזו חסימה ולא רק הדפסת אזהרה: השרת הזה חשוף (או עתיד להיות
# חשוף) מעבר לרשת המקומית, ומגן על run_command/run_python - יכולת
# הרצת קוד מלאה על כל מחשבי הכיתה. סיסמה חלשה כאן = כל מי שמנחש
# אותה מקבל שליטה מלאה על כל מחשב שמריץ את הלקוח.
_WEAK_PASSWORDS = {
    "0000", "1111", "1234", "12345", "123456", "0153", "password",
    "admin", "qwerty", "letmein", "changeme",
}
def _enforce_strong_password(pw):
    reasons = []
    if len(pw) < 10:
        reasons.append("קצרה מ-10 תווים")
    if pw.isdigit():
        reasons.append("מורכבת מספרות בלבד (PIN)")
    if pw.lower() in _WEAK_PASSWORDS:
        reasons.append("סיסמה נפוצה/ברירת-מחדל ידועה")
    if reasons:
        print(f"[FATAL] CLASSROOM_ACCESS_PASSWORD חלשה מדי: {', '.join(reasons)}.")
        print("        זו לא המלצה - השרת מסרב לעלות עם סיסמה כזו כי הוא")
        print("        מגן על run_command/run_python (הרצת קוד מלאה מרחוק).")
        print("        קבע סיסמה חזקה: export CLASSROOM_ACCESS_PASSWORD='כמה-מילים-אקראיות-ולא-קשורות'")
        # --- נוחות שימוש: לא לתת לחלון להיעלם לפני שהספקת לקרוא את השגיאה ---
        # בהרצה בלחיצה כפולה על הקובץ (לא מתוך טרמינל שכבר פתוח), Windows
        # פותח קונסולה חדשה רק בשביל התהליך הזה - וסוגר אותה מיד כשהתהליך
        # מסתיים, גם כשזו שגיאה. התוצאה: הבזק טקסט ומסך שחור שנעלם לפני
        # שהספקת לקרוא. עוצרים כאן וממתינים ל-Enter - אבל רק אם יש קלט
        # אינטראקטיבי אמיתי, כדי לא להיתקע לנצח אם מישהו ירוץ את זה
        # דרך שירות/משימה מתוזמנת בלי מסך בכלל.
        try:
            if sys.stdin and sys.stdin.isatty():
                input("\nלחץ Enter לסגירה...")
        except Exception:
            pass
        raise SystemExit(1)
_enforce_strong_password(ACCESS_PASSWORD)

# --- אבטחה: לוג ביקורת (audit log) לכל הרצת פקודה/קוד מרוחקת ---
# כל שימוש ב-run_command / run_python נרשם לקובץ מקומי, כדי שיהיה תיעוד
# מי הריץ מה ומתי - שכבת אחריות בסיסית מעל יכולת שהיא בעצמת RCE מלאה.
audit_logger = logging.getLogger('classroom_audit')
audit_logger.setLevel(logging.INFO)
if not audit_logger.handlers:
    _audit_handler = logging.FileHandler('classroom_audit.log', encoding='utf-8')
    _audit_handler.setFormatter(logging.Formatter('%(asctime)s | %(message)s'))
    audit_logger.addHandler(_audit_handler)

# --- אבטחה: הגבלת קצב ניסיונות התחברות (הגנה בסיסית מפני brute-force) ---
LOGIN_MAX_ATTEMPTS = 5
LOGIN_WINDOW_SECONDS = 300  # חלון זמן לספירת ניסיונות כושלים
_login_attempts = defaultdict(list)  # ip -> [timestamps של ניסיונות כושלים]
_login_lock = threading.Lock()  # --- יציבות: מגן על _login_attempts מגישה מקבילה של כמה threads ---

def _login_seconds_until_unlocked(ip):
    """מחזיר >0 אם ה-IP חסום כרגע, אחרת 0. גם מנקה ניסיונות ישנים מהחלון."""
    now = time.time()
    with _login_lock:
        attempts = [t for t in _login_attempts[ip] if now - t < LOGIN_WINDOW_SECONDS]
        _login_attempts[ip] = attempts
        if len(attempts) >= LOGIN_MAX_ATTEMPTS:
            return max(1, int(LOGIN_WINDOW_SECONDS - (now - attempts[0])))
        return 0

def _login_record_failure(ip):
    with _login_lock:
        _login_attempts[ip].append(time.time())

def _login_record_success(ip):
    with _login_lock:
        _login_attempts[ip] = []

connected_clients = {}
clients_lock = threading.Lock()
global_lock_state = False 
blacklist_programs = [] # רשימת תוכנות חסומות כיתתית
active_poll = None # נתוני הסקר הפעיל בכיתה

LOGIN_HTML = """
<!DOCTYPE html>
<html lang="he" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>התחברות למערכת הבקרה</title>
    <style>
        body { font-family: 'Segoe UI', sans-serif; background: #0f111a; color: #a6accd; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .login-box { background: #151823; padding: 30px; border-radius: 12px; border: 1px solid #232635; width: min(320px, 90vw); box-shadow: 0 8px 24px rgba(0,0,0,0.4); text-align: center; box-sizing: border-box; }
        h2 { color: #fff; margin-bottom: 20px; font-weight: 500; }
        input[type="password"] { width: 100%; padding: 10px; background: #1c2030; border: 1px solid #2e344d; color: #fff; border-radius: 8px; margin-bottom: 15px; box-sizing: border-box; text-align: center; font-size: 16px; letter-spacing: 4px; }
        button { width: 100%; padding: 10px; background: #4d70ff; border: none; color: white; border-radius: 8px; font-weight: bold; cursor: pointer; font-size: 14px; }
        button:hover { background: #6382ff; }
        .error { color: #ff4a5a; font-size: 13px; margin-top: 10px; }
    </style>
</head>
<body>
    <div class="login-box">
        <h2>מערכת בקרת כיתה</h2>
        <form method="POST">
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            <input type="password" name="password" placeholder="קוד גישה" required autofocus autocomplete="off">
            <button type="submit">התחבר</button>
        </form>
        {% if error %}<div class="error">{{ error }}</div>{% endif %}
    </div>
</body>
</html>
"""

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="he" dir="rtl">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>מרכז בקרה כיתתי v5.0 - Sidebar Edition</title>
    <style>
        body { 
            font-family: 'Segoe UI', system-ui, sans-serif; 
            background: #0f111a; 
            color: #a6accd; 
            margin: 0; 
            padding: 0; 
            display: flex; 
            height: 100vh;
            overflow: hidden;
        }

        /* סרגל צדדי נפתח/נסגר */
        .sidebar {
            width: 320px;
            background: #151823;
            border-left: 2px solid #232635;
            height: 100vh;
            transition: transform 0.3s ease, width 0.3s ease;
            display: flex;
            flex-direction: column;
            position: relative;
            z-index: 100;
            flex-shrink: 0;
            box-shadow: -5px 0 25px rgba(0,0,0,0.5);
        }

        .sidebar.closed {
            width: 0;
            transform: translateX(100%); /* סגירה לכיוון ימין (עבור RTL) */
            overflow: hidden;
            border-left: none;
        }

        /* כפתור פתיחה/סגירה של הסרגל */
        .toggle-sidebar-btn {
            position: fixed;
            top: 15px;
            right: 15px;
            z-index: 101;
            background: #4d70ff;
            color: white;
            border: none;
            padding: 10px 15px;
            border-radius: 8px;
            cursor: pointer;
            font-weight: bold;
            box-shadow: 0 4px 12px rgba(0,0,0,0.3);
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .toggle-sidebar-btn:hover {
            background: #6382ff;
        }

        .sidebar-content {
            padding: 20px;
            overflow-y: auto;
            flex-grow: 1;
            padding-top: 70px; /* מרווח עבור כפתור הסגירה */
        }

        /* אזור התוכן המרכזי של המחשבים */
        .main-layout {
            flex-grow: 1;
            height: 100vh;
            overflow-y: auto;
            padding: 20px;
            padding-top: 70px; /* מרווח מהכפתור העליון */
            box-sizing: border-box;
            transition: margin-right 0.3s ease;
        }

        .header { 
            display: flex; 
            justify-content: space-between; 
            align-items: center; 
            border-bottom: 2px solid #232635; 
            padding-bottom: 15px; 
            margin-bottom: 20px; 
        }
        h1 { margin: 0; font-size: 20px; color: #ffffff; }
        
        .status-badge { background: #1f2335; color: #4fe090; padding: 6px 16px; border-radius: 30px; font-weight: bold; font-size: 0.85em; border: 1px solid #4fe090; }
        
        #classroom-view { display: block; }
        .classroom-grid { 
            display: grid; 
            grid-template-columns: repeat(auto-fill, minmax(280px, 1fr)); 
            gap: 20px; 
        }
        
        .client-card { background: #151823; border-radius: 12px; padding: 12px; border: 1px solid #232635; box-shadow: 0 8px 24px rgba(0,0,0,0.2); transition: transform 0.2s, border-color 0.2s; position: relative; }
        .client-card:hover { transform: translateY(-4px); border-color: #4d70ff; }
        
        .client-badge { position: absolute; top: 18px; right: 18px; background: rgba(0,0,0,0.75); color: #4fe090; padding: 3px 8px; border-radius: 4px; font-size: 11px; z-index: 5; font-weight: bold;}
        .client-group-tag { position: absolute; top: 18px; left: 18px; background: #4d70ff; color: #fff; padding: 3px 8px; border-radius: 4px; font-size: 11px; z-index: 5; font-weight: bold;}
        .client-alert-badge { position: absolute; bottom: 55px; right: 18px; background: #ff4a5a; color: #fff; padding: 3px 8px; border-radius: 4px; font-size: 11px; z-index: 5; font-weight: bold; display: none; animation: pulse 1s infinite; }

        @keyframes pulse {
            0% { opacity: 0.6; }
            50% { opacity: 1; }
            100% { opacity: 0.6; }
        }

        .thumb-box { width: 100%; height: 140px; background: #090a0f; border-radius: 6px; overflow: hidden; margin-bottom: 10px; border: 1px solid #1a1d2a; display: flex; align-items: center; justify-content: center; cursor: pointer; position: relative; }
        .thumb-box img { width: 100%; height: 100%; object-fit: contain; }
        .no-thumb { color: #444b6a; font-size: 13px; }

        .card-details { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }
        .card-title { font-weight: bold; color: #ffffff; font-size: 13px; text-overflow: ellipsis; overflow: hidden; white-space: nowrap; max-width: 140px; }
        .card-alias-btn { font-size: 11px; color: #4d70ff; background: none; border: none; padding: 0; cursor: pointer; text-decoration: underline; }
        
        .card-actions { display: flex; gap: 5px; }
        .card-actions button { padding: 6px 10px; font-size: 11px; flex: 1; }

        .empty-classroom { text-align: center; color: #444b6a; font-size: 16px; padding: 80px 0; grid-column: 1 / -1; }

        #focus-view { display: none; }
        .btn-back { background: #1f2335; color: #a6accd; border: 1px solid #2e344d; padding: 8px 16px; border-radius: 8px; cursor: pointer; font-size: 13px; font-weight: 600; margin-bottom: 15px; transition: 0.2s; }
        .btn-back:hover { background: #4d70ff; color: #fff; border-color: #4d70ff; }
        
        .layout { display: grid; grid-template-columns: 1fr; gap: 20px; }
        .panel { background: #151823; border-radius: 12px; padding: 18px; border: 1px solid #232635; box-shadow: 0 8px 24px rgba(0,0,0,0.2); margin-bottom: 20px; }
        .panel:last-child { margin-bottom: 0; }
        h2 { margin-top: 0; font-size: 15px; color: #ffffff; margin-bottom: 12px; font-weight: 500; border-bottom: 1px solid #232635; padding-bottom: 5px; }
        
        .screen-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
        .screen-box { width: 100%; max-height: 70vh; position: relative; background: #090a0f; border-radius: 8px; overflow: hidden; border: 1px solid #1a1d2a; cursor: crosshair; display: flex; justify-content: center;}
        .screen-box img { max-width: 100%; max-height: 70vh; object-fit: contain; display: block; -webkit-user-drag: none; user-select: none; }
        
        .switch-container { display: flex; align-items: center; gap: 8px; font-size: 12px; color: #868ca8; }
        .switch { position: relative; display: inline-block; width: 40px; height: 20px; }
        .switch input { opacity: 0; width: 0; height: 0; }
        .slider { position: absolute; cursor: pointer; top: 0; left: 0; right: 0; bottom: 0; background-color: #2e344d; transition: .3s; border-radius: 34px; }
        .slider:before { position: absolute; content: ""; height: 12px; width: 12px; left: 4px; bottom: 4px; background-color: white; transition: .3s; border-radius: 50%; }
        input:checked + .slider { background-color: #4fe090; }
        input:checked + .slider:before { transform: translateX(20px); }

        .terminal { background: #090a0f; height: 110px; overflow-y: auto; padding: 12px; font-family: monospace; border-radius: 8px; border: 1px solid #1a1d2a; white-space: pre-wrap; color: #bff880; margin-bottom: 10px; font-size: 12px; }
        .input-area { display: flex; gap: 8px; }
        .input-group { margin-bottom: 15px; }
        .input-label { display: block; font-size: 11px; margin-bottom: 6px; color: #868ca8; font-weight: 500; }
        
        input[type="text"], input[type="file"], select, textarea { width: 100%; padding: 8px 12px; background: #1c2030; border: 1px solid #2e344d; color: #ffffff; border-radius: 8px; font-size: 12px; outline: none; box-sizing: border-box; }
        
        button { padding: 8px 14px; background: #4d70ff; border: none; color: #ffffff; font-weight: 600; border-radius: 8px; cursor: pointer; font-size: 12px; transition: 0.2s; }
        button:hover { background: #6382ff; }
        
        .btn-danger { background: #ff4a5a; }
        .btn-danger:hover { background: #ff6b79; }
        .btn-warning { background: #ff9f43; color: #151823; }
        .btn-warning:hover { background: #ffb061; }
        .btn-success { background: #4fe090; color: #151823; }
        .btn-success:hover { background: #6beba4; }
        .btn-secondary { background: #4e546c; }
        .btn-secondary:hover { background: #5f6684; }

        .sidebar-section {
            background: #1c2030;
            padding: 12px;
            border-radius: 8px;
            border: 1px solid #2e344d;
            margin-bottom: 15px;
        }
        .sidebar-section h3 {
            margin: 0 0 10px 0;
            font-size: 13px;
            color: #fff;
            font-weight: 600;
        }

        .poll-results-box { background: #090a0f; border-radius: 8px; padding: 12px; margin-top: 10px; font-size: 12px; border: 1px solid #2e344d; }
        .poll-bar-container { background: #1c2030; border-radius: 4px; height: 10px; width: 100%; margin-top: 4px; overflow: hidden; }
        .poll-bar-fill { background: #4fe090; height: 100%; width: 0%; transition: width 0.5s ease; }

        .tools-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(320px, 1fr)); gap: 15px; margin-top: 15px; }
        .phone-keyboard { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; }
        .phone-keyboard button { min-height: 44px; }

        /* --- גישה מהטלפון: תצוגה מותאמת למסכים צרים --- */
        /* בלי זה, הדשבורד היה תמיד נטען כדף דסקטופ מכווץ בטלפון - עמודה
           צדדית קבועה של 320px, רשת כלים ברוחב 320px למקטע, וכפתורים
           קטנים מדי למגע. כאן: הסרגל הופך לשכבה עליונה נשלפת (במקום
           לדחוף את התוכן הצידה), הרשתות עוברות לעמודה אחת/כרטיסים
           קטנים, והכפתורים גדלים לגודל נוח למגע. */
        @media (max-width: 860px) {
            .sidebar {
                position: fixed;
                top: 0; right: 0; left: 0;
                width: 100%;
                height: auto;
                max-height: 85vh;
                overflow-y: auto;
                border-left: none;
                border-bottom: 2px solid #232635;
                transform: none;
            }
            .sidebar.closed {
                transform: translateY(-110%);
                width: 100%;
            }
            .toggle-sidebar-btn { top: 10px; right: 10px; padding: 10px 14px; font-size: 13px; }
            .main-layout { padding: 12px; padding-top: 64px; }
            .header { flex-wrap: wrap; gap: 8px; }
            h1 { font-size: 16px; }

            .classroom-grid { grid-template-columns: repeat(auto-fill, minmax(135px, 1fr)); gap: 10px; }
            .thumb-box { height: 95px; }
            .card-title { max-width: 100px; }

            .tools-grid { grid-template-columns: 1fr; gap: 12px; }
            .phone-keyboard { gap: 10px; }

            /* כפתורים גדולים יותר - נוחים ללחיצה עם אצבע */
            button { padding: 12px 14px; font-size: 14px; }
            .card-actions button { padding: 10px 6px; font-size: 12px; }
            input[type="text"], input[type="file"], select, textarea { padding: 10px 12px; font-size: 14px; }
        }
    </style>
    <script src="https://cdn.socket.io/4.7.5/socket.io.min.js"></script>
</head>
<body>

    <button class="toggle-sidebar-btn" onclick="toggleSidebar()">
        🛠️ <span id="toggle-btn-text">סגור סרגל מורה</span>
    </button>

    <div class="sidebar" id="teacher-sidebar">
        <div class="sidebar-content">
            
            <div class="sidebar-section">
                <h3>👥 סינון קבוצתי</h3>
                <select id="filter-group-select" onchange="filterGridByGroup(this.value)">
                    <option value="ALL">כל הקבוצות</option>
                    <option value="א">קבוצה א'</option>
                    <option value="ב">קבוצה ב'</option>
                    <option value="ג">קבוצה ג'</option>
                </select>
            </div>

            <div class="sidebar-section">
                <h3>📢 פקודות לכל הכיתה</h3>
                <div style="display: flex; flex-direction: column; gap: 8px;">
                    <button class="btn-warning" id="btn-kiosk-all" onclick="toggleGlobalKiosk(true)">🛡️ מצב מבחן (קיוסק)</button>
                    <button class="btn-success" id="btn-unkiosk-all" onclick="toggleGlobalKiosk(false)" style="display:none;">🔓 בטל מצב מבחן</button>
                    <button class="btn-secondary" onclick="muteAllClients()">🔇 השתק את כל הכיתה</button>
                </div>
            </div>

            <div class="sidebar-section">
                <h3>🌐 פתח אתר לכולם</h3>
                <div style="display: flex; flex-direction: column; gap: 6px;">
                    <input type="text" id="global-url-input" placeholder="https://google.com">
                    <button class="btn-success" onclick="launchUrlToAll()">פתח אתר</button>
                </div>
            </div>

            <div class="sidebar-section">
                <h3>🚫 תוכנות חסומות (Blacklist)</h3>
                <div style="display: flex; flex-direction: column; gap: 6px;">
                    <input type="text" id="blacklist-input" placeholder="Chrome, Discord, Steam">
                    <button class="btn-danger" onclick="updateBlacklist()">עדכן חסימה</button>
                </div>
                <div style="font-size: 11px; color: #868ca8; margin-top: 5px;">פעיל כרגע: <span id="active-blacklist-lbl" style="color:#ff4a5a; font-weight:bold;">אין</span></div>
            </div>

            <div class="sidebar-section">
                <h3>📊 סקר מהיר (Quick Poll)</h3>
                <div id="poll-setup-view">
                    <input type="text" id="poll-question" placeholder="הקש שאלה..." style="margin-bottom:6px;">
                    <div style="display:flex; gap: 4px; margin-bottom:6px;">
                        <input type="text" id="poll-opt1" placeholder="אפשרות א'">
                        <input type="text" id="poll-opt2" placeholder="אפשרות ב'">
                    </div>
                    <button class="btn-success" style="width:100%;" onclick="startPoll()">שלח סקר</button>
                </div>
                <div id="poll-results-view" style="display:none;">
                    <strong id="results-question" style="color:#fff; font-size:12px;"></strong>
                    <div class="poll-results-box">
                        <div id="poll-bar-1-txt">אפשרות א: 0</div>
                        <div class="poll-bar-container"><div id="poll-bar-1" class="poll-bar-fill"></div></div>
                        <div id="poll-bar-2-txt" style="margin-top:6px;">אפשרות ב: 0</div>
                        <div class="poll-bar-container"><div id="poll-bar-2" class="poll-bar-fill"></div></div>
                    </div>
                    <button class="btn-danger" style="width:100%; margin-top:8px; font-size:11px;" onclick="stopPoll()">סגור סקר</button>
                </div>
            </div>

        </div>
    </div>

    <div class="main-layout" id="main-layout-container">
        <div class="header">
            <h1>🏫 כיתת מחשבים - לוח בקרה</h1>
            <div class="status-badge" id="client-count">מחשבים מחוברים: 0</div>
        </div>

        <div id="classroom-view">
            <div class="classroom-grid" id="classroom-grid">
                <div class="empty-classroom" id="no-clients">אין מחשבי תלמידים מחוברים כרגע ברשת...</div>
            </div>
        </div>

        <div id="focus-view">
            <button class="btn-back" onclick="exitClientView()">⬅️ חזרה למבנה הכיתה</button>
            
            <div class="layout">
                <div class="panel">
                    <div class="screen-header">
                        <h2 id="focus-screen-title">צפייה במחשב תלמיד</h2>
                        <div style="display:flex; gap: 12px; align-items:center;">
                            <button class="btn-warning" id="record-btn" onclick="toggleScreenRecording()">⏺️ הקלט מסך</button>
                            <div class="switch-container">
                                <label class="switch">
                                    <input type="checkbox" id="control-toggle" onchange="toggleControlState(this.checked)">
                                    <span class="slider"></span>
                                </label>
                                <span>הרשאת שליטה</span>
                            </div>
                        </div>
                    </div>
                    <div class="screen-box" id="screen-container" tabindex="0" onclick="handleScreenClick(event)" onkeydown="handleKeyboardInput(event)">
                        <img id="live-screen" src="" alt="הזרמת מסך...">
                    </div>
                </div>

                <div class="tools-grid">
                    
                    <div class="panel">
                        <h2>⌨️ מקלדת מהטלפון</h2>
                        <textarea id="phone-keyboard-text" rows="3" placeholder="הקלד כאן ושלח למחשב שנבחר"></textarea>
                        <button class="btn-success" style="width:100%; margin:8px 0;" onclick="sendPhoneText()">שלח טקסט</button>
                        <div class="phone-keyboard">
                            <button onclick="sendVirtualKey('Enter')">Enter</button>
                            <button onclick="sendVirtualKey('Backspace')">⌫</button>
                            <button onclick="sendVirtualKey('Tab')">Tab</button>
                            <button onclick="sendVirtualKey('Escape')">Esc</button>
                            <button onclick="sendVirtualKey('ArrowUp')">↑</button>
                            <button onclick="sendVirtualKey('ArrowLeft')">←</button>
                            <button onclick="sendVirtualKey('ArrowDown')">↓</button>
                            <button onclick="sendVirtualKey('ArrowRight')">→</button>
                        </div>
                    </div>

                    <div class="panel">
                        <h2>💻 שורת פקודה (Terminal CMD)</h2>
                        <div class="terminal" id="terminal-output">--- מוכן לפקודות ---&#10;</div>
                        <div class="input-area">
                            <input type="text" id="cmd-input" placeholder="הקלד פקודה להרצה..." onkeydown="if(event.key === 'Enter') sendCmd()">
                            <button onclick="sendCmd()">שלח</button>
                        </div>
                    </div>

                    <div class="panel">
                        <h2>📋 סנכרון לוח העתקה (Clipboard)</h2>
                        <div class="input-area" style="margin-bottom: 10px;">
                            <input type="text" id="clipboard-text" placeholder="טקסט להדבקה אצל התלמיד...">
                            <button class="btn-success" onclick="pushClipboard()">הדבק</button>
                        </div>
                        <button class="btn-secondary" style="width: 100%;" onclick="pullClipboard()">העתק מהתלמיד אלי</button>
                    </div>

                    <div class="panel">
                        <h2>📁 שליחת קובץ לשולחן העבודה</h2>
                        <div class="input-area">
                            <input type="file" id="file-input">
                            <button class="btn-success" onclick="sendFileToClient()">שלח</button>
                        </div>
                        <div id="file-status" style="font-size:11px; color:#4fe090; margin-top:5px;"></div>
                    </div>

                    <div class="panel">
                        <h2>🤪 כלים מתקדמים & סאונדבורד</h2>
                        <div style="display:flex; gap:10px; margin-bottom:12px; align-items:center;">
                            <div class="switch-container">
                                <label class="switch">
                                    <input type="checkbox" id="drunk-mouse-toggle" onchange="toggleDrunkMouse(this.checked)">
                                    <span class="slider"></span>
                                </label>
                                <span style="font-weight: bold; color: #ff9f43;">🥴 עכבר שיכור</span>
                            </div>
                            <span id="alt-tab-warning-count" style="font-size: 11px; color: #ff4a5a; font-weight: bold; margin-right: auto;">⚠️ התראות Alt+Tab: 0</span>
                        </div>
                        
                        <div class="input-label">🔊 השמע אפקט קולי מבהיל:</div>
                        <div style="display:flex; gap:5px;">
                            <button class="btn-secondary" style="flex:1; font-size:11px;" onclick="triggerScareSound('beep')">🔔 Beep</button>
                            <button class="btn-warning" style="flex:1; font-size:11px;" onclick="triggerScareSound('error')">⚡ Error</button>
                            <button class="btn-danger" style="flex:1; font-size:11px;" onclick="triggerScareSound('scare')">💀 Scare</button>
                        </div>
                    </div>

                    <div class="panel">
                        <h2>🔧 הגדרות והודעות אישיות</h2>
                        <div style="display:flex; gap:8px; margin-bottom:10px;">
                            <select id="assign-group-select" onchange="assignClientGroup(this.value)">
                                <option value="">ללא קבוצה</option>
                                <option value="א">קבוצה א'</option>
                                <option value="ב">קבוצה ב'</option>
                                <option value="ג">קבוצה ג'</option>
                            </select>
                        </div>
                        <div style="display: flex; gap: 8px; margin-bottom: 12px;">
                            <button class="btn-danger" style="flex:1;" onclick="muteSpecificClient()">🔇 השתק תלמיד</button>
                            <button class="btn-warning" id="btn-indiv-kiosk" style="flex:1;" onclick="toggleIndividualKiosk()">🛡️ קיוסק</button>
                        </div>
                        <div class="input-group">
                            <span class="input-label">💬 שלח הודעה קופצת למסך:</span>
                            <div class="input-area">
                                <input type="text" id="alert-input" placeholder="הקלד הודעה..." onkeydown="if(event.key === 'Enter') sendAlert()">
                                <button class="btn-warning" onclick="sendAlert()">שלח</button>
                            </div>
                        </div>
                    </div>

                    <div class="panel">
                        <h2>🐍 הרצת קוד Python מרחוק (Remote Exec)</h2>
                        <textarea id="remote-code-input" placeholder="קוד להרצה ישירה אצל התלמיד..." style="height:80px; font-family:monospace; color:#bff880; font-size:11px; resize:none;"></textarea>
                        <button class="btn-success" style="width:100%; margin-top:5px;" onclick="runRemotePython()">הרץ קוד</button>
                    </div>

                </div>
            </div>
        </div>
    </div>

    <script>
        const socket = io();
        let activeClientId = null;
        let isLockedAll = false;
        let selectedGroupFilter = 'ALL';
        let clientAltTabWarnings = {};

        let mediaRecorder = null;
        let recordedChunks = [];
        let canvasElement = document.createElement('canvas');
        let canvasCtx = canvasElement.getContext('2d');
        let isRecording = false;

        // פונקציית פתיחה/סגירה של הסרגל הצדדי
        function toggleSidebar() {
            const sidebar = document.getElementById('teacher-sidebar');
            const btnText = document.getElementById('toggle-btn-text');
            sidebar.classList.toggle('closed');
            
            if (sidebar.classList.contains('closed')) {
                btnText.innerText = "פתח סרגל מורה";
            } else {
                btnText.innerText = "סגור סרגל מורה";
            }
        }

        socket.on('connect', () => {
            socket.emit('web_request_initial_clients');
        });

        socket.on('classroom_lock_state', (data) => {
            isLockedAll = data.locked;
            const btn = document.getElementById('btn-lock-all');
            if (!btn) return;
            if (isLockedAll) {
                btn.innerText = "🔓 שחרר את כל המסכים";
                btn.className = "btn-success";
            } else {
                btn.innerText = "🔒 נעל את כל המסכים";
                btn.className = "btn-danger";
            }
        });

        socket.on('classroom_initial_clients', (clientsList) => {
            const grid = document.getElementById('classroom-grid');
            if (clientsList.length > 0) {
                grid.innerHTML = '';
            }
            clientsList.forEach(client => {
                addClientCard(client.client_id, client.display_name, client.alias, client.group, client.is_kiosk, client.is_locked);
                if(client.alt_tab_count) {
                    clientAltTabWarnings[client.client_id] = client.alt_tab_count;
                    updateAltTabUI(client.client_id);
                }
            });
            updateClientCount();
            filterGridByGroup(selectedGroupFilter);
        });

        socket.on('classroom_client_connected', (data) => {
            const placeholder = document.getElementById('no-clients');
            if (placeholder) placeholder.remove();
            addClientCard(data.client_id, data.display_name, data.alias, data.group, data.is_kiosk, data.is_locked);
            updateClientCount();
            filterGridByGroup(selectedGroupFilter);
        });

        socket.on('classroom_usb_event', (data) => {
            alert(`⚠️ התראה: זוהה התקן USB חדש אצל ${data.display_name}!`);
        });

        socket.on('classroom_suspicious_event', (data) => {
            const cid = data.client_id;
            clientAltTabWarnings[cid] = (clientAltTabWarnings[cid] || 0) + 1;
            
            const alertBadge = document.getElementById(`alert-badge-${cid}`);
            if (alertBadge) {
                alertBadge.innerText = `⚠️ Alt+Tab (${clientAltTabWarnings[cid]})`;
                alertBadge.style.display = 'block';
            }
            
            if (activeClientId === cid) {
                document.getElementById('alt-tab-warning-count').innerText = `⚠️ התראות Alt+Tab: ${clientAltTabWarnings[cid]}`;
            }
        });

        socket.on('classroom_poll_results', (data) => {
            document.getElementById('poll-setup-view').style.display = 'none';
            document.getElementById('poll-results-view').style.display = 'block';
            document.getElementById('results-question').innerText = `שאלה: ${data.question}`;
            
            const total = data.votes_opt1 + data.votes_opt2;
            const pct1 = total > 0 ? Math.round((data.votes_opt1 / total) * 100) : 0;
            const pct2 = total > 0 ? Math.round((data.votes_opt2 / total) * 100) : 0;

            document.getElementById('poll-bar-1-txt').innerText = `${data.opt1}: ${data.votes_opt1} (${pct1}%)`;
            document.getElementById('poll-bar-2-txt').innerText = `${data.opt2}: ${data.votes_opt2} (${pct2}%)`;
            document.getElementById('poll-bar-1').style.width = pct1 + '%';
            document.getElementById('poll-bar-2').style.width = pct2 + '%';
        });

        socket.on('classroom_poll_stopped', () => {
            document.getElementById('poll-setup-view').style.display = 'block';
            document.getElementById('poll-results-view').style.display = 'none';
        });

        function addClientCard(clientId, displayName, alias, group, isKiosk, isLocked) {
            const grid = document.getElementById('classroom-grid');
            const showName = alias ? alias : displayName;

            if (!document.getElementById(`card-${clientId}`)) {
                const card = document.createElement('div');
                card.className = 'client-card';
                card.id = `card-${clientId}`;
                card.setAttribute('data-group', group || '');

                const groupTag = group ? `<div class="client-group-tag" id="gtag-${clientId}">קבוצה ${group}</div>` : `<div class="client-group-tag" id="gtag-${clientId}" style="display:none;"></div>`;

                card.innerHTML = `
                    <div class="client-badge" id="badge-${clientId}"></div>
                    <div class="client-alert-badge" id="alert-badge-${clientId}">⚠️ Alt+Tab</div>
                    ${groupTag}
                    <div class="thumb-box" onclick="enterClientView('${clientId}', '${showName}')">
                        <img id="thumb-img-${clientId}" src="" alt="">
                        <span class="no-thumb" id="no-thumb-txt-${clientId}">אין שידור זמין</span>
                    </div>
                    <div class="card-details">
                        <div class="card-title" id="title-${clientId}">${showName}</div>
                        <button class="card-alias-btn" onclick="renameClient('${clientId}', '${displayName}')">שנה שם</button>
                    </div>
                    <div class="card-actions">
                        <button class="btn-success" onclick="enterClientView('${clientId}', '${showName}')">🖥️ שליטה</button>
                    </div>
                `;
                grid.appendChild(card);
            } else {
                // --- תיקון באג: כרטיס שכבר קיים לא התעדכן בכלל ---
                // הפונקציה הזו נקראת מחדש גם כשרק המצב (קיוסק/נעילה) של
                // מחשב שכבר מחובר משתנה, לא רק כשמחשב חדש מצטרף. הגרסה
                // הקודמת עצרה כאן לגמרי (if לא קיים) - כך שתג "מצב מבחן"
                // וכפתור הנעילה על כרטיס קיים אף פעם לא השתקפו נכון,
                // גם אחרי שהמחשב נעל/ננעל בפועל בצד הלקוח.
                const titleEl = document.getElementById(`title-${clientId}`);
                if (titleEl) titleEl.innerText = showName;
            }

            updateClientCardState(clientId, isKiosk, isLocked);
        }

        function updateClientCardState(clientId, isKiosk, isLocked) {
            const badge = document.getElementById(`badge-${clientId}`);
            if (badge) badge.innerText = isKiosk ? 'מצב מבחן' : 'רגיל';

            const lockBtn = document.getElementById(`lockbtn-${clientId}`);
            if (lockBtn) {
                if (isLocked) {
                    lockBtn.innerText = '🔓 שחרר';
                    lockBtn.className = 'btn-success';
                } else {
                    lockBtn.innerText = '🔒 נעל';
                    lockBtn.className = 'btn-danger';
                }
            }
        }

        function updateAltTabUI(cid) {
            const alertBadge = document.getElementById(`alert-badge-${cid}`);
            if (alertBadge && clientAltTabWarnings[cid]) {
                alertBadge.innerText = `⚠️ Alt+Tab (${clientAltTabWarnings[cid]})`;
                alertBadge.style.display = 'block';
            }
        }

        socket.on('classroom_client_disconnected', (data) => {
            const clientId = data.client_id;
            const card = document.getElementById(`card-${clientId}`);
            if (card) card.remove();

            if (activeClientId === clientId) {
                alert("מחשב התלמיד התנתק מהרשת!");
                exitClientView();
            }

            const grid = document.getElementById('classroom-grid');
            if (grid.children.length === 0) {
                grid.innerHTML = '<div class="empty-classroom" id="no-clients">אין מחשבי תלמידים מחוברים כרגע ברשת...</div>';
            }
            updateClientCount();
        });

        socket.on('classroom_screen_update', (data) => {
            const b64Data = 'data:image/jpeg;base64,' + data.img;
            if (activeClientId === data.client_id) {
                const imgEl = document.getElementById('live-screen');
                imgEl.src = b64Data;
                
                if (isRecording) {
                    imgEl.onload = () => {
                        canvasElement.width = imgEl.naturalWidth;
                        canvasElement.height = imgEl.naturalHeight;
                        canvasCtx.drawImage(imgEl, 0, 0);
                    }
                }
            }
            const thumbImg = document.getElementById(`thumb-img-${data.client_id}`);
            const noThumbTxt = document.getElementById(`no-thumb-txt-${data.client_id}`);
            if (thumbImg) {
                thumbImg.src = b64Data;
                if (noThumbTxt) noThumbTxt.style.display = 'none';
            }
        });

        socket.on('classroom_command_result', (data) => {
            if (activeClientId === data.client_id) {
                const term = document.getElementById('terminal-output');
                term.textContent += "\\n" + data.result;
                term.scrollTop = term.scrollHeight;
            }
        });

        socket.on('classroom_clipboard_pulled', (data) => {
            if (activeClientId === data.client_id) {
                document.getElementById('clipboard-text').value = data.text;
                alert("הטקסט הועתק מלוח התלמיד בהצלחה!");
            }
        });

        function updateClientCount() {
            const grid = document.getElementById('classroom-grid');
            const count = grid.querySelectorAll('.client-card').length;
            document.getElementById('client-count').innerText = `מחשבים מחוברים: ${count}`;
        }

        function renameClient(clientId, defaultName) {
            const newName = prompt("הזן שם/כינוי חדש לתלמיד:");
            if (newName !== null) {
                socket.emit('web_rename_client', { client_id: clientId, alias: newName.trim() });
                const showName = newName.trim() ? newName.trim() : defaultName;
                document.getElementById(`title-${clientId}`).innerText = showName;
            }
        }

        function assignClientGroup(groupName) {
            if (activeClientId) {
                socket.emit('web_assign_group', { client_id: activeClientId, group: groupName });
                const card = document.getElementById(`card-${activeClientId}`);
                if (card) {
                    card.setAttribute('data-group', groupName);
                    const tag = document.getElementById(`gtag-${activeClientId}`);
                    if (groupName) {
                        tag.innerText = `קבוצה ${groupName}`;
                        tag.style.display = 'block';
                    } else {
                        tag.style.display = 'none';
                    }
                }
            }
        }

        function filterGridByGroup(groupName) {
            selectedGroupFilter = groupName;
            const cards = document.querySelectorAll('.client-card');
            cards.forEach(card => {
                if (groupName === 'ALL' || card.getAttribute('data-group') === groupName) {
                    card.style.display = 'block';
                } else {
                    card.style.display = 'none';
                }
            });
        }

        function enterClientView(clientId, displayName) {
            activeClientId = clientId;
            document.getElementById('classroom-view').style.display = 'none';
            document.getElementById('focus-view').style.display = 'block';
            document.getElementById('focus-screen-title').innerText = `📺 צפייה ושליטה במחשב: ${displayName}`;
            document.getElementById('terminal-output').textContent = `--- מחובר לטרמינל של ${displayName} ---\\n`;
            document.getElementById('control-toggle').checked = false;
            document.getElementById('drunk-mouse-toggle').checked = false;
            
            document.getElementById('alt-tab-warning-count').innerText = `⚠️ התראות Alt+Tab: ${clientAltTabWarnings[clientId] || 0}`;

            const card = document.getElementById(`card-${clientId}`);
            const currentGroup = card ? card.getAttribute('data-group') : '';
            document.getElementById('assign-group-select').value = currentGroup;

            socket.emit('web_toggle_stream', { client_id: activeClientId, start: true });
        }

        function exitClientView() {
            if (isRecording) {
                toggleScreenRecording();
            }
            if (activeClientId) {
                socket.emit('web_toggle_stream', { client_id: activeClientId, start: false });
            }
            activeClientId = null;
            document.getElementById('focus-view').style.display = 'none';
            document.getElementById('classroom-view').style.display = 'block';
            document.getElementById('live-screen').src = '';
        }

        function toggleControlState(isEnabled) {
            if (activeClientId) {
                socket.emit('web_toggle_control', { client_id: activeClientId, enabled: isEnabled });
                if (isEnabled) {
                    document.getElementById('screen-container').focus();
                }
            }
        }

        function toggleDrunkMouse(isEnabled) {
            if (activeClientId) {
                socket.emit('web_toggle_drunk_mouse', { client_id: activeClientId, enabled: isEnabled });
            }
        }

        function triggerScareSound(soundType) {
            if (activeClientId) {
                socket.emit('web_trigger_sound', { client_id: activeClientId, sound_type: soundType });
            }
        }

        function toggleGlobalLock() {
            socket.emit('web_toggle_global_lock', { locked: !isLockedAll });
        }

        function toggleIndividualLock(clientId) {
            socket.emit('web_toggle_individual_lock', { client_id: clientId });
        }

        function toggleGlobalKiosk(state) {
            socket.emit('web_toggle_global_kiosk', { kiosk: state });
            document.getElementById('btn-kiosk-all').style.display = state ? 'none' : 'inline-block';
            document.getElementById('btn-unkiosk-all').style.display = state ? 'inline-block' : 'none';
        }

        function toggleIndividualKiosk() {
            if (activeClientId) {
                socket.emit('web_toggle_individual_kiosk', { client_id: activeClientId });
            }
        }

        function startPoll() {
            const question = document.getElementById('poll-question').value.trim();
            const opt1 = document.getElementById('poll-opt1').value.trim();
            const opt2 = document.getElementById('poll-opt2').value.trim();
            if (!question || !opt1 || !opt2) {
                alert("מלא את כל שדות הסקר!");
                return;
            }
            socket.emit('web_start_poll', { question, opt1, opt2 });
        }

        function stopPoll() {
            socket.emit('web_stop_poll');
        }

        function runRemotePython() {
            // בוטל במכוון מטעמי אבטחה - ראה handle_web_run_python בשרת
            document.getElementById('terminal-output').textContent +=
                "\\n[run_python בוטל מטעמי אבטחה - השתמש בפעולות הספציפיות בדשבורד]";
        }

        function toggleScreenRecording() {
            const btn = document.getElementById('record-btn');
            if (!isRecording) {
                recordedChunks = [];
                const stream = canvasElement.captureStream(15);
                mediaRecorder = new MediaRecorder(stream, { mimeType: 'video/webm;codecs=vp9' });
                
                mediaRecorder.ondataavailable = (e) => {
                    if (e.data.size > 0) recordedChunks.push(e.data);
                };
                
                mediaRecorder.onstop = () => {
                    const blob = new Blob(recordedChunks, { type: 'video/webm' });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = `הקלטת_מסך_${activeClientId}_${Date.now()}.webm`;
                    a.click();
                };
                
                mediaRecorder.start();
                isRecording = true;
                btn.innerText = "🛑 עצור הקלטה";
                btn.className = "btn-danger";
            } else {
                mediaRecorder.stop();
                isRecording = false;
                btn.innerText = "⏺️ הקלט מסך";
                btn.className = "btn-warning";
            }
        }

        function updateBlacklist() {
            const text = document.getElementById('blacklist-input').value.trim();
            socket.emit('web_update_blacklist', { list: text });
            document.getElementById('active-blacklist-lbl').innerText = text ? text : "אין";
        }

        function muteAllClients() {
            socket.emit('web_mute_all');
        }

        function muteSpecificClient() {
            if (activeClientId) {
                socket.emit('web_mute_specific', { client_id: activeClientId });
            }
        }

        function launchUrlToAll() {
            const urlInput = document.getElementById('global-url-input');
            const url = urlInput.value.trim();
            if (!url) return;
            socket.emit('web_launch_url_all', { url: url });
            urlInput.value = '';
        }

        function handleScreenClick(event) {
            const toggle = document.getElementById('control-toggle');
            if (!toggle.checked || !activeClientId) return;

            const liveScreen = document.getElementById('live-screen');
            const rect = liveScreen.getBoundingClientRect();
            const clickXPercent = (event.clientX - rect.left) / rect.width;
            const clickYPercent = (event.clientY - rect.top) / rect.height;
            
            socket.emit('web_mouse_click', { client_id: activeClientId, x_pct: clickXPercent, y_pct: clickYPercent });
        }

        function handleKeyboardInput(event) {
            const toggle = document.getElementById('control-toggle');
            if (!toggle.checked || !activeClientId) return;

            if (event.key !== 'F12' && event.key !== 'F5' && event.key !== 'F11') {
                event.preventDefault();
            }

            socket.emit('web_keyboard_input', {
                client_id: activeClientId,
                key: event.key,
                keyCode: event.keyCode,
                shift: event.shiftKey,
                ctrl: event.ctrlKey,
                alt: event.altKey
            });
        }

        function sendPhoneText() {
            const input = document.getElementById('phone-keyboard-text');
            if (!activeClientId || !input.value) return;
            socket.emit('web_keyboard_input', { client_id: activeClientId, text: input.value });
            input.value = '';
        }

        function sendVirtualKey(key) {
            if (!activeClientId) return;
            socket.emit('web_keyboard_input', { client_id: activeClientId, key: key });
        }

        function sendAlert() {
            const input = document.getElementById('alert-input');
            if (!input.value || !activeClientId) return;
            socket.emit('web_send_message', { client_id: activeClientId, message: input.value });
            input.value = '';
        }

        function sendCmd() {
            // בוטל במכוון מטעמי אבטחה - ראה handle_web_send_command בשרת
            document.getElementById('terminal-output').textContent +=
                "\\n[run_command בוטל מטעמי אבטחה - השתמש בפעולות הספציפיות בדשבורד]";
        }

        function pushClipboard() {
            const txt = document.getElementById('clipboard-text').value;
            if (!txt || !activeClientId) return;
            socket.emit('web_push_clipboard', { client_id: activeClientId, text: txt });
            document.getElementById('clipboard-text').value = '';
        }

        function pullClipboard() {
            if (activeClientId) {
                socket.emit('web_pull_clipboard', { client_id: activeClientId });
            }
        }

        function sendFileToClient() {
            const fileInput = document.getElementById('file-input');
            const statusDiv = document.getElementById('file-status');
            if (fileInput.files.length === 0 || !activeClientId) return;

            const file = fileInput.files[0];
            const reader = new FileReader();
            statusDiv.innerText = "שולח...";

            reader.onload = function(evt) {
                const arrayBuffer = evt.target.result;
                const base64Data = btoa(
                    new Uint8Array(arrayBuffer)
                        .reduce((data, byte) => data + String.fromCharCode(byte), '')
                );
                socket.emit('web_send_file', {
                    client_id: activeClientId,
                    filename: file.name,
                    filedata: base64Data
                });
                statusDiv.innerText = "נשלח בהצלחה!";
                fileInput.value = '';
            };
            reader.readAsArrayBuffer(file);
        }
    </script>
</body>
</html>
"""

# UDP Discovery Beacon Receiver
#
# אבטחה: בגרסה הקודמת כל מכשיר ברשת המקומית שעונה "OFFER_SERVER" ראשון -
# מנצח, בלי שום אימות. זה אפשר לכל תלמיד (או כל מכשיר אחר ברשת) להריץ
# את אותו קוד ולהתחזות לשרת, ואז לשלוח ללקוחות האמיתיים run_python/
# run_command ולקבל הרצת קוד מלאה על מחשבי כל שאר התלמידים - בלי לפרוץ
# שום דבר, רק לענות מהר יותר לשידור UDP.
#
# התיקון: הלקוח שולח nonce אקראי, והשרת חייב להוכיח שהוא מכיר את
# SECURITY_TOKEN (HMAC על ה-nonce) כדי שהלקוח יסכים לבטוח בכתובת שלו.
# מגבלה שנשארת: הטוקן עצמו מוטמע בקובץ ה-exe המופץ, כך שתלמיד עם ידע
# טכני עדיין יכול לחלץ אותו מהבינארי ולהתחזות. זה מעלה את רף הקושי
# משמעותית (מגזענות UDP טריוויאלית -> צריך לפרק exe), אבל לא פותר
# את הבעיה המהותית של סוד משותף שמוטבע בקוד. פתרון מלא יותר ידרוש
# מנגנון הרשמה/מפתחות פר-פריסה, לא רק תיקון הפרוטוקול.
def udp_discovery_listener():
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        udp_sock.bind(("0.0.0.0", PORT_DISCOVERY))
        print(f"[*] UDP Discovery Server is listening on port {PORT_DISCOVERY}...")
    except Exception as e:
        print(f"[-] Error starting UDP Discovery: {e}")
        return

    while True:
        try:
            data, addr = udp_sock.recvfrom(1024)
            if data.startswith(b"DISCOVER_SERVER:"):
                nonce = data.split(b":", 1)[1]
                proof = hmac.new(SECURITY_TOKEN.encode(), nonce, hashlib.sha256).hexdigest()
                udp_sock.sendto(b"OFFER_SERVER:" + proof.encode(), addr)
        except Exception as e:
            print(f"[-] Discovery exception: {e}")

# Base functions to send TCP packets securely
def send_tcp_packet(client_socket, packet_type, payload_dict):
    try:
        packet = {"type": packet_type, "payload": payload_dict}
        raw_data = json.dumps(packet).encode('utf-8')
        length_prefix = len(raw_data).to_bytes(4, byteorder='big')
        client_socket.sendall(length_prefix + raw_data)
    except Exception as e:
        print(f"[-] Error sending packet {packet_type}: {e}")

MAX_TCP_PACKET_SIZE = 20 * 1024 * 1024  # 20MB - נדיב מספיק לפריים מסך, קטן מספיק למנוע ניצול לרעה

def receive_tcp_packet(client_socket):
    try:
        length_bytes = client_socket.recv(4)
        if not length_bytes or len(length_bytes) < 4:
            return None
        length = int.from_bytes(length_bytes, byteorder='big')

        # --- אבטחה/יציבות: הגנה מפני מיצוי זיכרון (DoS) ---
        # בלי הגבלה כאן, כל צד שני על החיבור (כולל לקוח פרוץ, או כל
        # מי שמצליח לפתוח חיבור TCP גולמי לפורט הזה) יכול להצהיר על
        # אורך כמעט 4GB (המקסימום שניתן לייצג ב-4 בתים) ולגרום לשרת
        # להקצות זיכרון ענק בכל חיבור - מניעת שירות זולה.
        if length > MAX_TCP_PACKET_SIZE:
            print(f"[-] Rejecting oversized packet: declared length={length}")
            return None

        data = bytearray()
        while len(data) < length:
            chunk = client_socket.recv(length - len(data))
            if not chunk:
                return None
            data.extend(chunk)
            
        return json.loads(data.decode('utf-8'))
    except Exception:
        return None

# TCP Student Network Worker
def tcp_client_handler(client_socket, addr):
    client_id = None
    print(f"[*] Raw connection received from {addr}")
    try:
        reg_packet = receive_tcp_packet(client_socket)
        if not reg_packet or reg_packet.get('type') != 'register':
            client_socket.close()
            return
        
        payload = reg_packet.get('payload', {})
        if payload.get('token') != SECURITY_TOKEN:
            print(f"[-] Register rejected for {addr} - security token mismatch.")
            client_socket.close()
            return

        display_name = payload.get('display_name', f"Unknown_{addr[0]}")
        client_id = f"client_{int(time.time() * 1000)}"

        with clients_lock:
            connected_clients[client_id] = {
                'socket': client_socket,
                'display_name': display_name,
                'alias': None,
                'group': None,
                'is_kiosk': False,
                # --- תיקון: לפני כן לא היה שדה כזה בכלל ---
                # כך שלא היה איך לדעת/להציג האם מחשב ספציפי נעול, ומצב
                # הנעילה האישי היה יכול להתבדר מהמצב האמיתי בלקוח (למשל
                # אחרי ריענון הדשבורד). מאתחלים לפי מצב הנעילה הגלובלי
                # הנוכחי, כי זה בדיוק מה שנשלח ללקוח כמה שורות למטה.
                'is_locked': global_lock_state,
                'focus_stream': False,
                'alt_tab_count': 0
            }

        print(f"[+] Client {display_name} registered successfully with ID: {client_id}")
        
        # Notify web interface
        socketio.emit('classroom_client_connected', {
            'client_id': client_id,
            'display_name': display_name,
            'alias': None,
            'group': None,
            'is_kiosk': False,
            'is_locked': global_lock_state
        })

        if global_lock_state:
            send_tcp_packet(client_socket, "lock", {})

        # Handle incoming student requests/events
        while True:
            packet = receive_tcp_packet(client_socket)
            if packet is None:
                break
            
            p_type = packet.get('type')
            p_payload = packet.get('payload', {})

            if p_type == 'screen_frame':
                socketio.emit('classroom_screen_update', {
                    'client_id': client_id,
                    'img': p_payload.get('img')
                })
            elif p_type == 'cmd_result':
                socketio.emit('classroom_command_result', {
                    'client_id': client_id,
                    'result': p_payload.get('result')
                })
            elif p_type == 'clipboard_pulled':
                socketio.emit('classroom_clipboard_pulled', {
                    'client_id': client_id,
                    'text': p_payload.get('text')
                })
            elif p_type == 'usb_event':
                socketio.emit('classroom_usb_event', {
                    'display_name': display_name
                })
            elif p_type == 'alt_tab_detected':
                with clients_lock:
                    if client_id in connected_clients:
                        connected_clients[client_id]['alt_tab_count'] += 1
                socketio.emit('classroom_suspicious_event', {
                    'client_id': client_id
                })
            elif p_type == 'poll_vote':
                global active_poll
                if active_poll:
                    option_selected = p_payload.get('option')
                    if option_selected == 'opt1':
                        active_poll['votes_opt1'] += 1
                    elif option_selected == 'opt2':
                        active_poll['votes_opt2'] += 1
                    
                    socketio.emit('classroom_poll_results', active_poll)

    except Exception as e:
        print(f"[-] Client handler exception for {addr}: {e}")
    finally:
        client_socket.close()
        if client_id:
            with clients_lock:
                if client_id in connected_clients:
                    del connected_clients[client_id]
            print(f"[-] Client {client_id} disconnected.")
            socketio.emit('classroom_client_disconnected', {'client_id': client_id})

def tcp_server_listener():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", PORT_TCP))
    server.listen(50)
    print(f"[*] TCP Main Hub is listening on port {PORT_TCP}...")
    while True:
        try:
            client_socket, addr = server.accept()
            threading.Thread(target=tcp_client_handler, args=(client_socket, addr), daemon=True).start()
        except Exception as e:
            print(f"[-] Master TCP Listener error: {e}")

# Web Routes
@app.route('/', methods=['GET', 'POST'])
def login():
    if session.get('authorized') == True:
        return redirect(url_for('admin_dashboard'))

    client_ip = request.remote_addr or 'unknown'
    error = None

    # --- אבטחה: טוקן CSRF לטופס ההתחברות ---
    # בלי טוקן כזה, דף זדוני יכול לגרום לדפדפן של מישהו אחר לשלוח POST
    # לכתובת הזו בלי ידיעתו (CSRF) - כולל בלולאה, מה שהופך את מנגנון
    # חסימת-ניסיונות-כושלים לכלי תקיפה: לנעול את כתובת ה-IP האמיתית של
    # המורה מחוץ למערכת ל-5 דקות, גם בלי שהתוקף מנחש את הסיסמה בפועל.
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets_mod.token_hex(16)
    csrf_token = session['csrf_token']

    wait = _login_seconds_until_unlocked(client_ip)
    if wait > 0:
        return render_template_string(
            LOGIN_HTML,
            error=f"יותר מדי ניסיונות כושלים. נסה שוב בעוד כ-{wait} שניות.",
            csrf_token=csrf_token)

    if request.method == 'POST':
        submitted_csrf = request.form.get('csrf_token', '')
        submitted_pw = request.form.get('password', '')
        if not hmac.compare_digest(submitted_csrf, csrf_token):
            error = "הבקשה פגה תוקף - רענן את הדף ונסה שוב."
        # --- אבטחה: קידוד ל-UTF-8 לפני ההשוואה ---
        # hmac.compare_digest זורק TypeError על מחרוזות str עם תווים
        # לא-ASCII. קלט אמיתי בשדה סיסמה יכול לכלול עברית (למשל הקלדה
        # בטעות בפריסת מקלדת לא נכונה), ואז הבקשה הייתה קורסת ב-500
        # במקום להציג "סיסמה שגויה". קידוד מפורש ל-bytes פותר את זה
        # עבור כל קלט, בלי לפגוע בבטיחות-הזמן של ההשוואה.
        elif hmac.compare_digest(submitted_pw.encode('utf-8'), ACCESS_PASSWORD.encode('utf-8')):
            session.permanent = True
            session['authorized'] = True
            _login_record_success(client_ip)
            return redirect(url_for('admin_dashboard'))
        else:
            _login_record_failure(client_ip)
            error = "סיסמת גישה שגויה!"
    return render_template_string(LOGIN_HTML, error=error, csrf_token=csrf_token)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/dashboard')
def admin_dashboard():
    if not session.get('authorized') == True:
        return redirect(url_for('login'))
    return render_template_string(HTML_TEMPLATE)

# Socket.IO Event Handlers

# --- אבטחה: תוקן באג קריטי - אימות חסר על חיבורי Socket.IO ---
# עד כה, אף אחד מ-handlers של Socket.IO למטה (צפייה במסך, שליטה
# בעכבר/מקלדת, נעילה, שליחת קבצים, קריאת/כתיבת לוח העתקה ועוד) לא
# בדק את session['authorized']. המשמעות בפועל: עמוד ה-login עם אכיפת
# הסיסמה החזקה הגן רק על ה-route של http://.../ (טעינת הדף) - אבל כל
# מי שידע את הכתובת/פורט של השרת יכול היה לפתוח חיבור Socket.IO גולמי
# ישירות (בלי לעבור את login() בכלל, ובלי לדעת את הסיסמה) ולשלוט
# מיידית בכל מחשבי הכיתה. כלומר כל שכבת ההגנה של הסיסמה הייתה עקיפה
# לחלוטין דרך הערוץ הזה.
# התיקון: כל חיבור Socket.IO חדש נבדק כאן מול אותה session שנוצרת
# ב-login() (מגיעה מאותה עוגיית דפדפן) - מי שלא התחבר/אושר נזרק מיד.
# עוגיית ה-session חייבת להיות SameSite=Lax (מוגדר למעלה) כדי שהבדיקה
# הזו לא תיעקף ע"י חיבור Socket.IO ממקור cross-site.
@socketio.on('connect')
def handle_socket_connect():
    if not session.get('authorized'):
        audit_logger.info(
            f"SOCKET_CONNECT_REJECTED unauthenticated ip={request.remote_addr}")
        return False  # flask-socketio מפרש False כסירוב לחיבור (ניתוק מיידי)

@socketio.on('web_request_initial_clients')
def handle_web_request_initial_clients():
    initial_list = []
    with clients_lock:
        for cid, info in connected_clients.items():
            initial_list.append({
                'client_id': cid,
                'display_name': info['display_name'],
                'alias': info['alias'],
                'group': info['group'],
                'is_kiosk': info['is_kiosk'],
                'alt_tab_count': info['alt_tab_count']
            })
    emit('classroom_initial_clients', initial_list)
    emit('classroom_lock_state', {'locked': global_lock_state})
    
    global active_poll
    if active_poll:
        emit('classroom_poll_results', active_poll)

@socketio.on('web_rename_client')
def handle_web_rename_client(data):
    with clients_lock:
        client = connected_clients.get(data.get('client_id'))
        if client:
            client['alias'] = data.get('alias')

@socketio.on('web_assign_group')
def handle_web_assign_group(data):
    with clients_lock:
        client = connected_clients.get(data.get('client_id'))
        if client:
            client['group'] = data.get('group') or None

@socketio.on('web_toggle_stream')
def handle_web_toggle_stream(data):
    with clients_lock:
        client = connected_clients.get(data.get('client_id'))
        if client:
            state = data.get('start', False)
            client['focus_stream'] = state
            send_tcp_packet(client['socket'], "toggle_stream", {"start": state})

@socketio.on('web_toggle_control')
def handle_web_toggle_control(data):
    with clients_lock:
        client = connected_clients.get(data.get('client_id'))
        if client:
            send_tcp_packet(client['socket'], "toggle_control", {"enabled": data.get('enabled', False)})

@socketio.on('web_toggle_drunk_mouse')
def handle_web_toggle_drunk_mouse(data):
    with clients_lock:
        client = connected_clients.get(data.get('client_id'))
        if client:
            send_tcp_packet(client['socket'], "toggle_drunk_mouse", {"enabled": data.get('enabled', False)})

@socketio.on('web_trigger_sound')
def handle_web_trigger_sound(data):
    with clients_lock:
        client = connected_clients.get(data.get('client_id'))
        if client:
            send_tcp_packet(client['socket'], "play_sound", {"sound_type": data.get('sound_type')})

@socketio.on('web_toggle_global_lock')
def handle_web_toggle_global_lock(data):
    global global_lock_state
    global_lock_state = False
    with clients_lock:
        for cid, client in connected_clients.items():
            send_tcp_packet(client['socket'], "unlock", {})
    socketio.emit('classroom_lock_state', {'locked': global_lock_state})

@socketio.on('web_toggle_individual_lock')
def handle_web_toggle_individual_lock(data):
    with clients_lock:
        client = connected_clients.get(data.get('client_id'))
        if client:
            send_tcp_packet(client['socket'], "unlock", {})

@socketio.on('web_toggle_global_kiosk')
def handle_web_toggle_global_kiosk(data):
    kiosk_state = data.get('kiosk', False)
    with clients_lock:
        for cid, client in connected_clients.items():
            client['is_kiosk'] = kiosk_state
            send_tcp_packet(client['socket'], "toggle_kiosk", {"enabled": kiosk_state})
            # Also notify clients about badge changes
            socketio.emit('classroom_client_connected', {
                'client_id': cid,
                'display_name': client['display_name'],
                'alias': client['alias'],
                'group': client['group'],
                'is_kiosk': kiosk_state
            })

@socketio.on('web_toggle_individual_kiosk')
def handle_web_toggle_individual_kiosk(data):
    with clients_lock:
        client = connected_clients.get(data.get('client_id'))
        if client:
            new_state = not client['is_kiosk']
            client['is_kiosk'] = new_state
            send_tcp_packet(client['socket'], "toggle_kiosk", {"enabled": new_state})
            socketio.emit('classroom_client_connected', {
                'client_id': data.get('client_id'),
                'display_name': client['display_name'],
                'alias': client['alias'],
                'group': client['group'],
                'is_kiosk': new_state
            })

@socketio.on('web_start_poll')
def handle_web_start_poll(data):
    global active_poll
    active_poll = {
        'question': data.get('question'),
        'opt1': data.get('opt1'),
        'opt2': data.get('opt2'),
        'votes_opt1': 0,
        'votes_opt2': 0
    }
    with clients_lock:
        for cid, client in connected_clients.items():
            send_tcp_packet(client['socket'], "start_poll", {
                "question": active_poll['question'],
                "opt1": active_poll['opt1'],
                "opt2": active_poll['opt2']
            })
    socketio.emit('classroom_poll_results', active_poll)

@socketio.on('web_stop_poll')
def handle_web_stop_poll():
    global active_poll
    active_poll = None
    with clients_lock:
        for cid, client in connected_clients.items():
            send_tcp_packet(client['socket'], "stop_poll", {})
    socketio.emit('classroom_poll_stopped', {})

@socketio.on('web_update_blacklist')
def handle_web_update_blacklist(data):
    global blacklist_programs
    raw_list = data.get('list', '')
    if raw_list.strip():
        blacklist_programs = [p.strip().lower() for p in raw_list.split(",") if p.strip()]
    else:
        blacklist_programs = []
    
    with clients_lock:
        for cid, client in connected_clients.items():
            send_tcp_packet(client['socket'], "update_blacklist", {"blacklist": blacklist_programs})

@socketio.on('web_mute_all')
def handle_web_mute_all():
    with clients_lock:
        for cid, client in connected_clients.items():
            send_tcp_packet(client['socket'], "mute_volume", {})

@socketio.on('web_mute_specific')
def handle_web_mute_specific(data):
    with clients_lock:
        client = connected_clients.get(data.get('client_id'))
        if client:
            send_tcp_packet(client['socket'], "mute_volume", {})

@socketio.on('web_launch_url_all')
def handle_web_launch_url_all(data):
    with clients_lock:
        for cid, client in connected_clients.items():
            send_tcp_packet(client['socket'], "open_url", {"url": data.get('url')})

@socketio.on('web_mouse_click')
def handle_web_mouse_click(data):
    with clients_lock:
        client = connected_clients.get(data.get('client_id'))
        if client:
            send_tcp_packet(client['socket'], "mouse_click", {"x_pct": data.get('x_pct'), "y_pct": data.get('y_pct')})

@socketio.on('web_keyboard_input')
def handle_web_keyboard_input(data):
    with clients_lock:
        client = connected_clients.get(data.get('client_id'))
        if client:
            send_tcp_packet(client['socket'], "keyboard_input", {
                "key": data.get('key'),
                "text": data.get('text'),
                "keyCode": data.get('keyCode'),
                "shift": data.get('shift'),
                "ctrl": data.get('ctrl'),
                "alt": data.get('alt')
            })

@socketio.on('web_send_message')
def handle_web_send_message(data):
    with clients_lock:
        client = connected_clients.get(data.get('client_id'))
        if client:
            send_tcp_packet(client['socket'], "show_alert", {"message": data.get('message')})

@socketio.on('web_send_command')
def handle_web_send_command(data):
    # --- אבטחה: run_command בוטל במכוון ---
    # הרצת פקודת shell שרירותית על כל מחשבי הכיתה, מוגנת רק בסוד
    # משותף שמוטבע בקובץ exe מופץ, היא סיכון גדול מדי ביחס לתועלת -
    # בטח ברגע שהשרת נגיש מעבר לרשת המקומית. הפעולות הקיימות (נעילה,
    # הודעה, פתיחת URL, kiosk וכו') מכסות את הצרכים הלגיטימיים.
    # אם צריך פעולה ספציפית שלא קיימת - עדיף להוסיף handler ממוקד
    # לאותה פעולה בדיוק, לא לפתוח shell כללי.
    audit_logger.info(
        f"RUN_COMMAND_BLOCKED target={data.get('client_id')} "
        f"attempted_command={data.get('command')!r}")
    emit('command_result', {'result': '[חסום] run_command בוטל מטעמי אבטחה. השתמש בפעולות הספציפיות בדשבורד.'})

@socketio.on('web_run_python')
def handle_web_run_python(data):
    # --- אבטחה: run_python בוטל במכוון (ראה handle_web_send_command) ---
    audit_logger.info(
        f"RUN_PYTHON_BLOCKED target={data.get('client_id')} "
        f"attempted_code={data.get('code')!r}")
    emit('command_result', {'result': '[חסום] run_python בוטל מטעמי אבטחה. השתמש בפעולות הספציפיות בדשבורד.'})

@socketio.on('web_push_clipboard')
def handle_web_push_clipboard(data):
    with clients_lock:
        client = connected_clients.get(data.get('client_id'))
        if client: send_tcp_packet(client['socket'], "push_clipboard", {"text": data.get('text')})

@socketio.on('web_pull_clipboard')
def handle_web_pull_clipboard(data):
    with clients_lock:
        client = connected_clients.get(data.get('client_id'))
        if client: send_tcp_packet(client['socket'], "pull_clipboard", {})

@socketio.on('web_send_file')
def handle_web_send_file(data):
    with clients_lock:
        client = connected_clients.get(data.get('client_id'))
        if client: send_tcp_packet(client['socket'], "save_file", {"filename": data.get('filename'), "filedata_b64": data.get('filedata')})

# Dynamic FPS Worker
def mosaic_thumbnail_worker():
    while True:
        try:
            with clients_lock:
                for cid, client in connected_clients.items():
                    if not client['focus_stream']:
                        send_tcp_packet(client['socket'], "request_thumbnail", {})
            time.sleep(5)
        except Exception:
            pass

if __name__ == '__main__':
    threading.Thread(target=udp_discovery_listener, daemon=True).start()
    threading.Thread(target=tcp_server_listener, daemon=True).start()
    threading.Thread(target=mosaic_thumbnail_worker, daemon=True).start()
    
    # Run the Flask Socket.IO application
    socketio.run(app, host='0.0.0.0', port=5000, debug=False, allow_unsafe_werkzeug=True)
