import json
import socket
import threading
import time
import base64
import os
import sys
import subprocess
import csv
import hmac
import hashlib
import secrets as secrets_mod
import tkinter as tk
from tkinter import messagebox
import pyautogui
import pynput
from PIL import ImageGrab, Image
import io

# --- הרצה בלי מסך שחור: הפניית stdout/stderr לקובץ לוג, רק כשצריך ---
# בהרצה עם pythonw.exe, או בבנייה עם PyInstaller --noconsole/--windowed
# (המצב הרצוי ללקוח הזה בפריסה בפועל על מחשבי תלמידים), אין קונסולה
# בכלל - ו-sys.stdout/sys.stderr הם None. כל print() באיזשהו thread
# ברקע (יש כאן המון) היה זורק AttributeError בקריאה הראשונה ומפיל את
# ה-thread הזה בשקט, בלי שום דרך לדעת שזה קרה.
# הבדיקה כאן פועלת רק כשבאמת אין קונסולה (sys.stdout is None) - כשמריצים
# רגיל מטרמינל/דיבאגר (כמו עכשיו), sys.stdout קיים ותקין ולא נוגעים
# בכלום, כך שההתנהגות וההדפסות למסך נשארות בדיוק כמו שהיו.
if sys.stdout is None or sys.stderr is None:
    LOG_FILE_PATH = os.path.join(os.path.expanduser('~'), 'classroom_client.log')
    try:
        _log_file = open(LOG_FILE_PATH, 'a', buffering=1, encoding='utf-8')
    except Exception:
        _log_file = io.StringIO()  # גיבוי אחרון: בולע פלט בלי לקרוס אם אין הרשאת כתיבה בכלל
    sys.stdout = _log_file
    sys.stderr = _log_file
    print(f"\n=== Classroom client starting {time.strftime('%Y-%m-%d %H:%M:%S')} (no console attached) ===")

# הגדרות חיבור ואבטחה (חייב להתאים להגדרות השרת)
# אבטחה: SECURITY_TOKEN חייב להיות זהה, אות-באות, לזה שמוגדר בשרת
# (CLASSROOM_SECURITY_TOKEN). אם מוגדר משתנה סביבה בזמן הקומפילציה/הרצה
# של הלקוח - הוא ישמש; אחרת נופל לערך ברירת המחדל שחייב להתאים לשרת.
PORT_DISCOVERY = 15001
PORT_TCP = 5002
SECURITY_TOKEN = os.environ.get('CLASSROOM_SECURITY_TOKEN', "MyClassroomSecured123!")

# הגדרות פנימיות של הלקוח
DISPLAY_NAME = socket.gethostname()  # שם המחשב הנוכחי ברשת
running = True
server_ip = None
tcp_socket = None

# מצבי מערכת
is_locked = False
is_kiosk = False
lock_window = None
control_enabled = False
drunk_mouse_active = False
blacklist_programs = []
alt_tab_count = 0

# פונקציות עזר לפרוטוקול ה-TCP
def send_tcp_packet(sock, packet_type, payload_dict):
    try:
        packet = {"type": packet_type, "payload": payload_dict}
        raw_data = json.dumps(packet).encode('utf-8')
        length_prefix = len(raw_data).to_bytes(4, byteorder='big')
        sock.sendall(length_prefix + raw_data)
    except Exception as e:
        print(f"[-] Error sending packet {packet_type}: {e}")

MAX_TCP_PACKET_SIZE = 20 * 1024 * 1024  # 20MB - נדיב מספיק לפריים מסך, קטן מספיק למנוע ניצול לרעה

def receive_tcp_packet(sock):
    try:
        length_bytes = sock.recv(4)
        if not length_bytes or len(length_bytes) < 4:
            return None
        length = int.from_bytes(length_bytes, byteorder='big')

        # --- אבטחה/יציבות: הגנה מפני מיצוי זיכרון (DoS) ---
        # מי שמתחזה לשרת (או שרת אמיתי שנפרץ) יכול להצהיר על אורך
        # ענק ולגרום ללקוח להקצות זיכרון עצום. ראה גם התיקון המקביל
        # בצד השרת ב-1.py.
        if length > MAX_TCP_PACKET_SIZE:
            print(f"[-] Rejecting oversized packet: declared length={length}")
            return None

        data = bytearray()
        while len(data) < length:
            chunk = sock.recv(length - len(data))
            if not chunk:
                return None
            data.extend(chunk)
            
        return json.loads(data.decode('utf-8'))
    except Exception:
        return None

# מציאת השרת ברשת המקומית באמצעות UDP Broadcast
#
# אבטחה: בעבר כל מכשיר שהגיב "OFFER_SERVER" ראשון היה מתקבל כשרת
# האמיתי, בלי שום אימות - כלומר כל מכשיר ברשת (למשל תלמיד שמריץ עותק
# של קוד השרת) יכול היה להתחזות לשרת ולקבל שליטה מלאה על הלקוח הזה.
# עכשיו: שולחים nonce אקראי, והתשובה חייבת לכלול הוכחה קריפטוגרפית
# (HMAC עם SECURITY_TOKEN המשותף) שהמגיב באמת מכיר את הטוקן. תשובות
# בלי הוכחה תקינה נזרקות, וממשיכים לחכות/לנסות שוב.
def discover_server_ip():
    print("[*] Searching for classroom server via UDP Discovery...")
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)

    while True:
        try:
            nonce = secrets_mod.token_bytes(16)
            udp_sock.sendto(b"DISCOVER_SERVER:" + nonce, ("255.255.255.255", PORT_DISCOVERY))

            deadline = time.time() + 3.0
            found_ip = None
            while time.time() < deadline:
                udp_sock.settimeout(max(0.1, deadline - time.time()))
                try:
                    data, addr = udp_sock.recvfrom(1024)
                except socket.timeout:
                    break
                if not data.startswith(b"OFFER_SERVER:"):
                    continue
                proof = data.split(b":", 1)[1]
                expected = hmac.new(SECURITY_TOKEN.encode(), nonce, hashlib.sha256).hexdigest()
                if hmac.compare_digest(proof.decode(errors='ignore'), expected):
                    found_ip = addr[0]
                    break
                else:
                    print(f"[!] Ignoring unverified/spoofed server response from {addr[0]}")

            if found_ip:
                print(f"[+] Verified server found at: {found_ip}")
                return found_ip

            print("[-] No verified server found. Retrying...")
            time.sleep(2)
        except Exception as e:
            print(f"[-] Discovery exception: {e}")
            time.sleep(2)

# מנגנון צילום מסך וכיווץ
def capture_screen_base64(quality=45, resize_factor=0.6):
    try:
        screenshot = ImageGrab.grab()
        # הקטנת רזולוציה לחיסכון ברוחב פס
        w, h = screenshot.size
        screenshot = screenshot.resize((int(w * resize_factor), int(h * resize_factor)), Image.Resampling.LANCZOS)
        
        buffer = io.BytesIO()
        screenshot.save(buffer, format="JPEG", quality=quality)
        return base64.b64encode(buffer.getvalue()).decode('utf-8')
    except Exception as e:
        print(f"[-] Capture error: {e}")
        return ""

# יצירת מסך חסימה/נעילה מלא
def show_lock_screen(title="המחשב ננעל על ידי המורה", message="נא להקשיב למורה בכיתה"):
    global lock_window, is_locked
    if lock_window is not None:
        return
    
    def build_gui():
        global lock_window
        lock_window = tk.Tk()
        lock_window.title("Locked")
        lock_window.attributes("-fullscreen", True)
        lock_window.attributes("-topmost", True)
        lock_window.config(bg="#151823")
        
        # מניעת סגירה בדרכים סטנדרטיות
        lock_window.protocol("WM_DELETE_WINDOW", lambda: None)
        
        label_title = tk.Label(lock_window, text=title, font=("Segoe UI", 36, "bold"), fg="#ff4a5a", bg="#151823")
        label_title.pack(expand=True, fill='both')
        
        label_msg = tk.Label(lock_window, text=message, font=("Segoe UI", 20), fg="#a6accd", bg="#151823")
        label_msg.place(relx=0.5, rely=0.6, anchor="center")

        # לולאת מניעת בריחה בתוך ה-GUI
        def force_focus():
            if is_locked and lock_window:
                lock_window.focus_force()
                lock_window.after(500, force_focus)
        
        lock_window.after(100, force_focus)
        lock_window.mainloop()

    threading.Thread(target=build_gui, daemon=True).start()

def remove_lock_screen():
    global lock_window
    if lock_window:
        lock_window.destroy()
        lock_window = None

# מנגנון סקר מהיר (Quick Poll)
def show_poll_dialog(question, opt1, opt2):
    def submit_vote(option):
        send_tcp_packet(tcp_socket, "poll_vote", {"option": option})
        poll_win.destroy()

    poll_win = tk.Tk()
    poll_win.title("סקר כיתתי מהיר")
    poll_win.attributes("-topmost", True)
    poll_win.geometry("350x200")
    poll_win.config(bg="#151823")
    poll_win.protocol("WM_DELETE_WINDOW", lambda: None)

    lbl = tk.Label(poll_win, text=question, font=("Segoe UI", 14, "bold"), fg="#ffffff", bg="#151823", wraplength=300, justify="center")
    lbl.pack(pady=25)

    btn_frame = tk.Frame(poll_win, bg="#151823")
    btn_frame.pack(pady=10)

    b1 = tk.Button(btn_frame, text=opt1, font=("Segoe UI", 11, "bold"), bg="#4fe090", fg="#151823", width=12, command=lambda: submit_vote('opt1'))
    b1.pack(side="left", padx=10)

    b2 = tk.Button(btn_frame, text=opt2, font=("Segoe UI", 11, "bold"), bg="#4d70ff", fg="#ffffff", width=12, command=lambda: submit_vote('opt2'))
    b2.pack(side="right", padx=10)

    poll_win.mainloop()

# חסימת מקשים ברמת מערכת ההפעלה (Windows)
def low_level_keyboard_listener():
    # Keyboard blocking is disabled: users always retain their local keyboard.
    return
    # מניעת שימוש בצירופי מקשים אסורים במצבי נעילה או קיוסק
    def on_press(key):
        global is_locked, is_kiosk, alt_tab_count
        if is_locked or is_kiosk:
            # בדיקת ניסיונות בריחה באמצעות Alt+Tab
            if key == pynput.keyboard.Key.tab or getattr(key, 'char', None) == '\t':
                # אם המקש נלחץ יחד עם Alt
                pass 
            
    # מאזין גלובלי שמדווח לשרת על אירועי Alt+Tab
    def on_release(key):
        global tcp_socket
        # זיהוי שחרור Alt+Tab
        if key == pynput.keyboard.Key.tab:
            # שליחת התראה לשרת
            if tcp_socket:
                send_tcp_packet(tcp_socket, "alt_tab_detected", {})

    listener = pynput.keyboard.Listener(on_press=on_press, on_release=on_release, suppress=False)
    listener.start()

# מנגנון העכבר השיכור (Drunk Mouse)
def drunk_mouse_loop():
    import random
    while True:
        if drunk_mouse_active:
            try:
                # הזזה אקראית קטנה של העכבר
                dx = random.randint(-15, 15)
                dy = random.randint(-15, 15)
                pyautogui.moveRel(dx, dy)
            except Exception:
                # למשל pyautogui.FailSafeException אם העכבר הגיע בטעות
                # לפינת ה-failsafe - לא רוצים שה-thread הזה ימות על זה.
                pass
        time.sleep(0.1)

# בדיקת תוכנות חסומות ברקע (Blacklist Program Killer)
def blacklist_killer_worker():
    # --- אבטחה/UX: מונע הבזק חלון קונסולה בכל בדיקה ---
    # כשהתהליך הראשי רץ בלי קונסולה בכלל (pythonw/--noconsole), כל
    # קריאה ל-subprocess שמריצה תוכנת קונסולה (tasklist/taskkill) עדיין
    # פותחת חלון קונסולה חדש משלה ל-Windows, שמהבהב על המסך לרגע ונסגר -
    # וזה קורה כאן כל 3 שניות. CREATE_NO_WINDOW מונע את זה. getattr עם
    # ברירת מחדל 0 כדי שזה לא יקרוס אם מישהו ירוץ/יבדוק את הקובץ הזה
    # במערכת הפעלה שאינה Windows (התכונה קיימת רק ב-subprocess של Windows).
    _no_window_flag = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
    while True:
        if blacklist_programs:
            try:
                # קריאת כל התהליכים הרצים במחשב (מתאים ל-Windows).
                # shell=False + רשימת ארגומנטים: אין פירוש shell בכלל.
                output = subprocess.check_output(
                    ['tasklist', '/FI', 'STATUS eq running', '/FO', 'CSV'],
                    shell=False, creationflags=_no_window_flag
                ).decode('utf-8', errors='ignore')
                # שימוש במודול csv במקום פיצול ידני לפי "," - עמיד יותר
                # במקרה הקצה שבו שם תהליך מכיל פסיק בתוך המרכאות.
                for row in csv.reader(io.StringIO(output)):
                    if not row:
                        continue
                    proc_name = row[0].strip().lower()
                    for blocked in blacklist_programs:
                        if blocked in proc_name:
                            # --- אבטחה: הרצה כרשימת ארגומנטים, לא דרך shell ---
                            # os.system(f"...{proc_name}") מריץ דרך ה-shell
                            # ומייבא סיכון הזרקת פקודות אם אי-פעם יופיע
                            # תו מיוחד בשם תהליך. subprocess עם shell=False
                            # ורשימת ארגומנטים לא מפרש מטא-תווים בכלל.
                            try:
                                subprocess.run(
                                    ['taskkill', '/f', '/im', proc_name],
                                    shell=False, check=False,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    creationflags=_no_window_flag
                                )
                                print(f"[!] Blocked program killed: {proc_name}")
                            except Exception as kill_err:
                                print(f"[-] Failed to kill {proc_name}: {kill_err}")
            except Exception as e:
                print(f"[-] Blacklist check error: {e}")
        time.sleep(3.0)

# טיפול בהקלטות והשמעת אפקטים קוליים
def play_sound_effect(sound_type):
    import winsound
    if sound_type == 'beep':
        winsound.Beep(1000, 500)
    elif sound_type == 'error':
        winsound.PlaySound("SystemHand", winsound.SND_ALIAS | winsound.SND_ASYNC)
    elif sound_type == 'scare':
        # צפצוף מבהיל רציף
        for i in range(3):
            winsound.Beep(2000, 150)
            winsound.Beep(1500, 150)

# לולאת שליחת פריימים מהירה (כאשר המורה צופה במחשב בפוקוס)
def streaming_worker():
    global tcp_socket
    while True:
        try:
            if tcp_socket and control_enabled:
                frame_data = capture_screen_base64(quality=50, resize_factor=0.65)
                if frame_data:
                    send_tcp_packet(tcp_socket, "screen_frame", {"img": frame_data})
                time.sleep(0.08)  # כ-12 פריימים בשנייה
            else:
                time.sleep(0.5)
        except Exception:
            time.sleep(1)

# לולאת קבלת הפקודות המרכזית מהשרת
def main_listener_loop():
    global tcp_socket, is_locked, is_kiosk, control_enabled, drunk_mouse_active, blacklist_programs
    
    while True:
        packet = receive_tcp_packet(tcp_socket)
        if packet is None:
            print("[-] Connection lost to server. Attempting reconnection...")
            break
        
        p_type = packet.get('type')
        p_payload = packet.get('payload', {})

        if p_type == 'toggle_stream':
            # פתיחה/סגירה של שידור ה-Stream המהיר
            control_enabled = p_payload.get('start', False)
            print(f"[*] Focus stream state: {control_enabled}")

        elif p_type == 'request_thumbnail':
            # שידור תמונת thumbnail בודדת לצורך ה-Grid הכיתתי
            frame_data = capture_screen_base64(quality=30, resize_factor=0.4)
            if frame_data:
                send_tcp_packet(tcp_socket, "screen_frame", {"img": frame_data})

        elif p_type == 'lock':
            is_locked = False
            remove_lock_screen()

        elif p_type == 'unlock':
            is_locked = False
            remove_lock_screen()

        elif p_type == 'toggle_lock_state':
            is_locked = False
            remove_lock_screen()

        elif p_type == 'toggle_kiosk':
            is_kiosk = p_payload.get('enabled', False)
            print(f"[*] Kiosk mode changed to: {is_kiosk}")

        elif p_type == 'run_command':
            # --- אבטחה: בוטל במכוון ---
            # הלקוח מסרב להריץ פקודות shell שרירותיות שמגיעות מהרשת,
            # ללא קשר למי ששלח אותן - כולל "שרת" עם הטוקן הנכון. ההגנה
            # היחידה שהייתה כאן היא סוד משותף שמוטבע בקובץ ה-exe
            # המופץ, וזה לא מספיק כדי להצדיק הרצת קוד מלאה מרחוק.
            send_tcp_packet(tcp_socket, "cmd_result",
                             {"result": "[חסום בלקוח] run_command בוטל מטעמי אבטחה."})

        elif p_type == 'run_python':
            # --- אבטחה: בוטל במכוון (ראה run_command למעלה) ---
            send_tcp_packet(tcp_socket, "cmd_result",
                             {"result": "[חסום בלקוח] run_python בוטל מטעמי אבטחה."})

        elif p_type == 'mouse_click':
            # הדמיית לחיצת עכבר על פי אחוזים יחסיים של גודל המסך
            try:
                x_pct = float(p_payload.get('x_pct', 0))
                y_pct = float(p_payload.get('y_pct', 0))
                # הגבלה לטווח 0-1: קלט חריג/פגום לא אמור לגרום ללחיצה
                # מחוץ למסך או להפעיל את מנגנון ה-failsafe של pyautogui
                # (פינת 0,0), שהיה עלול להקריס thread שלם בלי תפיסה.
                x_pct = min(max(x_pct, 0.0), 1.0)
                y_pct = min(max(y_pct, 0.0), 1.0)
                screen_w, screen_h = pyautogui.size()
                target_x = int(x_pct * screen_w)
                target_y = int(y_pct * screen_h)
                pyautogui.click(target_x, target_y)
            except Exception as e:
                print(f"[-] Mouse click simulation error: {e}")

        elif p_type == 'keyboard_input':
            key_name = p_payload.get('key')
            text = p_payload.get('text')
            try:
                if isinstance(text, str) and text:
                    pyautogui.write(text[:2048], interval=0.01)
                elif isinstance(key_name, str) and key_name:
                    key_map = {
                        'Enter': 'enter', 'Backspace': 'backspace', 'Space': 'space',
                        'Tab': 'tab', 'Escape': 'esc', 'Delete': 'delete',
                        'ArrowUp': 'up', 'ArrowDown': 'down',
                        'ArrowLeft': 'left', 'ArrowRight': 'right',
                        'Home': 'home', 'End': 'end', 'PageUp': 'pageup', 'PageDown': 'pagedown'
                    }
                    key = key_map.get(key_name, key_name.lower())
                    modifiers = [name for enabled, name in (
                        (p_payload.get('ctrl'), 'ctrl'), (p_payload.get('alt'), 'alt'),
                        (p_payload.get('shift'), 'shift')) if enabled]
                    if modifiers:
                        pyautogui.hotkey(*modifiers, key)
                    else:
                        pyautogui.press(key)
            except Exception as e:
                print(f"[-] Key press simulation error: {e}")

        elif p_type == 'show_alert':
            msg = p_payload.get('message')
            threading.Thread(target=lambda: messagebox.showinfo("הודעה מהמורה", msg), daemon=True).start()

        elif p_type == 'play_sound':
            play_sound_effect(p_payload.get('sound_type'))

        elif p_type == 'toggle_drunk_mouse':
            drunk_mouse_active = p_payload.get('enabled', False)

        elif p_type == 'update_blacklist':
            blacklist_programs = p_payload.get('blacklist', [])
            print(f"[*] Updated blacklist programs: {blacklist_programs}")

        elif p_type == 'open_url':
            url = p_payload.get('url')
            try:
                # --- אבטחה: מגביל לסכימות http/https בלבד ---
                # מונע פתיחת סכימות עלולות-להיות-מסוכנות כמו file:// או
                # סכימות מותאמות-אישית של תוכנות מותקנות אחרות.
                if isinstance(url, str) and url.lower().startswith(('http://', 'https://')):
                    import webbrowser
                    webbrowser.open(url)
                else:
                    print(f"[-] Refusing to open non-http(s) URL: {url!r}")
            except Exception as e:
                print(f"[-] Error opening URL: {e}")

        elif p_type == 'push_clipboard':
            text = p_payload.get('text')
            try:
                import pyperclip
                pyperclip.copy(text if text is not None else '')
            except Exception as e:
                print(f"[-] Clipboard push error: {e}")

        elif p_type == 'pull_clipboard':
            current_clipboard = ''
            try:
                import pyperclip
                current_clipboard = pyperclip.paste()
            except Exception as e:
                print(f"[-] Clipboard pull error: {e}")
            send_tcp_packet(tcp_socket, "clipboard_pulled", {"text": current_clipboard})

        elif p_type == 'save_file':
            filename = p_payload.get('filename')
            b64_data = p_payload.get('filedata_b64')
            try:
                # --- אבטחה: מניעת Path Traversal / כתיבה מחוץ ל-Desktop ---
                # os.path.join מתעלם לגמרי מהארגומנט הראשון אם הארגומנט
                # השני הוא נתיב מוחלט (למשל "C:\Windows\System32\x.dll"),
                # וגם "..\..\..\" יכול לברוח מהתיקייה. מטפלים בזה במפורש
                # ולא מסתמכים רק על os.path.basename - הוא מזהה "\" כמפריד
                # תיקיות רק תחת ntpath (Windows); כדי שההגנה תהיה נכונה
                # בוודאות בלי תלות במודול path הפעיל, מנרמלים ידנית גם
                # "\" וגם "/" ולוקחים רק את רכיב השם האחרון.
                raw_name = (filename or '').strip()
                safe_filename = raw_name.replace('\\', '/').rsplit('/', 1)[-1].strip()
                if not safe_filename or safe_filename in ('.', '..'):
                    raise ValueError("Empty or invalid filename received")
                desktop_path = os.path.join(os.path.expanduser('~'), 'Desktop')
                output_filepath = os.path.join(desktop_path, safe_filename)
                with open(output_filepath, "wb") as f:
                    f.write(base64.b64decode(b64_data))
                print(f"[+] File saved to Desktop: {output_filepath}")
            except Exception as e:
                print(f"[-] Error saving received file: {e}")

        elif p_type == 'start_poll':
            q = p_payload.get('question')
            o1 = p_payload.get('opt1')
            o2 = p_payload.get('opt2')
            threading.Thread(target=show_poll_dialog, args=(q, o1, o2), daemon=True).start()

        elif p_type == 'mute_volume':
            # השתקת ווליום כללית אצל התלמיד
            try:
                # הדמיית לחיצה על כפתור השתק במקלדת מול Windows
                for _ in range(50):
                    pyautogui.press('volumedown')
                print("[*] Student system volume muted.")
            except Exception as e:
                print(f"[-] Mute error: {e}")

# פונקציית החיבור והלחיצת יד (Handshake) הראשונית
def start_connection():
    global tcp_socket, server_ip
    while True:
        server_ip = discover_server_ip()
        tcp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            tcp_socket.connect((server_ip, PORT_TCP))
            print(f"[+] Connected to master TCP Hub at {server_ip}")
            
            # שלב לחיצת היד והזדהות בטוחה
            register_payload = {
                "token": SECURITY_TOKEN,
                "display_name": DISPLAY_NAME
            }
            send_tcp_packet(tcp_socket, "register", register_payload)
            
            # התחלת לולאת ההאזנה
            main_listener_loop()
        except Exception as e:
            print(f"[-] Failed to maintain connection to server: {e}")
            time.sleep(3)

if __name__ == '__main__':
    # הרצת תהליכי הרקע השונים (חוטים)
    threading.Thread(target=low_level_keyboard_listener, daemon=True).start()
    threading.Thread(target=drunk_mouse_loop, daemon=True).start()
    threading.Thread(target=blacklist_killer_worker, daemon=True).start()
    threading.Thread(target=streaming_worker, daemon=True).start()
    
    # התחלת חיבור הרשת המרכזי (בחוט הראשי)
    start_connection()
