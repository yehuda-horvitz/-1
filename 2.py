import socket
import threading
import json
import tkinter as tk
from io import BytesIO
from PIL import Image, ImageTk

# פורטים קשיחים התואמים בדיוק לקוד הלקוח המקורי שלך
PORT_DISCOVERY = 5001
PORT_SERVER = 9988

class RemoteManagerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Remote Monitor - שליטה מלאה ותצוגה יציבה")
        self.root.geometry("1100x800")
        self.root.configure(bg="#2c3e50")
        
        self.client_socket = None
        self.setup_ui()
        
        # הפעלת תהליכוני הרשת ברקע
        threading.Thread(target=self.udp_discovery_responder, daemon=True).start()
        threading.Thread(target=self.tcp_server_main, daemon=True).start()

    def setup_ui(self):
        # סרגל מצב עליון
        self.status_frame = tk.Frame(self.root, bg="#34495e", height=45)
        self.status_frame.pack(fill="x", side="top")
        
        self.status_label = tk.Label(
            self.status_frame, 
            text="ממתין לחיבור הלקוח המקורי בפורט 9988...", 
            fg="#ecf0f1", bg="#34495e", 
            font=("Arial", 12, "bold")
        )
        self.status_label.pack(side="left", padx=15, pady=8)

        # אזור התצוגה של המסך המרוחק
        self.stream_frame = tk.Frame(self.root, bg="#1a252f")
        self.stream_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        self.screen_canvas = tk.Label(self.stream_frame, bg="#1a252f")
        self.screen_canvas.pack(fill="both", expand=True)
        
        # --- מאזיני עכבר לצורך הזרקת פקודות ושליטה ---
        self.screen_canvas.bind("<Motion>", self.on_mouse_move)
        self.screen_canvas.bind("<ButtonPress-1>", lambda e: self.on_mouse_click(e, "left", "mousedown"))
        self.screen_canvas.bind("<ButtonRelease-1>", lambda e: self.on_mouse_click(e, "left", "mouseup"))
        self.screen_canvas.bind("<ButtonPress-3>", lambda e: self.on_mouse_click(e, "right", "mousedown"))
        self.screen_canvas.bind("<ButtonRelease-3>", lambda e: self.on_mouse_click(e, "right", "mouseup"))

    def update_status(self, text, color="#ecf0f1"):
        self.root.after(0, lambda: self.status_label.config(text=text, fg=color))

    def udp_discovery_responder(self):
        """מענה אוטומטי לחיפוש ה-UDP של הלקוח"""
        try:
            udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            udp_socket.bind(("0.0.0.0", PORT_DISCOVERY))
            while True:
                data, addr = udp_socket.recvfrom(1024)
                if data == b"WHERE_IS_THE_SERVER?":
                    udp_socket.sendto(b"I_AM_THE_SERVER", addr)
        except Exception as e:
            print(f"[UDP Error] {e}")

    def recv_exact(self, sock, length):
        """הבטחת קבלת מספר הבייטים המדויק מהרשת למניעת עיוות תמונות"""
        data = bytearray()
        while len(data) < length:
            packet = sock.recv(length - len(data))
            if not packet: return None
            data.extend(packet)
        return bytes(data)

    def tcp_server_main(self):
        """ניהול שרת ה-TCP והאזנה ללקוח"""
        try:
            server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            # שמירה על החיבור פעיל ברמת מערכת ההפעלה למניעת Timeout
            server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            server_socket.bind(("0.0.0.0", PORT_SERVER))
            server_socket.listen(1)
            
            while True:
                sock, addr = server_socket.accept()
                self.client_socket = sock
                self.update_status(f"מחובר בהצלחה ללקוח: {addr[0]}", "#2ecc71")
                self.handle_client_stream()
        except Exception as e:
            self.update_status(f"שגיאת מערכת בשרת: {e}", "#e74c3c")

    def handle_client_stream(self):
        """קבלת הנתונים ופענוח ה-פרוטוקול הפנימי של הלקוח"""
        try:
            while True:
                # 1. קריאת אורך ההדר
                len_bytes = self.recv_exact(self.client_socket, 4)
                if not len_bytes: break
                header_len = int.from_bytes(len_bytes, byteorder='big')
                
                # 2. קריאת ההדר עצמו (JSON)
                header_data = self.recv_exact(self.client_socket, header_len)
                if not header_data: break
                header = json.loads(header_data.decode('utf-8'))
                
                packet_type = header.get("type")
                payload_len = header.get("payload_len", 0)
                
                # 3. קריאת גוף המידע (התמונה הבינארית)
                payload_data = self.recv_exact(self.client_socket, payload_len)
                if not payload_data: break
                
                # אם קיבלנו פריים מסך - נשלח אותו לריסוס על ה-Canvas
                if packet_type == "screen_frame":
                    self.render_screen_frame(payload_data)
        except Exception as e:
            print(f"[Stream Error] {e}")
        finally:
            self.update_status("הלקוח התנתק. ממתין לחיבור מחדש...", "#e74c3c")
            self.client_socket = None

    def render_screen_frame(self, image_bytes):
        """עיבוד חבילת הבייטים לתמונה והתאמה לרזולוציית החלון הנוכחית"""
        try:
            img = Image.open(BytesIO(image_bytes))
            canvas_w = self.stream_frame.winfo_width()
            canvas_h = self.stream_frame.winfo_height()
            
            # שינוי גודל דינמי לפי חלון המנהל
            if canvas_w > 10 and canvas_h > 10:
                img = img.resize((canvas_w, canvas_h), Image.Resampling.LANCZOS)
                
            tk_img = ImageTk.PhotoImage(img)
            self.root.after(0, self.set_image_to_canvas, tk_img)
        except:
            pass

    def set_image_to_canvas(self, tk_img):
        """הזרקת התמונה לחלון וכפיית רענון גרפי על מערכת ההפעלה"""
        self.screen_canvas.config(image=tk_img)
        self.screen_canvas.image = tk_img
        self.root.update_idletasks()  # תיקון קריטי המונע מהמסך להישאר קפוא/שחור

    # --- מחלקת בקרת פקודות (שליטה מרחוק) ---

    def send_control_command(self, cmd_type, payload):
        """אריזה של פקודת השליטה ושליחתה ללקוח"""
        if not self.client_socket: return
        try:
            packet = {"type": cmd_type, "payload": payload}
            packet_bytes = json.dumps(packet).encode('utf-8')
            packet_len_bytes = len(packet_bytes).to_bytes(4, byteorder='big')
            self.client_socket.sendall(packet_len_bytes + packet_bytes)
        except Exception as e:
            print(f"שגיאה בשליחת פקודה: {e}")

    def on_mouse_move(self, event):
        """תרגום תזוזת עכבר יחסית לחלון ושליחה בפורמט שהלקוח מבין"""
        canvas_w = self.screen_canvas.winfo_width()
        canvas_h = self.screen_canvas.winfo_height()
        if canvas_w > 0 and canvas_h > 0:
            # נרמול רשת לפי רזולוציית מסך מלא (1920x1080)
            rx = int((event.x / canvas_w) * 1920)
            ry = int((event.y / canvas_h) * 1080)
            self.send_control_command("input_event", {"action": "mousemove", "x": rx, "y": ry})

    def on_mouse_click(self, event, button_name, action_type):
        """תרגום לחיצות עכבר (קליק ימני/שמאלי, למעלה/למטה)"""
        canvas_w = self.screen_canvas.winfo_width()
        canvas_h = self.screen_canvas.winfo_height()
        if canvas_w > 0 and canvas_h > 0:
            rx = int((event.x / canvas_w) * 1920)
            ry = int((event.y / canvas_h) * 1080)
            payload = {"action": action_type, "button": button_name, "x": rx, "y": ry}
            self.send_control_command("input_event", payload)

if __name__ == "__main__":
    root = tk.Tk()
    app = RemoteManagerGUI(root)
    root.mainloop()