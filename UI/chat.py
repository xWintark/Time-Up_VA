"""
Archivo de la ventana de chat.
"""

import tkinter as tk
from tkinter import ttk

from Services.logs import log_service


class WindowChat:
    def __init__(self, user_service, contact_username, parent_window):
        self.user_service = user_service
        self.contact_username = contact_username
        self.parent_window = parent_window
        self.actual_user = user_service.get_actual_user()
        
        self.root = tk.Toplevel()
        self.root.title(f"Time-Up | V1.2 |{self.actual_user['Username']} | Chat: {contact_username}")
        self.root.state('zoomed')

        self.bg_color = "#1e1e1e"
        self.card_color = "#2d2d2d"
        self.accent_color = "#0078d4"
        self.error_color = "#ff4444"
        self.text_color = "#ffffff"
        self.text_secondary = "#b3b3b3"
        self.success_color = "#00aa44"
        
        self.root.configure(bg=self.bg_color)
        
        self.refresh_job = None
        self.delete_timer_job = None
        self.clear_confirmation_job = None
        self.last_unread = []
        self.timer_active = False
        self.displayed = set()
        
        self.setup_styles()
        self.create_widgets()
        self.root.protocol("WM_DELETE_WINDOW", self.on_closing)
        self.load_chat()
        self.auto_refresh()

    def setup_styles(self):
        style = ttk.Style()
        style.theme_use('clam')
        
        style.configure('Modern.TEntry',
                       fieldbackground=self.card_color,
                       foreground=self.text_color,
                       borderwidth=2,
                       focuscolor=self.accent_color,
                       insertcolor=self.text_color,
                       relief='flat')
        
        style.configure('Modern.TButton',
                       background=self.accent_color,
                       foreground='white',
                       borderwidth=0,
                       focuscolor='none',
                       relief='flat',
                       padding=(15, 8))
        
        style.map('Modern.TButton',
                 background=[('active', '#106ebe'),
                           ('pressed', '#005a9e')])
        
        style.configure('Gray.TButton',
                       background='#3a3a3a',
                       foreground='#d0d0d0',
                       borderwidth=0,
                       focuscolor='none',
                       relief='flat',
                       padding=(15, 8))
        
        style.map('Gray.TButton',
                 background=[('active', '#454545'),
                           ('pressed', '#2f2f2f')])

    def create_widgets(self):
        main_frame = tk.Frame(self.root, bg=self.bg_color, padx=20, pady=20)
        main_frame.pack(fill='both', expand=True)
        
        header_frame = tk.Frame(main_frame, bg=self.bg_color)
        header_frame.pack(fill='x', pady=(0, 15))
        
        back_btn = tk.Label(header_frame,
                            text="Volver",
                            fg="#6c6c6c",
                            bg=self.bg_color,
                            font=('Segoe UI', 12),
                            cursor="hand2")
        back_btn.bind('<Button-1>', lambda e: self.go_back())
        back_btn.pack(side='left')
        
        title_label = tk.Label(header_frame,
                              text=f"Chat - {self.contact_username}",
                              font=('Segoe UI', 20, 'bold'),
                              fg=self.text_color,
                              bg=self.bg_color)
        title_label.pack(side='left', padx=20)
        
        chat_frame = tk.Frame(main_frame, bg="#252525", padx=30, pady=25)
        chat_frame.pack(fill='both', expand=True, pady=(0, 20))
        
        self.text_area = tk.Text(chat_frame,
                                bg="#252525",
                                fg=self.text_color,
                                font=('Segoe UI', 11),
                                borderwidth=0,
                                highlightthickness=0,
                                wrap=tk.WORD,
                                state='disabled')
        
        self.text_area.pack(fill='both', expand=True)
        
        self.text_area.tag_config('sender', foreground='#87CEEB', font=('Segoe UI', 10, 'bold'))
        self.text_area.tag_config('content', foreground=self.text_color, font=('Segoe UI', 11))
        self.text_area.tag_config('system', foreground=self.success_color, font=('Segoe UI', 10, 'italic'))

        send_frame = tk.Frame(main_frame, bg=self.bg_color)
        send_frame.pack(fill='x')
        
        self.text_entry = tk.Text(send_frame,
                                     bg=self.card_color,
                                     fg=self.text_color,
                                     font=('Segoe UI', 11),
                                     borderwidth=2,
                                     relief='flat',
                                     insertbackground=self.text_color,
                                     height=1,
                                     wrap=tk.WORD)
        self.text_entry.pack(side='left', fill='both', expand=True, padx=(0, 20))
        
        send_btn = ttk.Button(send_frame,
                             text="Enviar",
                             style='Gray.TButton',
                             command=self.send_text)
        send_btn.pack(side='right')
        
        # Ctrl+Enter para nueva línea
        self.text_entry.bind('<Return>', self.on_enter)

        # Focus inicial
        self.text_entry.focus()

        # Lógica a partir de aquí

    def load_chat(self):
        conversation = self.user_service.get_conversation(self.contact_username)
        if not self.timer_active:
            self.last_unread = [msg for msg in conversation
                                   if msg['DESTINATARIO_id'] == self.actual_user['ID'] and not msg['Read']]
        self.text_area.config(state='normal')
        self.text_area.delete(1.0, tk.END)
        for msg in conversation:
            if msg['DESTINATARIO_id'] == self.actual_user['ID']:
                self.display(msg)
        self.text_area.config(state='disabled')
        self.text_area.see(tk.END)
        if self.last_unread and not self.timer_active:
            self.start_delete_timer()

    def display(self, msg: dict):
        self.text_area.insert(tk.END, f"{msg['Sender']}\n", 'sender')
        self.text_area.insert(tk.END, f"{msg['Content']}\n\n", 'content')
        if msg["ID"] not in self.displayed:
            log_service.info(f"UI.Chat Mensaje recibido de {msg['Sender']}")
            self.displayed.add(msg["ID"])

    def start_delete_timer(self):
        total_chars = sum(len(msg['Content']) for msg in self.last_unread)
        seconds = max(5, total_chars // 15)
        self.timer_active = True
        self.to_delete_ids = [msg['ID'] for msg in self.last_unread]
        self.delete_timer_job = self.root.after(seconds * 1000, self.delete_read)

    def delete_read(self):
        if not getattr(self, 'to_delete_ids', None):
            self.timer_active = False
            return
        if getattr(self, 'refresh_job', None):
            try:
                self.root.after_cancel(self.refresh_job)
            except Exception:
                pass
            self.refresh_job = None
        for msg_id in list(self.to_delete_ids):
            try:
                self.displayed.discard(msg_id)
                self.user_service.mark_text_read(msg_id)
                self.user_service.delete_text(msg_id)
            except Exception as e:
                log_service.warning(f"UI.Chat Compromiso con eliminación de mensaje {msg_id}: {e}")
        self.text_area.config(state='normal')
        self.text_area.delete(1.0, tk.END)
        self.text_area.config(state='disabled')
        self.last_unread = []
        self.to_delete_ids = []
        self.timer_active = False
        if getattr(self, 'delete_timer_job', None):
            try:
                self.root.after_cancel(self.delete_timer_job)
            except Exception:
                pass
            self.delete_timer_job = None
        log_service.info("UI.Chat Mensaje/s leído/s eliminado/s.")
        try:
            self.load_chat()
        except Exception as e:
            log_service.warning(f"UI.Chat Excepción al cargar conversación tras eliminación de mensajes leídos: {e}")
        try:
            self.auto_refresh()
        except Exception as e:
            log_service.warning(f"UI.Chat Excepción al reiniciar auto-refresh: {e}")

    def send_text(self):
        content = self.text_entry.get(1.0, tk.END).strip()
        if not content:
            return None
        elif not isinstance(content, str):
            return None
        elif len(content) > 2000:
            self.text_area.config(state='normal')
            self.text_area.insert(tk.END, f"✗ El mensaje no puede exceder los 2000 caracteres\n", 'system')
            self.text_area.config(state='disabled')
            self.text_area.see(tk.END)
            return None
        enviado, aviso  = self.user_service.send_text(self.contact_username, content)
        if enviado:
            self.text_entry.delete(1.0, tk.END)
            self.text_area.config(state='normal')
            self.text_area.insert(tk.END, "✓ Mensaje enviado\n", 'system')
            self.text_area.config(state='disabled')
            self.text_area.see(tk.END)
            if hasattr(self, 'clear_confirmation_job') and self.clear_confirmation_job:
                try:
                    self.root.after_cancel(self.clear_confirmation_job)
                except Exception:
                    pass
            self.clear_confirmation_job = self.root.after(2000, self.clear_send_confirmation)
            log_service.info(f"UI.Chat Mensaje enviado a {self.contact_username}.")
        else:
            self.text_area.config(state='normal')
            self.text_area.insert(tk.END, f"✗ {aviso}\n", 'system')
            self.text_area.config(state='disabled')
            self.text_area.see(tk.END)

    def clear_send_confirmation(self):
        try:
            self.text_area.config(state='normal')
            actual_pos = '1.0'
            while True:
                pos = self.text_area.tag_nextrange('system', actual_pos, tk.END)
                if not pos:
                    break
                line_start = f"{pos[0].split('.')[0]}.0"
                line_end = f"{int(pos[0].split('.')[0]) + 1}.0"
                self.text_area.delete(line_start, line_end)
                actual_pos = line_end
            self.text_area.config(state='disabled')
        except Exception as e:
            log_service.warning(f"UI.Chat Error al limpiar confirmación: {e}")
        finally:
            self.clear_confirmation_job = None

    def on_enter(self, event: tk.Event):
        if event.state & 0x1:
            return
        else:
            self.send_text()
            return 'break'

    def auto_refresh(self):
        self.load_chat()
        self.refresh_job = self.root.after(1000, self.auto_refresh)

    def go_back(self):
        self.on_closing()

    def on_closing(self):
        if self.timer_active and hasattr(self, 'to_delete_ids') and self.to_delete_ids:
            for msg_id in self.to_delete_ids:
                try:
                    # Bloque de eliminación externa
                    self.displayed.discard(msg_id)
                    self.user_service.mark_text_read(msg_id)
                    self.user_service.delete_text(msg_id)
                except Exception as e:
                    log_service.warning(f"UI.Chat Compromiso de eliminar mensaje {msg_id} en cierre: {e}")
            self.last_unread = []
            self.to_delete_ids = []
            self.timer_active = False
        if self.refresh_job:
            self.root.after_cancel(self.refresh_job)
        if self.delete_timer_job:
            self.root.after_cancel(self.delete_timer_job)
        if self.clear_confirmation_job:
            self.root.after_cancel(self.clear_confirmation_job)
        if hasattr(self.parent_window, 'refresh_contact'):
            self.parent_window.refresh_contact()
        log_service.info(f"UI.Chat Cierre de la ventana de chat con {self.contact_username}.")
        self.root.destroy()
