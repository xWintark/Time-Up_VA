"""
Archivo de la ventana de login/registro.
"""

import tkinter as tk
from tkinter import ttk

from Services.user import User
from Services.logs import log_service


class WindowLogin:
    def __init__(self):
        self.user_service = User()
        self.root = tk.Tk()
        self.root.title("Time-Up | V1.2 | Chat Temporal Seguro")
        self.root.state('zoomed')
        
        self.bg_color = "#1e1e1e"
        self.card_color = "#2d2d2d"
        self.accent_color = "#0078d4"
        self.error_color = "#ff4444"
        self.text_color = "#ffffff"
        self.text_secondary = "#b3b3b3"
        self.success_color = "#00aa44"

        self.root.configure(bg=self.bg_color)

        self.setup_styles()
        self.create_widgets()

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
                       padding=(20, 10))
        
        style.map('Modern.TButton',
                 background=[('active', '#106ebe'),
                           ('pressed', '#005a9e')])
        
        style.configure('Secondary.TButton',
                       background=self.card_color,
                       foreground=self.text_color,
                       borderwidth=1,
                       focuscolor='none',
                       relief='flat',
                       padding=(20, 10))
        
        style.map('Secondary.TButton',
                 background=[('active', '#404040'),
                           ('pressed', '#505050')])

    def create_widgets(self):
        main_frame = tk.Frame(self.root, bg=self.bg_color)
        main_frame.place(relx=0.5, rely=0.5, anchor='center')
        
        title_label = tk.Label(main_frame, 
                              text="Time-Up", 
                              font=('Segoe UI', 36, 'bold'),
                              fg=self.text_color,
                              bg=self.bg_color)
        title_label.pack(pady=(0, 10))
        
        subtitle_label = tk.Label(main_frame,
                                 text="Chat Temporal Seguro",
                                 font=('Segoe UI', 14),
                                 fg=self.text_secondary,
                                 bg=self.bg_color)
        subtitle_label.pack(pady=(0, 40))
        
        card_frame = tk.Frame(main_frame, bg=self.card_color, padx=50, pady=40)
        card_frame.pack(padx=20, pady=20)
        
        card_title = tk.Label(card_frame,
                             text="Iniciar Sesión",
                             font=('Segoe UI', 20, 'bold'),
                             fg=self.text_color,
                             bg=self.card_color)
        card_title.pack(pady=(0, 30))
        
        user_label = tk.Label(card_frame,
                             text="Usuario",
                             font=('Segoe UI', 12),
                             fg=self.text_color,
                             bg=self.card_color,
                             anchor='w')
        user_label.pack(fill='x', pady=(0, 5))
        
        self.username_entry = ttk.Entry(card_frame,
                                       style='Modern.TEntry',
                                       font=('Segoe UI', 12),
                                       width=30)
        self.username_entry.pack(fill='x', pady=(0, 20), ipady=8)
        
        password_label = tk.Label(card_frame,
                                 text="Contraseña",
                                 font=('Segoe UI', 12),
                                 fg=self.text_color,
                                 bg=self.card_color,
                                 anchor='w')
        password_label.pack(fill='x', pady=(0, 5))
        
        self.password_entry = ttk.Entry(card_frame,
                                       style='Modern.TEntry',
                                       font=('Segoe UI', 12),
                                       show="*",
                                       width=30)
        self.password_entry.pack(fill='x', pady=(0, 10), ipady=8)
        
        self.message_label = tk.Label(card_frame,
                                     text="",
                                     font=('Segoe UI', 10),
                                     fg=self.error_color,
                                     bg=self.card_color,
                                     wraplength=300,
                                     justify='center')
        self.message_label.pack(pady=(5, 10))
        
        self.login_btn = ttk.Button(card_frame,
                              text="Iniciar Sesión",
                              style='Modern.TButton',
                              command=self.login)
        self.login_btn.pack(pady=(0, 10))
        
        self.register_btn = ttk.Button(card_frame,
                                 text="Crear Cuenta",
                                 style='Secondary.TButton',
                                 command=self.register)
        self.register_btn.pack()
        
        # Eventos de teclado
        self.username_entry.bind('<Return>', lambda e: self.password_entry.focus())
        self.password_entry.bind('<Return>', lambda e: self.login())
        self.root.bind('<Escape>', lambda e: self.root.quit())
        
        # Focus inicial
        self.username_entry.focus()

        # Lógica a partir de aquí

    def sacar_mensaje(self, message: str, is_error: bool = True):
        if hasattr(self, 'mensaje_timer'):
            self.root.after_cancel(self.mensaje_timer)
            delattr(self, 'mensaje_timer')
        self.message_label.config(
            text=message,
            fg=self.error_color if is_error else self.success_color)

    def quitar_mensaje(self):
        self.message_label.config(text="")
        if hasattr(self, 'mensaje_timer'):
            delattr(self, 'mensaje_timer')

    def register(self):
        username = self.username_entry.get()
        contraseña = self.password_entry.get()
        if not (username and contraseña):
            self.sacar_mensaje("Todos los campos son obligatorios")
            self.mensaje_timer = self.root.after(3000, self.quitar_mensaje)
            return None
        elif not isinstance(username, str) or not isinstance(contraseña, str):
            self.sacar_mensaje("Usuario y contraseña deben ser cadenas de texto")
            self.mensaje_timer = self.root.after(3000, self.quitar_mensaje)
            return None
        elif len(username) > 20:
            self.sacar_mensaje("Más de 20 caracteres (Usuario)")
            self.mensaje_timer = self.root.after(3000, self.quitar_mensaje)
            return None
        elif len(contraseña) > 50:
            self.sacar_mensaje("Más de 50 caracteres (Contraseña)")
            self.mensaje_timer = self.root.after(3000, self.quitar_mensaje)
            return None
        registro, aviso = self.user_service.register(username, contraseña)
        self.sacar_mensaje(aviso, not registro)
        if registro:
            self.username_entry.delete(0, tk.END)
            self.password_entry.delete(0, tk.END)
        self.mensaje_timer = self.root.after(3000, self.quitar_mensaje)

    def login(self):
        username = self.username_entry.get()
        contraseña = self.password_entry.get()
        if not (username and contraseña):
            self.sacar_mensaje("Todos los campos son obligatorios")
            self.mensaje_timer = self.root.after(3000, self.quitar_mensaje)
            return None
        elif not isinstance(username, str) or not isinstance(contraseña, str):
            self.sacar_mensaje("Usuario y contraseña deben ser cadenas de texto")
            self.mensaje_timer = self.root.after(3000, self.quitar_mensaje)
            return None
        inicio, aviso = self.user_service.login(username, contraseña)
        self.sacar_mensaje(aviso, not inicio)
        if inicio:
            log_service.info(f"UI.Login {username} ha iniciado sesión.")
            self.root.destroy()
            self.open_contacts()
        else:
            self.mensaje_timer = self.root.after(3000, self.quitar_mensaje)

    def open_contacts(self):
        from UI.contacts import WindowContacts
        contacts_window = WindowContacts(self.user_service)
        contacts_window.run()

    def run(self):
        self.root.mainloop()
