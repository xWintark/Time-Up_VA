"""
Archivo de la ventana de gestión de contactos.
"""

import tkinter as tk
from tkinter import ttk

from Services.logs import log_service


class WindowContacts:
    def __init__(self, user_service):
        self.user_service = user_service
        self.actual_user = user_service.get_actual_user()
        
        self.root = tk.Tk()
        self.root.title(f"Time-Up | V1.2 | {self.actual_user['Username']} | Contactos")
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
        
        self.setup_styles()
        self.create_widgets()
        self.refresh_contact()
        self.refresh_request()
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
        
        style.configure('Modern.Treeview',
                       background=self.card_color,
                       foreground=self.text_color,
                       fieldbackground=self.card_color,
                       borderwidth=0,
                       relief='flat')

    def create_widgets(self):
        main_frame = tk.Frame(self.root, bg=self.bg_color, padx=20, pady=20)
        main_frame.pack(fill='both', expand=True)
        
        header_frame = tk.Frame(main_frame, bg=self.bg_color)
        header_frame.pack(fill='x', pady=(0, 20))
        
        title_label = tk.Label(header_frame,
                              text="Contactos",
                              font=('Segoe UI', 26, 'bold'),
                              fg=self.text_color,
                              bg=self.bg_color)
        title_label.pack(side='left')
        
        logout_btn = tk.Label(header_frame,
                              text="Salir",
                              fg="#6c6c6c",
                              bg=self.bg_color,
                              font=('Segoe UI', 12),
                              cursor="hand2")
        logout_btn.bind('<Button-1>', lambda e: self.logout())
        logout_btn.place(relx=0.5, rely=0.5, anchor='center')
        
        content_frame = tk.Frame(main_frame, bg=self.bg_color)
        content_frame.pack(fill='both', expand=True)

        search_frame = tk.Frame(content_frame, bg=self.card_color, padx=20, pady=20, width=260)
        search_frame.pack(side='left', fill='y', padx=(0, 10))
        search_frame.pack_propagate(False)
        
        tk.Label(search_frame,
                text="Búsqueda",
                font=('Segoe UI', 14),
                fg=self.text_color,
                bg=self.card_color).pack(pady=(0, 15))
        
        tk.Label(search_frame,
                text="Introduce la clave de búsqueda:",
                font=('Segoe UI', 10),
                fg=self.text_secondary,
                bg=self.card_color).pack(pady=(0, 5))
        
        self.search_entry = ttk.Entry(search_frame,
                                     style='Modern.TEntry',
                                     font=('Segoe UI', 12),
                                     width=20)
        self.search_entry.pack(pady=(0, 10))
        
        search_btn = ttk.Button(search_frame,
                               text="Buscar",
                               style='Modern.TButton',
                               command=self.search_user)
        search_btn.pack(pady=(0, 10))
        
        self.search_result_label = tk.Label(search_frame,
                                           text="",
                                           font=('Segoe UI', 10),
                                           fg=self.text_color,
                                           bg=self.card_color,
                                           wraplength=200)
        self.search_result_label.pack(pady=(10, 0))
        
        self.send_request_btn = ttk.Button(search_frame,
                                          text="Enviar Solicitud",
                                          style='Modern.TButton',
                                          command=self.send_request)
        
        search_info = tk.Label(search_frame,
                              text=f"Clave de búsqueda: {self.actual_user['SearchUI']}",
                              font=('Segoe UI', 8),
                              fg=self.text_secondary,
                              bg=self.card_color)
        search_info.pack(side='bottom', pady=(10, 0))
        
        contacts_frame = tk.Frame(content_frame, bg=self.card_color, padx=20, pady=20)
        contacts_frame.pack(side='left', fill='both', expand=True, padx=(10, 10))
        
        listbox_canvas_frame = tk.Frame(contacts_frame, bg=self.card_color)
        listbox_canvas_frame.pack(fill='both', expand=True)
        
        self.contacts_canvas = tk.Canvas(listbox_canvas_frame, bg=self.card_color, 
                                        highlightthickness=0)
        self.contacts_canvas.pack(fill='both', expand=True)
        
        self.contacts_list_frame = tk.Frame(self.contacts_canvas, bg=self.card_color)
        self.contacts_canvas_window = self.contacts_canvas.create_window((0, 0), 
                                                                         window=self.contacts_list_frame, 
                                                                         anchor="nw",
                                                                         width=self.contacts_canvas.winfo_reqwidth())
        
        def _configure_scr(event=None):
            self.contacts_canvas.configure(scrollregion=self.contacts_canvas.bbox("all"))
        
        def _configure_canvas_width(event):
            self.contacts_canvas.itemconfig(self.contacts_canvas_window, width=event.width)
        
        self.contacts_list_frame.bind("<Configure>", _configure_scr)
        self.contacts_canvas.bind("<Configure>", _configure_canvas_width)
        
        def _on_mousewheel(event):
            bbox = self.contacts_canvas.bbox("all")
            if bbox and bbox[3] > self.contacts_canvas.winfo_height():
                self.contacts_canvas.yview_scroll(int(-1*(event.delta/120)), "units")
        
        self.contacts_canvas.bind("<Enter>", lambda e: self.contacts_canvas.bind_all("<MouseWheel>", _on_mousewheel))
        self.contacts_canvas.bind("<Leave>", lambda e: self.contacts_canvas.unbind_all("<MouseWheel>"))
        
        self.selected_contact = None

        requests_frame = tk.Frame(content_frame, bg=self.card_color, padx=20, pady=20, width=260)
        requests_frame.pack(side='right', fill='y', padx=(10, 0))
        requests_frame.pack_propagate(False)
        
        tk.Label(requests_frame,
                text="Solicitudes",
                font=('Segoe UI', 14),
                fg=self.text_color,
                bg=self.card_color).pack(pady=(0, 15))
        
        req_canvas_frame = tk.Frame(requests_frame, bg=self.card_color)
        req_canvas_frame.pack(fill='both', expand=True)
        
        self.requests_canvas = tk.Canvas(req_canvas_frame, bg=self.card_color,
                                        highlightthickness=0)
        self.requests_canvas.pack(fill='both', expand=True)
        
        self.requests_list_frame = tk.Frame(self.requests_canvas, bg=self.card_color)
        self.requests_canvas_window = self.requests_canvas.create_window((0, 0),
                                                                         window=self.requests_list_frame,
                                                                         anchor="nw",
                                                                         width=self.requests_canvas.winfo_reqwidth())
        
        def _configure_req_scr(event=None):
            self.requests_canvas.configure(scrollregion=self.requests_canvas.bbox("all"))
        
        def _configure_req_canvas_width(event):
            self.requests_canvas.itemconfig(self.requests_canvas_window, width=event.width)
        
        self.requests_list_frame.bind("<Configure>", _configure_req_scr)
        self.requests_canvas.bind("<Configure>", _configure_req_canvas_width)
        
        def _on_req_mousewheel(event):
            bbox = self.requests_canvas.bbox("all")
            if bbox and bbox[3] > self.requests_canvas.winfo_height():
                self.requests_canvas.yview_scroll(int(-1*(event.delta/120)), "units")
        
        self.requests_canvas.bind("<Enter>", lambda e: self.requests_canvas.bind_all("<MouseWheel>", _on_req_mousewheel))
        self.requests_canvas.bind("<Leave>", lambda e: self.requests_canvas.unbind_all("<MouseWheel>"))
        
        # Eventos de teclado
        self.search_entry.bind('<Return>', lambda e: self.search_user())
        self.root.bind('<Escape>', lambda e: self.root.quit())
        
        # Focus inicial
        self.search_entry.focus()

        # Lógica a partir de aquí

    def sacar_mensaje(self, message: str, is_error: bool = True):
        if hasattr(self, 'mensaje_timer'):
            self.root.after_cancel(self.mensaje_timer)
            delattr(self, 'mensaje_timer')
        self.search_result_label.config(
            text=message,
            fg=self.error_color if is_error else self.success_color)

    def quitar_mensaje(self): 
        self.search_result_label.config(text="")
        if hasattr(self, 'mensaje_timer'):
            delattr(self, 'mensaje_timer')

    def _limpiar(self):
        self.quitar_mensaje()
        self.search_entry.delete(0, tk.END)
        self.send_request_btn.pack_forget()
        if hasattr(self, 'found_user_code'):
            delattr(self, 'found_user_code')

    def search_user(self):
        search_code = self.search_entry.get().strip()
        if not search_code:
            self.sacar_mensaje("Introduce una clave de búsqueda")
            self.mensaje_timer = self.root.after(3000, self.quitar_mensaje)
            if hasattr(self, 'found_user_code'):
                delattr(self, 'found_user_code')
            self.send_request_btn.pack_forget()
            return None
        elif not int(search_code):
            self.sacar_mensaje("La clave de búsqueda debe ser numérica")
            self.mensaje_timer = self.root.after(3000, self.quitar_mensaje)
            if hasattr(self, 'found_user_code'):
                delattr(self, 'found_user_code')
            self.send_request_btn.pack_forget()
            return None
        elif len(search_code) != 8:
            self.sacar_mensaje("La clave de búsqueda debe tener 8 caracteres")
            self.mensaje_timer = self.root.after(3000, self.quitar_mensaje)
            if hasattr(self, 'found_user_code'):
                delattr(self, 'found_user_code')
            self.send_request_btn.pack_forget()
            return None
        user = self.user_service.search_user_by_code(search_code)
        if user:
            self.sacar_mensaje(f"Usuario encontrado: {user['Username']}", False)
            self.found_user_code = search_code
            self.send_request_btn.pack(pady=(10, 0))
        else:
            self.sacar_mensaje("Usuario no encontrado", True)
            self.mensaje_timer = self.root.after(1000, self.quitar_mensaje)
            if hasattr(self, 'found_user_code'):
                delattr(self, 'found_user_code')
            self.send_request_btn.pack_forget()

    def send_request(self):
        if hasattr(self, 'found_user_code'):
            success, aviso = self.user_service.send_contact_request(self.found_user_code)
            self.sacar_mensaje(aviso, not success)
            self.mensaje_timer = self.root.after(3000, self.quitar_mensaje)
            self.send_request_btn.pack_forget()
            if hasattr(self, 'found_user_code'):
                delattr(self, 'found_user_code')
            if success:
                log_service.info(f"UI.Contacts Solicitud de contacto enviada a clave {self.found_user_code}.")
                self.mensaje_timer = self.root.after(1000, self._limpiar)
            else:
                if "ti" in aviso.lower() or "Ya has enviado una solicitud" in aviso.lower():
                    self.mensaje_timer = self.root.after(1500, self._limpiar)
                else:
                    self.mensaje_timer = self.root.after(1500, self.quitar_mensaje)

    def refresh_contact(self):
        for widget in self.contacts_list_frame.winfo_children():
            widget.destroy()
        
        contact_batch = self.user_service.get_contact_batch()
        if not contact_batch:
            no_contacts_label = tk.Label(self.contacts_list_frame,
                                        text="Aún no tienes contactos",
                                        bg=self.card_color,
                                        fg=self.text_secondary,
                                        font=('Segoe UI', 14))
            no_contacts_label.pack(pady=(0, 5))
        else:
            for contact in contact_batch:
                has_unread = self.user_service.has_unread(contact["Username"])
                contact_frame = tk.Frame(self.contacts_list_frame, bg=self.card_color)
                contact_frame.pack(fill='x', pady=2, padx=5)
                contact_label = tk.Label(contact_frame,
                                        text=f"{'● ' if has_unread else '  '}{contact['Username']}",
                                        bg=self.card_color,
                                        fg='#87CEEB' if has_unread else self.text_color,
                                        font=('Segoe UI', 14, 'bold'),
                                        cursor="hand2",
                                        anchor="w")
                contact_label.pack(side='left', fill='x', expand=True, padx=(5, 10))
                contact_label.bind('<Button-1>', lambda e, username=contact["Username"]: self.open_chat_by_username(username))
                delete_btn = tk.Button(contact_frame,
                                      text="Eliminar",
                                      bg=self.card_color,
                                      fg=self.error_color,
                                      font=('Segoe UI', 12, 'bold'),
                                      borderwidth=0,
                                      cursor="hand2",
                                      command=lambda username=contact["Username"]: self.remove_contact(username))
                delete_btn.pack(side='right', padx=5)

    def refresh_request(self):
        for widget in self.requests_list_frame.winfo_children():
            widget.destroy()
        
        request_batch = self.user_service.get_pending_request_batch()
        if not request_batch:
            no_requests_label = tk.Label(self.requests_list_frame,
                                        text="No hay solicitudes",
                                        bg=self.card_color,
                                        fg=self.text_secondary,
                                        font=('Segoe UI', 10))
            no_requests_label.pack(pady=(0, 5))
        else:
            for req in request_batch:
                req_frame = tk.Frame(self.requests_list_frame, bg=self.card_color)
                req_frame.pack(fill='x', pady=5, padx=5)
                
                req_info = tk.Label(req_frame,
                                   text=f"{req['Username']}\n{req['Timestamp'][:10]}",
                                   bg=self.card_color,
                                   fg=self.text_color,
                                   font=('Segoe UI', 10),
                                   anchor="w",
                                   justify="left")
                req_info.pack(side='left', fill='x', expand=True, padx=(5, 10))
                
                reject_btn = tk.Button(req_frame,
                                      text="X",
                                      bg=self.accent_color,
                                      fg="white",
                                      font=('Segoe UI', 10, 'bold'),
                                      borderwidth=0,
                                      cursor="hand2",
                                      width=2,
                                      height=1,
                                      activebackground="#106ebe",
                                      activeforeground="white",
                                      command=lambda req_id=req['ID']: self.reject_request_by_id(req_id))
                reject_btn.pack(side='right', padx=2)
                
                accept_btn = tk.Button(req_frame,
                                      text="●",
                                      bg=self.accent_color,
                                      fg="white",
                                      font=('Segoe UI', 10, 'bold'),
                                      borderwidth=0,
                                      cursor="hand2",
                                      width=2,
                                      height=1,
                                      activebackground="#106ebe",
                                      activeforeground="white",
                                      command=lambda req_id=req['ID']: self.check_request_by_id(req_id))
                accept_btn.pack(side='right', padx=2)

    def check_request_by_id(self, request_id: int):
        success, _ = self.user_service.check_contact_request(request_id)
        if success:
            log_service.info(f"UI.Contacts Solicitud de contacto ID {request_id} aceptada.")
            self.refresh_contact()
            self.refresh_request()

    def reject_request_by_id(self, request_id: int):
        success, _ = self.user_service.reject_contact_request(request_id)
        if success:
            log_service.info(f"UI.Contacts Solicitud de contacto ID {request_id} rechazada.")
            self.refresh_request()

    def open_chat(self):
        if self.selected_contact:
            from UI.chat import WindowChat
            WindowChat(self.user_service, self.selected_contact, self)
    
    def open_chat_by_username(self, username: str):
        from UI.chat import WindowChat
        WindowChat(self.user_service, username, self)
    
    def remove_contact(self, username: str):
        self.user_service.remove_contact(username)
        log_service.info(f"UI.Contacts Contacto {username} eliminado.")
        self.refresh_contact()
    
    def auto_refresh(self):
        self.refresh_contact()
        self.refresh_request()
        self.refresh_job = self.root.after(3000, self.auto_refresh)

    def logout(self):
        if self.refresh_job:
            self.root.after_cancel(self.refresh_job)
        self.user_service.logout()
        self.root.destroy()
        from UI.login import WindowLogin
        login_window = WindowLogin()
        login_window.run()
        log_service.info("UI.Contacts Cierre de sesión.")

    def run(self):
        self.root.mainloop()
