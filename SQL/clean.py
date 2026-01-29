"""
Archivo que maneja la limpieza continua de la base de datos.
"""

import sqlite3
from datetime import datetime, timedelta


class Clean:
    def __init__(self, db_name="Time-Up"):
        if not db_name.lower().endswith('.db'):
            db_name = db_name + '.db'
        self.db_name = db_name
        self.conn = None
        
    def open(self):
        if not self.conn:
            self.conn = sqlite3.connect(self.db_name, check_same_thread=False)
            
    def close(self):
        if self.conn:
            self.conn.close()
            self.conn = None
        
    def delete_old_text(self, days_threshold=45):
        self.open()
        cursor = self.conn.cursor()
        try:
            cut_date = datetime.now() - timedelta(days=days_threshold)
            cut_str = cut_date.strftime('%Y-%m-%d %H:%M:%S')
            cursor.execute("DELETE FROM MENSAJE WHERE Timestamp < ?", (cut_str,))
            deleted_count = cursor.rowcount
            self.conn.commit()
            return deleted_count
        except sqlite3.Error:
            self.conn.rollback()
            return 0

    def delete_old_contact_request_batch(self, days_threshold=15):
        self.open()
        cursor = self.conn.cursor()
        try:
            cut_date = datetime.now() - timedelta(days=days_threshold)
            cut_str = cut_date.strftime('%Y-%m-%d %H:%M:%S')
            cursor.execute("""
                DELETE FROM SOLICITUD_CONTACTO 
                WHERE Estado = 'pendiente' AND Timestamp < ?
            """, (cut_str,))
            deleted_count = cursor.rowcount
            self.conn.commit()
            return deleted_count
        except sqlite3.Error:
            self.conn.rollback() # Rolback - Instancia anterior
            return 0
    
    def delete_rejected_requests(self, days_threshold=1):
        self.open()
        cursor = self.conn.cursor()
        try:
            cut_date = datetime.now() - timedelta(days=days_threshold)
            cut_str = cut_date.strftime('%Y-%m-%d %H:%M:%S')
            cursor.execute("""
                DELETE FROM SOLICITUD_CONTACTO 
                WHERE Estado = 'rechazada' AND Timestamp < ?
            """, (cut_str,))
            deleted_count = cursor.rowcount
            self.conn.commit()
            return deleted_count
        except sqlite3.Error:
            self.conn.rollback() # Rollback - Instancia anterior
            return 0
    
    def delete_chat(self):
        self.open()
        cursor = self.conn.cursor()
        try:
            cursor.execute("""
                DELETE FROM MENSAJE 
                WHERE ID IN (
                    SELECT m.ID FROM MENSAJE m
                    WHERE NOT EXISTS (
                        SELECT 1 FROM CONTACTO c 
                        WHERE (c.USUARIO_id = m.EMISOR_id AND c.CONTACTO_id = m.DESTINATARIO_id)
                           OR (c.USUARIO_id = m.DESTINATARIO_id AND c.CONTACTO_id = m.EMISOR_id)
                    )
                )
            """)
            deleted_count = cursor.rowcount
            self.conn.commit()
            return deleted_count
            
        except sqlite3.Error:
            self.conn.rollback() # Rollback - Instancia anterior
            return 0
    
    def delete_inactive_users(self, days_threshold=90):
        self.open()
        cursor = self.conn.cursor()
        try:
            cut_date = datetime.now() - timedelta(days=days_threshold)
            cut_str = cut_date.strftime('%Y-%m-%d %H:%M:%S')
            
            cursor.execute("""
                SELECT u.ID FROM USUARIO u
                WHERE NOT EXISTS (
                    SELECT 1 FROM MENSAJE m 
                    WHERE (m.EMISOR_id = u.ID OR m.DESTINATARIO_id = u.ID)
                    AND m.Timestamp >= ?
                )
            """, (cut_str,))
            inactive_users = [row[0] for row in cursor.fetchall()]
            if not inactive_users:
                return 0
            placeholders = ','.join('?' * len(inactive_users))
            cursor.execute(f"""
                DELETE FROM MENSAJE 
                WHERE EMISOR_id IN ({placeholders}) OR DESTINATARIO_id IN ({placeholders})
            """, inactive_users + inactive_users)
            cursor.execute(f"""
                DELETE FROM CONTACTO 
                WHERE USUARIO_id IN ({placeholders}) OR CONTACTO_id IN ({placeholders})
            """, inactive_users + inactive_users)
            cursor.execute(f"""
                DELETE FROM SOLICITUD_CONTACTO 
                WHERE EMISOR_id IN ({placeholders}) OR DESTINATARIO_id IN ({placeholders})
            """, inactive_users + inactive_users)
            cursor.execute(f"""
                DELETE FROM USUARIO WHERE ID IN ({placeholders})
            """, inactive_users)
            deleted_count = len(inactive_users)
            self.conn.commit()
            return deleted_count
        except sqlite3.Error:
            self.conn.rollback() # Rollback - Instancia anterior
            return 0
    
    def clean_db(self, text_days=45, request_days=15, inactive_user_days=90):
        total_deleted = 0
        total_deleted += self.delete_old_text(text_days)
        total_deleted += self.delete_rejected_requests(1)
        total_deleted += self.delete_chat()
        total_deleted += self.delete_inactive_users(inactive_user_days)
        total_deleted += self.delete_old_contact_request_batch(request_days)
        return total_deleted
    def __enter__(self):
        self.open()
        return self
    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()


def run_maintenance(db_name="Time-Up", text_days=45, request_days=15, inactive_user_days=90):
    with Clean(db_name) as maintenance:
        return maintenance.clean_db(text_days, request_days, inactive_user_days)
