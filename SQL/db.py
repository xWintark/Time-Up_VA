"""
Archivo que maneja la base de datos desde el servidor.
"""

import sqlite3
import secrets

from Server.logs import log_server


class Database:
    def __init__(self, db_name="Time-Up"):
        if not db_name.lower().endswith('.db'):
            db_name = db_name + '.db'
        self.conn = sqlite3.connect(db_name, check_same_thread=False)
        self.create_tables()

    def create_tables(self):
        cursor = self.conn.cursor()

        cursor.execute("""CREATE TABLE IF NOT EXISTS USUARIO 
            (ID INTEGER PRIMARY KEY AUTOINCREMENT,
            Username TEXT UNIQUE NOT NULL,
            Hash TEXT NOT NULL,
            SearchUI TEXT UNIQUE NOT NULL,
            Signature TEXT)""")

        cursor.execute("""CREATE TABLE IF NOT EXISTS CONTACTO
            (ID INTEGER PRIMARY KEY AUTOINCREMENT,
            USUARIO_id INTEGER NOT NULL,
            CONTACTO_id INTEGER NOT NULL,
            RotationKeyIndex INTEGER DEFAULT 0,
            FOREIGN KEY (USUARIO_id) REFERENCES USUARIO (ID) ON DELETE CASCADE,
            FOREIGN KEY (CONTACTO_id) REFERENCES USUARIO (ID) ON DELETE CASCADE,
            UNIQUE(USUARIO_id, CONTACTO_id))""")

        cursor.execute("""CREATE TABLE IF NOT EXISTS PAR_X25519
            (ID INTEGER PRIMARY KEY AUTOINCREMENT,
            CONTACTO_id INTEGER NOT NULL,
            KeyIndex INTEGER NOT NULL,
            PublicKey TEXT NOT NULL,
            FOREIGN KEY (CONTACTO_id) REFERENCES CONTACTO (ID) ON DELETE CASCADE,
            UNIQUE(CONTACTO_id, KeyIndex))""")

        cursor.execute("""CREATE TABLE IF NOT EXISTS MENSAJE
            (ID INTEGER PRIMARY KEY AUTOINCREMENT,
            EMISOR_id INTEGER NOT NULL,
            DESTINATARIO_id INTEGER NOT NULL,
            Content TEXT NOT NULL,
            EncryptedAESKey TEXT,
            Nonce TEXT NOT NULL,
            KeyIndex INTEGER NOT NULL,
            Signature TEXT NOT NULL,
            Certificate TEXT NOT NULL,
            Timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            Read INTEGER DEFAULT 0,
            FOREIGN KEY (EMISOR_id) REFERENCES USUARIO (ID) ON DELETE CASCADE,
            FOREIGN KEY (DESTINATARIO_id) REFERENCES USUARIO (ID) ON DELETE CASCADE)""")

        cursor.execute("""CREATE TABLE IF NOT EXISTS SOLICITUD_CONTACTO
            (ID INTEGER PRIMARY KEY AUTOINCREMENT,
            EMISOR_id INTEGER NOT NULL,
            DESTINATARIO_id INTEGER NOT NULL,
            Timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (EMISOR_id) REFERENCES USUARIO (ID) ON DELETE CASCADE,
            FOREIGN KEY (DESTINATARIO_id) REFERENCES USUARIO (ID) ON DELETE CASCADE,
            UNIQUE(EMISOR_id, DESTINATARIO_id))""")
        
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_mensaje_destinatario ON MENSAJE(DESTINATARIO_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_mensaje_timestamp ON MENSAJE(Timestamp)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_mensaje_read ON MENSAJE(Read)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_contacto_usuario ON CONTACTO(USUARIO_id)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_solicitud_destinatario ON SOLICITUD_CONTACTO(DESTINATARIO_id)")
        
        self.conn.commit()

    def new_user(self, Username: str, Hashed: str) -> bool:
        cursor = self.conn.cursor()
        try:
            while True:
                SearchUI = str(secrets.randbelow(10**8)).zfill(8)
                cursor.execute("SELECT 1 FROM USUARIO WHERE SearchUI = ?", (SearchUI,))
                if cursor.fetchone() is None:
                    break
            cursor.execute("INSERT INTO USUARIO (Username, Hash, SearchUI) VALUES (?, ?, ?)", (Username, Hashed, SearchUI))
            self.conn.commit()
            log_server.info(f"Nuevo usuario registrado en DB: {Username} (SearchUI: {SearchUI})")
            return True
        except sqlite3.IntegrityError:
            return False
        except sqlite3.Error:
            return False

    def update_user_ed25519_public_key(self, user_id: int, ed25519_public_key: str) -> bool:
        cursor = self.conn.cursor()
        try:
            cursor.execute("UPDATE USUARIO SET Signature = ? WHERE ID = ?", 
                         (ed25519_public_key, user_id))
            self.conn.commit()
            log_server.info(f"Firma actualizada en DB para user_id={user_id}")
            return cursor.rowcount > 0
        except sqlite3.Error as e:
            log_server.exception(f"Compromiso de firma en DB para user_id={user_id}: {str(e)}")
            self.conn.rollback()
            return False

    def get_user(self, Username: str) -> dict | None:
        cursor = self.conn.cursor()
        cursor.execute("SELECT ID, Username, Hash, SearchUI, Signature FROM USUARIO WHERE Username = ?", (Username,))
        found = cursor.fetchone()
        if found:
            return {
                "ID": found[0], 
                "Username": found[1], 
                "Hashed": found[2], 
                "SearchUI": found[3],
                "Signature": found[4]
            }
        return None

    def get_user_by_id(self, user_id: int) -> dict | None:
        cursor = self.conn.cursor()
        cursor.execute("SELECT ID, Username, Hash, SearchUI, Signature FROM USUARIO WHERE ID = ?", (user_id,))
        found = cursor.fetchone()
        if found:
            return {
                "ID": found[0], 
                "Username": found[1], 
                "Hashed": found[2], 
                "SearchUI": found[3],
                "Signature": found[4]
            }
        return None

    def get_user_by_search(self, SearchUI: int) -> dict | None:
        cursor = self.conn.cursor()
        cursor.execute("SELECT ID, Username, Signature FROM USUARIO WHERE SearchUI = ?", (SearchUI,))
        found = cursor.fetchone()
        if found:
            return {
                "ID": found[0], 
                "Username": found[1],
                "Signature": found[2]
            }
        return None

    def new_contact(self, USUARIO_id: int, CONTACTO_id: int) -> bool:
        cursor = self.conn.cursor()
        try:
            cursor.execute("INSERT INTO CONTACTO (USUARIO_id, CONTACTO_id) VALUES (?, ?)", (USUARIO_id, CONTACTO_id))
            self.conn.commit()
            log_server.info(f"Nuevo contacto agregado en DB: Usuario ID {USUARIO_id} - Contacto ID {CONTACTO_id}")
            return True
        except sqlite3.IntegrityError:
            return False
        except sqlite3.Error:
            self.conn.rollback()
            return False

    def store_x25519_keypair_batch(self, contacto_id: int, keypair_batch: list) -> bool:
        cursor = self.conn.cursor()
        try:
            cursor.execute("SELECT COALESCE(MAX(KeyIndex), -1) FROM PAR_X25519 WHERE CONTACTO_id = ?", (contacto_id,))
            actual_max_index = cursor.fetchone()[0]
            next_index = actual_max_index + 1
            for i, keypair in enumerate(keypair_batch):
                cursor.execute(
                    "INSERT INTO PAR_X25519 (CONTACTO_id, KeyIndex, PublicKey) VALUES (?, ?, ?)",
                    (contacto_id, next_index + i, keypair['public_key'])
                )
            self.conn.commit()
            log_server.info(f"Lote de {len(keypair_batch)} claves X25519 añadidas en DB para contacto_id={contacto_id} (índices {next_index}-{next_index + len(keypair_batch) - 1})")
            return True
        except sqlite3.Error as e:
            log_server.error(f"Claves comprometidas: {e}")
            self.conn.rollback()
            return False

    def get_contact_id(self, user_id: int, contact_id: int) -> int | None:
        cursor = self.conn.cursor()
        cursor.execute("SELECT ID FROM CONTACTO WHERE USUARIO_id = ? AND CONTACTO_id = ?", 
                      (user_id, contact_id))
        result = cursor.fetchone()
        if result:
            return result[0]
        return None

    def get_public_key_for_contact(self, EMISOR_id: int, DESTINATARIO_id: int, key_index: int) -> str | None:
        cursor = self.conn.cursor()
        contacto_id = self.get_contact_id(EMISOR_id, DESTINATARIO_id)
        if not contacto_id:
            return None
        cursor.execute(
            "SELECT PublicKey FROM PAR_X25519 WHERE CONTACTO_id = ? AND KeyIndex = ?",
            (contacto_id, key_index)
        )
        result = cursor.fetchone()
        if result:
            log_server.info(f"Clave pública recuperada de DB para contacto ID: {contacto_id}, KeyIndex: {key_index}")
            return result[0]
        return None

    def get_private_key_for_decryption(self, DESTINATARIO_id: int, EMISOR_id: int, key_index: int) -> int | None:
        contacto_id = self.get_contact_id(DESTINATARIO_id, EMISOR_id)
        if not contacto_id:
            return None
        cursor = self.conn.cursor()
        cursor.execute(
            "SELECT ID FROM PAR_X25519 WHERE CONTACTO_id = ? AND KeyIndex = ?",
            (contacto_id, key_index)
        )
        result = cursor.fetchone()
        if result:
            log_server.info(f"Contacto ID {contacto_id} validado para recuperar clave privada del keyring, KeyIndex: {key_index}")
            return contacto_id
        return None

    def get_next_key_index(self, EMISOR_id: int, DESTINATARIO_id: int) -> int | None:
        cursor = self.conn.cursor()
        contacto_id = self.get_contact_id(EMISOR_id, DESTINATARIO_id)
        if not contacto_id:
            return None
        cursor.execute("SELECT RotationKeyIndex FROM CONTACTO WHERE ID = ?", (contacto_id,))
        result = cursor.fetchone()
        if not result:
            return None
        actual_index = result[0]
        next_index = (actual_index + 1) % 100
        cursor.execute("UPDATE CONTACTO SET RotationKeyIndex = ? WHERE ID = ?",
                       (next_index, contacto_id))
        self.conn.commit()
        log_server.info(f"Nuevo índice de clave rotativa para contacto ID: {contacto_id} es {next_index}")
        return actual_index

    def remove_contact(self, USUARIO_id: int, CONTACTO_id: int) -> bool:
        cursor = self.conn.cursor()
        try:
            cursor.execute("DELETE FROM MENSAJE WHERE (EMISOR_id = ? AND DESTINATARIO_id = ?) OR (EMISOR_id = ? AND DESTINATARIO_id = ?)",
                         (USUARIO_id, CONTACTO_id, CONTACTO_id, USUARIO_id))
            cursor.execute("DELETE FROM CONTACTO WHERE (USUARIO_id = ? AND CONTACTO_id = ?) OR (USUARIO_id = ? AND CONTACTO_id = ?)",
                         (USUARIO_id, CONTACTO_id, CONTACTO_id, USUARIO_id))
            self.conn.commit()
            log_server.info(f"Contacto eliminado de DB: Usuario ID {USUARIO_id} - Contacto ID {CONTACTO_id}")
            return cursor.rowcount > 0
        except sqlite3.Error:
            self.conn.rollback()
            return False

    def get_contact_batch(self, USUARIO_id: int) -> list[dict]:
        cursor = self.conn.cursor()
        try:
            cursor.execute("""
                SELECT u.ID, u.Username, MAX(m.Timestamp) as l_m
                FROM CONTACTO c 
                JOIN USUARIO u ON c.CONTACTO_id = u.ID 
                LEFT JOIN MENSAJE m ON (
                    (m.EMISOR_id = ? AND m.DESTINATARIO_id = u.ID) OR 
                    (m.EMISOR_id = u.ID AND m.DESTINATARIO_id = ?)
                )
                WHERE c.USUARIO_id = ?
                AND NOT EXISTS (
                    SELECT 1 FROM SOLICITUD_CONTACTO sc 
                    WHERE (sc.EMISOR_id = ? AND sc.DESTINATARIO_id = u.ID)
                    OR (sc.EMISOR_id = u.ID AND sc.DESTINATARIO_id = ?)
                )
                GROUP BY u.ID, u.Username
                ORDER BY 
                    CASE WHEN l_m IS NULL THEN 1 ELSE 0 END,
                    l_m DESC,
                    u.Username ASC
            """, (USUARIO_id, USUARIO_id, USUARIO_id, USUARIO_id, USUARIO_id))
            contacts = cursor.fetchall()
            return [{"ID": iteration[0], "Username": iteration[1]} for iteration in contacts]
        except sqlite3.Error:
            return []
    
    def get_every_contact_id_for_user(self, USUARIO_id: int) -> list[int]:
        cursor = self.conn.cursor()
        try:
            cursor.execute("""SELECT ID FROM CONTACTO 
                           WHERE USUARIO_id = ? OR CONTACTO_id = ?""", 
                           (USUARIO_id, USUARIO_id))
            results = cursor.fetchall()
            return [row[0] for row in results]
        except sqlite3.Error:
            return []

    def new_text(self, EMISOR_id: int, DESTINATARIO_id: int, Content: str, EncryptedAESKey: str, Nonce: str, KeyIndex: int, Signature: str, Certificate: str) -> bool:
        cursor = self.conn.cursor()
        try:
            cursor.execute(
                "INSERT INTO MENSAJE (EMISOR_id, DESTINATARIO_id, Content, EncryptedAESKey, Nonce, KeyIndex, Signature, Certificate) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", 
                (EMISOR_id, DESTINATARIO_id, Content, EncryptedAESKey, Nonce, KeyIndex, Signature, Certificate)
            )
            self.conn.commit()
            log_server.info(f"Nuevo mensaje cifrado en DB: De {EMISOR_id} a {DESTINATARIO_id}")
            log_server.debug(f"Contenido cifrado: {Content}")
            return True
        except sqlite3.Error:
            self.conn.rollback()
            return False

    def get_text(self, DESTINATARIO_id: int) -> list[dict]:
        cursor = self.conn.cursor()
        try:
            cursor.execute("""SELECT m.ID, m.EMISOR_id, u.Username, m.Content, m.EncryptedAESKey, m.Nonce, m.KeyIndex, m.Signature, m.Certificate, m.Timestamp, m.Read 
                           FROM MENSAJE m 
                           JOIN USUARIO u ON m.EMISOR_id = u.ID 
                           WHERE m.DESTINATARIO_id = ? 
                           ORDER BY m.Timestamp ASC""", (DESTINATARIO_id,))
            texts = cursor.fetchall()
            return [{"ID": text[0], "EMISOR_id": text[1], "Sender": text[2],
                    "Content": text[3], "EncryptedAESKey": text[4], "Nonce": text[5], 
                    "KeyIndex": text[6], "Signature": text[7], "Certificate": text[8],
                    "Timestamp": text[9], "Read": bool(text[10])} for text in texts]
        except sqlite3.Error:
            return []

    def mark_text_read(self, text_id: int) -> bool:
        cursor = self.conn.cursor()
        try:
            cursor.execute("UPDATE MENSAJE SET Read = 1 WHERE ID = ?", (text_id,))
            self.conn.commit()
            log_server.info(f"Mensaje marcado como leído en DB: ID {text_id}")
            return cursor.rowcount > 0
        except sqlite3.Error:
            self.conn.rollback()
            return False

    def delete_text(self, text_id: int) -> bool:
        cursor = self.conn.cursor()
        try:
            cursor.execute("DELETE FROM MENSAJE WHERE ID = ?", (text_id,))
            self.conn.commit()
            log_server.info(f"Mensaje eliminado de DB: ID {text_id}")
            return cursor.rowcount > 0
        except sqlite3.Error:
            self.conn.rollback()
            return False

    def get_conversation(self, user_id1: int, user_id2: int) -> list[dict]:
        cursor = self.conn.cursor()
        try:
            cursor.execute("""SELECT m.ID, m.EMISOR_id, m.DESTINATARIO_id, u.Username, m.Content, m.EncryptedAESKey, m.Nonce, m.KeyIndex, m.Signature, m.Certificate, m.Timestamp, m.Read 
                           FROM MENSAJE m 
                           JOIN USUARIO u ON m.EMISOR_id = u.ID 
                           WHERE (m.EMISOR_id = ? AND m.DESTINATARIO_id = ?) 
                              OR (m.EMISOR_id = ? AND m.DESTINATARIO_id = ?)
                           ORDER BY m.Timestamp ASC""", (user_id1, user_id2, user_id2, user_id1))
            texts = cursor.fetchall()
            return [{"ID": text[0], "EMISOR_id": text[1], "DESTINATARIO_id": text[2], 
                    "Sender": text[3], "Content": text[4], "EncryptedAESKey": text[5], 
                    "Nonce": text[6], "KeyIndex": text[7], "Signature": text[8], "Certificate": text[9],
                    "Timestamp": text[10], "Read": bool(text[11])} 
                   for text in texts]
        except sqlite3.Error:
            return []

    def has_unread(self, user_id: int, contact_id: int) -> bool:
        cursor = self.conn.cursor()
        try:
            cursor.execute("""SELECT COUNT(*) FROM MENSAJE 
                           WHERE DESTINATARIO_id = ? AND EMISOR_id = ? AND Read = 0""", 
                         (user_id, contact_id))
            count = cursor.fetchone()[0]
            return count > 0
        except sqlite3.Error:
            return False

    def has_pending_contact_request(self, EMISOR_id: int, DESTINATARIO_id: int) -> bool:
        cursor = self.conn.cursor()
        try:
            cursor.execute("SELECT 1 FROM SOLICITUD_CONTACTO WHERE (EMISOR_id = ? AND DESTINATARIO_id = ?) OR (EMISOR_id = ? AND DESTINATARIO_id = ?)",
                         (EMISOR_id, DESTINATARIO_id, DESTINATARIO_id, EMISOR_id))
            return cursor.fetchone() is not None
        except sqlite3.Error:
            return False

    def new_contact_request(self, EMISOR_id: int, DESTINATARIO_id: int) -> bool:
        cursor = self.conn.cursor()
        try:
            cursor.execute("SELECT 1 FROM SOLICITUD_CONTACTO WHERE (EMISOR_id = ? AND DESTINATARIO_id = ?) OR (EMISOR_id = ? AND DESTINATARIO_id = ?)",
                         (EMISOR_id, DESTINATARIO_id, DESTINATARIO_id, EMISOR_id))
            if cursor.fetchone():
                return False
            cursor.execute("INSERT INTO SOLICITUD_CONTACTO (EMISOR_id, DESTINATARIO_id) VALUES (?, ?)", 
                         (EMISOR_id, DESTINATARIO_id))
            self.conn.commit()
            log_server.info(f"Nueva solicitud de contacto de {EMISOR_id} a {DESTINATARIO_id} en DB")
            return True
        except sqlite3.IntegrityError:
            return False
        except sqlite3.Error:
            self.conn.rollback()
            return False

    def get_pending_request_batch(self, DESTINATARIO_id: int) -> list[dict]:
        cursor = self.conn.cursor()
        try:
            cursor.execute("""SELECT s.ID, u.Username, s.Timestamp 
                           FROM SOLICITUD_CONTACTO s 
                           JOIN USUARIO u ON s.EMISOR_id = u.ID 
                           WHERE s.DESTINATARIO_id = ?
                           ORDER BY s.Timestamp DESC""", (DESTINATARIO_id,))
            requests = cursor.fetchall()
            return [{"ID": req[0], "Username": req[1], "Timestamp": req[2]} for req in requests]
        except sqlite3.Error:
            return []

    def get_contact_request_info(self, request_id: int) -> tuple[int, int] | None:
        cursor = self.conn.cursor()
        try:
            cursor.execute("SELECT EMISOR_id, DESTINATARIO_id FROM SOLICITUD_CONTACTO WHERE ID = ?", (request_id,))
            request = cursor.fetchone()
            if request:
                return (request[0], request[1])
            return None
        except sqlite3.Error:
            return None

    def check_contact_request(self, request_id: int) -> tuple[int, int] | None:
        cursor = self.conn.cursor()
        try:
            cursor.execute("SELECT EMISOR_id, DESTINATARIO_id FROM SOLICITUD_CONTACTO WHERE ID = ?", (request_id,))
            request = cursor.fetchone()
            if not request:
                return None
            EMISOR_id, DESTINATARIO_id = request
            cursor.execute("DELETE FROM SOLICITUD_CONTACTO WHERE ID = ?", (request_id,))
            self.conn.commit()
            log_server.info(f"Solicitud de contacto ID {request_id} aceptada en DB")
            return (EMISOR_id, DESTINATARIO_id)
        except sqlite3.Error:
            self.conn.rollback()
            return None

    def reject_contact_request(self, request_id: int) -> bool:
        cursor = self.conn.cursor()
        try:
            cursor.execute("DELETE FROM SOLICITUD_CONTACTO WHERE ID = ?", (request_id,))
            log_server.info(f"Solicitud de contacto ID {request_id} rechazada en DB")
            self.conn.commit()
            return cursor.rowcount > 0
        except sqlite3.Error:
            self.conn.rollback()
            return False

    def count_available_keys(self, contacto_id: int) -> int:
        cursor = self.conn.cursor()
        try:
            cursor.execute("SELECT COUNT(*) FROM PAR_X25519 WHERE CONTACTO_id = ?", (contacto_id,))
            count = cursor.fetchone()[0]
            return count
        except sqlite3.Error:
            return 0

    def close(self):
        if self.conn:
            log_server.info("Cierre de conexión a la base de datos del servidor.")
            self.conn.close()
