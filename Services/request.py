"""
Archivo que maneja las solicitudes de base de datos del servidor (Simulación).
"""

from SQL.db import Database as ServerDatabase
from Server.certificate import ServerCertificate

class Socket:
    """
    Clase proxy del lado del cliente -> Implementación de arquitectura cliente-servidor.
    """
    
    def __init__(self, db_name="Time-Up"):
        self._server_db = ServerDatabase(db_name)
        self._server_certificate = ServerCertificate()
    
    def new_user(self, Username, Hashed):
        return self._server_db.new_user(Username, Hashed)
    
    def update_user_ed25519_public_key(self, user_id, ed25519_public_key):
        return self._server_db.update_user_ed25519_public_key(user_id, ed25519_public_key)
    
    def get_user(self, Username):
        return self._server_db.get_user(Username)
    
    def get_user_by_id(self, user_id):
        return self._server_db.get_user_by_id(user_id)
    
    def get_user_by_search(self, SearchUI):
        return self._server_db.get_user_by_search(SearchUI)
    
    def new_contact(self, USUARIO_id, CONTACTO_id):
        return self._server_db.new_contact(USUARIO_id, CONTACTO_id)
    
    def remove_contact(self, USUARIO_id, CONTACTO_id):
        return self._server_db.remove_contact(USUARIO_id, CONTACTO_id)
    
    def get_every_contact_id_for_user(self, USUARIO_id):
        return self._server_db.get_every_contact_id_for_user(USUARIO_id)
    
    def get_contact_batch(self, USUARIO_id):
        return self._server_db.get_contact_batch(USUARIO_id)
    
    def new_text(self, EMISOR_id, DESTINATARIO_id, Content, EncryptedAESKey=None, Nonce=None, KeyIndex=None, Signature=None, Certificate=None):
        return self._server_db.new_text(EMISOR_id, DESTINATARIO_id, Content, EncryptedAESKey, Nonce, KeyIndex, Signature, Certificate)
    
    def get_text(self, DESTINATARIO_id):
        return self._server_db.get_text(DESTINATARIO_id)
    
    def mark_text_read(self, text_id):
        return self._server_db.mark_text_read(text_id)
    
    def delete_text(self, text_id):
        return self._server_db.delete_text(text_id)
    
    def get_conversation(self, user_id1, user_id2):
        return self._server_db.get_conversation(user_id1, user_id2)
    
    def has_unread(self, user_id, contact_id):
        return self._server_db.has_unread(user_id, contact_id)
    
    def has_pending_contact_request(self, EMISOR_id, DESTINATARIO_id):
        return self._server_db.has_pending_contact_request(EMISOR_id, DESTINATARIO_id)
    
    def new_contact_request(self, EMISOR_id, DESTINATARIO_id):
        return self._server_db.new_contact_request(EMISOR_id, DESTINATARIO_id)
    
    def get_pending_request_batch(self, DESTINATARIO_id):
        return self._server_db.get_pending_request_batch(DESTINATARIO_id)
    
    def get_contact_request_info(self, request_id):
        return self._server_db.get_contact_request_info(request_id)
    
    def check_contact_request(self, request_id):
        return self._server_db.check_contact_request(request_id)
    
    def reject_contact_request(self, request_id):
        return self._server_db.reject_contact_request(request_id)
    
    def get_next_key_index(self, sender_id, receiver_id):
        return self._server_db.get_next_key_index(sender_id, receiver_id)
    
    def get_public_key_for_contact(self, sender_id, receiver_id, key_index):
        return self._server_db.get_public_key_for_contact(sender_id, receiver_id, key_index)
    
    def get_private_key_for_decryption(self, receiver_id, sender_id, key_index):
        return self._server_db.get_private_key_for_decryption(receiver_id, sender_id, key_index)
    
    def get_contact_id(self, USUARIO_id, CONTACTO_id):
        return self._server_db.get_contact_id(USUARIO_id, CONTACTO_id)
    
    def store_x25519_keypair_batch(self, contacto_id, keypairs):
        return self._server_db.store_x25519_keypair_batch(contacto_id, keypairs)
    
    def count_available_keys(self, contacto_id):
        return self._server_db.count_available_keys(contacto_id)

    def certificate_signature(self, user_id, ed25519_public_key):
        return self._server_certificate.certificate_signature(user_id, ed25519_public_key)

    def get_server_certificate(self):
        return self._server_certificate.get_server_certificate_pem()

    def close(self):
        if self._server_db:
            self._server_db.close()
