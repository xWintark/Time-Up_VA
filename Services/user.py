"""
Archivo de servicios de usuario.
Proporciona funciones de gestión para usuarios, solicitudes de contacto y mensajería.
"""

import gc
import os
import threading

from Cryptography.auth import Auth
from Cryptography.cipher import Cipher
from Cryptography.pki import PKI
from Cryptography.signatures import (
    generate_ed25519_signature_keypair, 
    delete_ed25519_signature_keypair,
    store_user_certificate,
    delete_user_certificate,
    sign_text,
    get_user_certificate,
    verify_signature,
    verify_certificate
)
from Services.request import Socket
from Services.logs import log_service


class User:
    def __init__(self):
        self.request = Socket()
        self.actual_user = None
        self._decrypted_cache = {}
        self._generating_keys_for = set()
        self._generation_lock = threading.Lock()
        self._server_certificate_cache = None

    def register(self, username: str, password: str) -> tuple[bool, str]:
        try:
            hashed = Auth.hash(password)
            del password
            gc.collect()
            if not self.request.new_user(username, hashed):
                return False, "El usuario ya existe"
            user = self.request.get_user(username)
            if not user:
                return False, "No se ha creado el usuario"
            try:
                ed25519_public_key = generate_ed25519_signature_keypair(user["ID"])
                if not self.request.update_user_ed25519_public_key(user["ID"], ed25519_public_key):
                    delete_ed25519_signature_keypair(user["ID"])
                    return False, "Compromiso de firma"
                pem_certificate = self.request.certificate_signature(user["ID"], ed25519_public_key)
                if not store_user_certificate(user["ID"], pem_certificate):
                    delete_ed25519_signature_keypair(user["ID"])
                    delete_user_certificate(user["ID"])
                    return False, "Compromiso de certificado"
                log_service.info(f"S.User Usuario {username} registrado con par de claves Ed25519 y certificado")
                return True, "Usuario registrado con éxito"                
            except Exception as e:
                log_service.exception(f"S.User Compromiso de generación de claves Ed25519 para {username}: {str(e)}")
                return False, f"Compromiso de generación de claves de firma: {str(e)}"
                
        except ValueError as e:
            return False, str(e)

    def login(self, username: str, password: str) -> tuple[bool, str]:
        try:
            user = self.request.get_user(username)
            if not user:
                return False, "Usuario no encontrado"
            elif Auth.verify(password, user["Hashed"]):
                del password
                gc.collect()
                self.actual_user = user
                
                def cleanup_orphaned_keys():
                    try:
                        import keyring
                        valid_contacto_ids = set(self.request.get_every_contact_id_for_user(user["ID"]))
                        orphaned_count = 0
                        for i in range(10000):
                            try:
                                test_key = keyring.get_password(PKI.SERVICE_NAME, f"{i}_0")
                                if test_key and i not in valid_contacto_ids:
                                    PKI.delete_x25519_keypair_batch(i, 100)
                                    orphaned_count += 1
                                    log_service.info(f"S.User Claves huérfanas limpiadas para contacto_id={i}")
                            except Exception:
                                continue
                        
                        if orphaned_count > 0:
                            log_service.security_event("S.User", f"Limpieza completada: {orphaned_count} contactos huérfanos eliminados del keyring")
                        else:
                            log_service.info("S.User Sin claves huérfanas detectadas")
                    except Exception as e:
                        log_service.exception(f"S.User Error en limpieza de claves huérfanas: {str(e)}")
                
                cleanup_thread = threading.Thread(target=cleanup_orphaned_keys, daemon=True)
                cleanup_thread.start()
                log_service.info(f"S.User {username} ha iniciado sesión.") 
                return True, f"Bienvenido, {username}"
            else:
                return False, "Contraseña incorrecta"
        except ValueError as e:
            return False, str(e)

    def get_actual_user(self):
        return self.actual_user

    def search_user_by_code(self, search_ui: int) -> dict:
        return self.request.get_user_by_search(search_ui)

    def reject_contact_request(self, request_id: int) -> tuple[bool, str]:
        request_info = self.request.get_contact_request_info(request_id)
        if not request_info:
            return False, "Solicitud no encontrada"
        emisor_id, destinatario_id = request_info
        try:
            contacto_id_emisor = self.request.get_contact_id(emisor_id, destinatario_id)
            if self.request.reject_contact_request(request_id):
                if contacto_id_emisor:
                    PKI.delete_x25519_keypair_batch(contacto_id_emisor, 100)
                self.request.remove_contact(emisor_id, destinatario_id)
                self.request.remove_contact(destinatario_id, emisor_id)
                log_service.info(f"S.User Solicitud rechazada, claves del emisor eliminadas")
                return True, "Solicitud rechazada"
            return False, "No ha sido posible rechazar la solicitud"
        except Exception as e:
            log_service.exception(f"S.User Excepción al rechazar solicitud: {str(e)}")
            return False, f"Excepción al rechazar la solicitud: {str(e)}"

    def send_contact_request(self, search_ui: int) -> tuple[bool, str]:
        target_user = self.request.get_user_by_search(search_ui)
        if not target_user:
            return False, "Usuario no encontrado"
        if target_user["Username"] == self.actual_user["Username"]:
            return False, "No puedes enviarte una solicitud a ti"
        if self.request.has_pending_contact_request(self.actual_user["ID"], target_user["ID"]):
            return False, "Ya existe una solicitud pendiente"
        if not self.request.new_contact(self.actual_user["ID"], target_user["ID"]):
            return False, "No se pudo crear el contacto temporal"
        if not self.request.new_contact(target_user["ID"], self.actual_user["ID"]):
            self.request.remove_contact(self.actual_user["ID"], target_user["ID"])
            return False, "No se pudo crear el contacto temporal"
        contacto_id_emisor = self.request.get_contact_id(self.actual_user["ID"], target_user["ID"])
        if not contacto_id_emisor:
            self.request.remove_contact(self.actual_user["ID"], target_user["ID"])
            self.request.remove_contact(target_user["ID"], self.actual_user["ID"])
            return False, "Compromiso de obtención de ID de contacto"
        if not self.request.new_contact_request(self.actual_user["ID"], target_user["ID"]):
            self.request.remove_contact(self.actual_user["ID"], target_user["ID"])
            self.request.remove_contact(target_user["ID"], self.actual_user["ID"])
            return False, "No se pudo enviar la solicitud"
        
        def generate_keys_async():
            try:
                log_service.info(f"S.User Iniciando generación asíncrona de 100 claves (lotes de 10) para contacto_id={contacto_id_emisor}")
                for batch_num in range(10):
                    actual_count = self.request.count_available_keys(contacto_id_emisor)
                    try:
                        keypair_batch = PKI.generate_x25519_pem_keypair_batch(contacto_id_emisor, 10, start_index=actual_count)
                        if not self.request.store_x25519_keypair_batch(contacto_id_emisor, keypair_batch):
                            log_service.warning(f"S.User Compromiso -> Ajuste del módulo de seguridad del sistema operativo en contacto_id={contacto_id_emisor}")
                            for i in range(10):
                                try:
                                    PKI.delete_x25519_private_key(contacto_id_emisor, actual_count + i)
                                except Exception:
                                    pass
                            raise RuntimeError("Compromiso de lote")
                    except Exception as batch_e:
                        log_service.exception(f"S.User Compromiso de lote {batch_num + 1}: {str(batch_e)}")
                        raise
                    if (batch_num + 1) % 5 == 0:
                        log_service.info(f"S.User Progreso: {(batch_num + 1) * 10}/100 claves generadas para contacto_id={contacto_id_emisor}")
                log_service.info(f"S.User 100 claves X25519 generadas en segundo plano para {target_user['Username']}")
            except Exception as e:
                log_service.exception(f"S.User Compromiso en generación asíncrona de claves: {str(e)}")
            finally:
                with self._generation_lock:
                    self._generating_keys_for.discard(contacto_id_emisor)

        with self._generation_lock:
            if contacto_id_emisor not in self._generating_keys_for:
                self._generating_keys_for.add(contacto_id_emisor)
                thread = threading.Thread(target=generate_keys_async, daemon=True)
                thread.start()
                log_service.info(f"S.User Solicitud enviada a {target_user['Username']}, generando 100 claves en segundo plano")
            else:
                log_service.info(f"S.User Generación de claves ya en curso para contacto_id={contacto_id_emisor}")
        return True, f"Solicitud enviada a {target_user['Username']}"

    def get_pending_request_batch(self):
        return self.request.get_pending_request_batch(self.actual_user["ID"])

    def remove_contact(self, contact_username: str) -> bool:
        contact = self.request.get_user(contact_username)
        try:
            contacto_id = self.request.get_contact_id(self.actual_user["ID"], contact["ID"])
            self.request.remove_contact(self.actual_user["ID"], contact["ID"])
            self.request.remove_contact(contact["ID"], self.actual_user["ID"])  
            if contacto_id:

                def delete_keys_async():
                    try:
                        PKI.delete_x25519_keypair_batch(contacto_id, 100)
                        log_service.info(f"S.User Contacto eliminado y 100 claves X25519 eliminadas en segundo plano")
                    except Exception as e:
                        log_service.exception(f"S.User Compromiso de eliminación de claves en segundo plano: {str(e)}")

                thread = threading.Thread(target=delete_keys_async, daemon=True)
                thread.start()
                log_service.info(f"S.User Contacto {contact_username} eliminado de BD, eliminando claves en segundo plano")
            return True
        except Exception as e:
            log_service.exception(f"S.User Compromiso de eliminación de contacto: {str(e)}")

    def check_contact_request(self, request_id: int) -> tuple[bool, str]:
        request_info = self.request.get_contact_request_info(request_id)
        if not request_info:
            return False, "Solicitud no encontrada"
        emisor_id, destinatario_id = request_info
        contacto_id_destinatario = self.request.get_contact_id(destinatario_id, emisor_id)
        if not contacto_id_destinatario:
            return False, "Excepción al obtener ID de contacto del destinatario"
        result = self.request.check_contact_request(request_id)
        if not result:
            return False, "No ha sido posible aceptar la solicitud"
        
        def generate_keys_async():
            try:
                log_service.info(f"S.User Iniciando generación asíncrona de 100 claves (lotes de 10) para contacto_id={contacto_id_destinatario}")
                for batch_num in range(10):
                    actual_count = self.request.count_available_keys(contacto_id_destinatario)
                    try:
                        keypair_batch = PKI.generate_x25519_pem_keypair_batch(contacto_id_destinatario, 10, start_index=actual_count)
                        if not self.request.store_x25519_keypair_batch(contacto_id_destinatario, keypair_batch):
                            log_service.warning(f"S.User Compromiso -> Ajuste del módulo de seguridad del sistema operativo en contacto_id={contacto_id_destinatario}")
                            for i in range(10):
                                try:
                                    PKI.delete_x25519_private_key(contacto_id_destinatario, actual_count + i)
                                except Exception:
                                    pass
                            raise RuntimeError("Compromiso de lote")
                    except Exception as batch_e:
                        log_service.exception(f"S.User Compromiso de lote {batch_num + 1}: {str(batch_e)}")
                        raise
                    if (batch_num + 1) % 5 == 0:
                        log_service.info(f"S.User Progreso: {(batch_num + 1) * 10}/100 claves generadas para contacto_id={contacto_id_destinatario}")
                log_service.info(f"S.User 100 claves X25519 del destinatario generadas en segundo plano")
            except Exception as e:
                log_service.exception(f"S.User Compromiso en generación asíncrona de claves del destinatario: {str(e)}")
            finally:
                with self._generation_lock:
                    self._generating_keys_for.discard(contacto_id_destinatario)
        
        with self._generation_lock:
            if contacto_id_destinatario not in self._generating_keys_for:
                self._generating_keys_for.add(contacto_id_destinatario)
                thread = threading.Thread(target=generate_keys_async, daemon=True)
                thread.start()
                log_service.info(f"S.User Solicitud aceptada, generando 100 claves del destinatario en segundo plano")
            else:
                log_service.info(f"S.User Generación de claves ya en curso para contacto_id={contacto_id_destinatario}")
        return True, "Solicitud aceptada"

    def get_contact_batch(self):
        return self.request.get_contact_batch(self.actual_user["ID"])

    def send_text(self, contact_username: str, content: str) -> tuple[bool, str]:
        contact = self.request.get_user(contact_username)
        key_index = self.request.get_next_key_index(contact["ID"], self.actual_user["ID"])
        receiver_rot_public_pem = self.request.get_public_key_for_contact(
            contact["ID"], 
            self.actual_user["ID"], 
            key_index
        )
        if not receiver_rot_public_pem:
            return False, "No se encontraron claves de cifrado para este contacto"
        receiver_ed25519_public_pem = contact.get("Signature")
        if not receiver_ed25519_public_pem:
            return False, "No se encontró la clave de firma del contacto"
        try:
            sender_ed25519_private_pem = PKI.get_ed25519_private_pem_key(self.actual_user["ID"])    
            contacto_id_sender = self.request.get_contact_id(self.actual_user["ID"], contact["ID"])
            if not contacto_id_sender:
                return False, "Compromiso de obtención de ID de contacto del emisor"
            sender_rot_private_pem = PKI.get_private_pem_key(contacto_id_sender, key_index)
            encrypted_data = Cipher.hybrid_encrypt(
                content,
                sender_ed25519_private_pem,
                sender_rot_private_pem,
                receiver_ed25519_public_pem,
                receiver_rot_public_pem
            )
            del content
            del sender_ed25519_private_pem
            del sender_rot_private_pem
            gc.collect()
            signature = sign_text(self.actual_user["ID"], encrypted_data['text_cipher'])
            certificate = get_user_certificate(self.actual_user["ID"])
            if not certificate:
                log_service.warning(f"S.User Certificado no encontrado para user_id={self.actual_user['ID']}, generando nuevo certificado")
                try:
                    ed25519_public_key = self.actual_user.get("Signature")
                    if not ed25519_public_key:
                        return False, "No se encontró la clave pública Ed25519 del usuario"
                    pem_certificate = self.request.certificate_signature(self.actual_user["ID"], ed25519_public_key)
                    if not store_user_certificate(self.actual_user["ID"], pem_certificate):
                        return False, "No se pudo generar el certificado del usuario"
                    certificate = pem_certificate
                    log_service.info(f"S.User Certificado generado exitosamente para user_id={self.actual_user['ID']}")
                except Exception as cert_e:
                    log_service.exception(f"S.User Error al generar certificado: {str(cert_e)}")
                    return False, f"No se pudo generar el certificado: {str(cert_e)}"
            if self.request.new_text(
                self.actual_user["ID"], 
                contact["ID"], 
                encrypted_data['text_cipher'],
                None,
                encrypted_data['nonce'],
                key_index,
                signature,
                certificate
            ):
                return True, "Mensaje enviado"
            return False, "No se ha podido enviar el mensaje"
            
        except Exception as e:
            log_service.exception(f"S.User Compromiso de envío de mensaje: {str(e)}")
            return False, f"Compromiso de envío de mensaje: {str(e)}"

    def get_conversation(self, contact_username: str) -> list[dict]:
        contact = self.request.get_user(contact_username)
        contacto_id = self.request.get_contact_id(self.actual_user["ID"], contact["ID"])
        if contacto_id:
            try:
                available_keys = self.request.count_available_keys(contacto_id)
                if available_keys < 100:
                    log_service.info(f"S.User Contacto abierto con {available_keys}/100 claves, reanudando generación")

                    def generate_remaining_keys():
                        try:
                            batches_needed = (100 - available_keys + 9) // 10
                            log_service.info(f"S.User Generando claves faltantes en lotes de 10 para contacto_id={contacto_id} (desde {available_keys}/100)")
                            for batch_num in range(batches_needed):
                                actual_count = self.request.count_available_keys(contacto_id)
                                if actual_count >= 100:
                                    log_service.info(f"S.User Generación completa: 100 claves para contacto_id={contacto_id}")
                                    break
                                try:
                                    keypair_batch = PKI.generate_x25519_pem_keypair_batch(contacto_id, 10, start_index=actual_count)
                                    if not self.request.store_x25519_keypair_batch(contacto_id, keypair_batch):
                                        log_service.warning(f"S.User Compromiso -> Ajuste del módulo de seguridad del sistema operativo en contacto_id={contacto_id}")
                                        for i in range(10):
                                            try:
                                                PKI.delete_x25519_private_key(contacto_id, actual_count + i)
                                            except Exception:
                                                pass
                                        raise RuntimeError("Compromiso de lote")
                                except Exception as batch_e:
                                    log_service.exception(f"S.User Compromiso de lote {batch_num + 1}: {str(batch_e)}")
                                    raise
                                if (batch_num + 1) % 5 == 0:
                                    log_service.info(f"S.User Progreso: {min(actual_count + 10, 100)}/100 claves para contacto_id={contacto_id}")
                            
                            log_service.info(f"S.User Generación completada: 100 claves para contacto_id={contacto_id}")
                        except Exception as e:
                            log_service.exception(f"S.User Compromiso de generación de claves faltantes para contacto_id={contacto_id}: {str(e)}")
                        finally:
                            with self._generation_lock:
                                self._generating_keys_for.discard(contacto_id)
                    with self._generation_lock:
                        if contacto_id not in self._generating_keys_for:
                            self._generating_keys_for.add(contacto_id)
                            thread = threading.Thread(target=generate_remaining_keys, daemon=True)
                            thread.start()
                        else:
                            log_service.info(f"S.User Generación de claves ya en curso para contacto_id={contacto_id}")
            except Exception as e:
                log_service.exception(f"S.User Compromiso de verificación para contacto_id={contacto_id}: {str(e)}")
        conversation = self.request.get_conversation(self.actual_user["ID"], contact["ID"])
        try:
            if not self._server_certificate_cache:
                self._server_certificate_cache = self.request.get_server_certificate()
            server_certification_pem = self._server_certificate_cache
        except Exception as e:
            log_service.exception(f"S.User No se ha podido obtener el certificado del servidor: {str(e)}")
            for msg in conversation:
                if msg['DESTINATARIO_id'] == self.actual_user["ID"]:
                    msg['Content'] = "[Servidor no disponible - certificado no accesible]"
            return [msg for msg in conversation if msg['DESTINATARIO_id'] == self.actual_user["ID"]]
        for msg in conversation:
            msg_id = msg.get('ID')
            if msg_id in self._decrypted_cache:
                msg['Content'] = self._decrypted_cache[msg_id]
                continue
            if msg.get('Nonce') and msg.get('KeyIndex') is not None:
                try:
                    if msg['DESTINATARIO_id'] == self.actual_user["ID"]:
                        if msg.get('Certificate') and msg.get('Signature'):
                            certification_valid, sender_ed25519_pub_pem = verify_certificate(
                                msg['Certificate'],
                                server_certification_pem
                            )
                            if not certification_valid:
                                msg['Content'] = f"[Certificado inválido: {sender_ed25519_pub_pem}]"
                                continue
                            sender_user = self.request.get_user_by_id(msg['EMISOR_id'])
                            if not sender_user or not sender_user.get('Signature'):
                                msg['Content'] = "[Usuario emisor no encontrado o sin clave pública]"
                                continue
                            if sender_ed25519_pub_pem.strip() != sender_user['Signature'].strip():
                                msg['Content'] = "[Clave pública del certificado no coincide con la BD]"
                                log_service.warning(f"S.User Clave pública del certificado no coincide con la BD para mensaje {msg_id}")
                                continue
                            signature_valid = verify_signature(
                                msg['Content'],
                                msg['Signature'],
                                sender_ed25519_pub_pem
                            )
                            if not signature_valid:
                                msg['Content'] = "[Firma digital inválida - mensaje comprometido]"
                                continue
                            log_service.security_event("S.User", f"Certificado y firma verificados para mensaje {msg_id}")
                        else:
                            msg['Content'] = "[Mensaje sin certificado o firma]"
                            continue
                        contacto_id = self.request.get_private_key_for_decryption(
                            self.actual_user["ID"],
                            msg['EMISOR_id'],
                            msg['KeyIndex']
                        )
                        if contacto_id:
                            receiver_ed25519_priv_pem = PKI.get_ed25519_private_pem_key(self.actual_user["ID"])
                            receiver_rot_priv_pem = PKI.get_private_pem_key(contacto_id, msg['KeyIndex'])
                            sender_rot_pub_pem = self.request.get_public_key_for_contact(
                                msg['EMISOR_id'],
                                self.actual_user["ID"],
                                msg['KeyIndex']
                            )
                            if not sender_ed25519_pub_pem or not sender_rot_pub_pem:
                                msg['Content'] = "[No se encontraron claves públicas del emisor]"
                                continue
                            plain_text = Cipher.hybrid_decrypt({
                                'text_cipher': msg['Content'],
                                'nonce': msg['Nonce']
                            }, receiver_ed25519_priv_pem, receiver_rot_priv_pem,
                               sender_ed25519_pub_pem, sender_rot_pub_pem)
                            
                            del receiver_ed25519_priv_pem
                            del receiver_rot_priv_pem
                            gc.collect()
                            msg['Content'] = plain_text
                            if msg_id is not None:
                                self._decrypted_cache[msg_id] = plain_text
                        else:
                            msg['Content'] = "[Descifrado del mensaje comprometido]"
                except Exception as e:
                    msg['Content'] = f"[Bloqueo de descifrado por seguridad: {type(e).__name__}]"
                    log_service.exception(f"S.User Compromiso de descifrado de mensaje {msg_id}: {str(e)}")
        filtered_conversation = [msg for msg in conversation if msg['DESTINATARIO_id'] == self.actual_user["ID"]]
        return filtered_conversation

    def has_unread(self, contact_username: str) -> bool:
        contact = self.request.get_user(contact_username)
        return self.request.has_unread(self.actual_user["ID"], contact["ID"])

    def mark_text_read(self, text_id: int) -> bool:
        try:
            if text_id in self._decrypted_cache:
                del self._decrypted_cache[text_id]
        except Exception:
            pass
        return self.request.mark_text_read(text_id)

    def delete_text(self, text_id: int) -> bool:
        try:
            if text_id in self._decrypted_cache:
                del self._decrypted_cache[text_id]
        except Exception:
            pass
        return self.request.delete_text(text_id)

    def logout(self):
        self.actual_user = None
        log_service.info("Service.User Usuario desconectado de forma válida.")