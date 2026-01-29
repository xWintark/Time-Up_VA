"""
Módulo de infraestructura de clave pública.

Proporciona funciones para manejar la infraestructura de clave pública.
"""

import base64
import gc
from contextlib import contextmanager
from typing import Generator, Union

import keyring
import nacl.bindings
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

from Services.logs import log_service


def secure_zero(data: Union[bytearray, memoryview]) -> None:
    """
    Sobrescribe de forma segura los datos en memoria.

    Args:
        data: Datos a sobrescribir (bytearray/memoryview).
    """
    if isinstance(data, bytearray):
        for i in range(len(data)):
            data[i] = 0
        for i in range(len(data)):
            data[i] = 0xFF
        for i in range(len(data)):
            data[i] = 0
    elif isinstance(data, memoryview):
        mv = data.cast('B')
        for i in range(len(mv)):
            mv[i] = 0
        for i in range(len(mv)):
            mv[i] = 0xFF
        for i in range(len(mv)):
            mv[i] = 0


@contextmanager
def secure_private_key(pem_private_key: str) -> Generator[x25519.X25519PrivateKey, None, None]:
    """
    Context manager para claves privadas X25519.

    Args:
        pem_private_key: Clave privada en formato PEM.

    Yields:
        X25519PrivateKey: Clave privada deserializada.
    """
    private_key = None
    pem_bytes = bytearray(pem_private_key.encode('utf-8'))
    try:
        private_key = serialization.load_pem_private_key(
            bytes(pem_bytes),
            password=None,
            backend=default_backend()
        )
        yield private_key
    finally:
        secure_zero(pem_bytes)
        del pem_bytes
        if private_key is not None:
            del private_key
        gc.collect()

class PKI:
    """
    Clase para infraestructura de clave pública.

    Implementa creación de pares de claves X25519 y su obtención.
    Efectúa la transformación de claves Ed25519 (Edwards25519) a X25519 para ECDHE.
    """

    SERVICE_NAME = "Time-Up_X25519_Keys"
    SERVICE_NAME_SIGNATURE = "Time-Up_Ed25519_Signatures"
    MAX_KEYPAIR_BATCH_SIZE = 10000

    @staticmethod
    def generate_x25519_pem_keypair(contact_id: int, key_index: int, log_individual: bool) -> str:
        """
        Genera un par de claves X25519 y establece la clave privada sin cifrar en el módulo de seguridad del sistema operativo (keyring).

        Args:
            contact_id: Identificador del contacto.
            key_index: Índice de la clave en su agrupación.
            log_individual: Evita logs individuales para secuencias de generación.

        Returns:
            str: Clave pública X25519 en formato PEM.

        Raises:
            RE: Compromiso durante la ejecución.
        """
        private_key = x25519.X25519PrivateKey.generate()
        if log_individual:
            log_service.security_event("S.Pki", f"Clave privada X25519 generada, contacto_id={contact_id}, key_index={key_index}.") 
        pem_private_key_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        pem_private_key_bytes_array = bytearray(pem_private_key_bytes)
        del pem_private_key_bytes
        key_id = f"{contact_id}_{key_index}"
        try:
            keyring.set_password(
                PKI.SERVICE_NAME,
                key_id,
                base64.b64encode(bytes(pem_private_key_bytes_array)).decode('utf-8')
            )
        except Exception as e:
            secure_zero(pem_private_key_bytes_array)
            del pem_private_key_bytes_array
            gc.collect()
            log_service.exception(f"S.Pki Módulo de seguridad del sistema operativo, comprometido {key_id}: {str(e)}.")
            raise RuntimeError(f"Módulo de seguridad del sistema operativo, comprometido: {str(e)}")
        if log_individual:
            log_service.security_event("S.Pki", f"Clave privada X25519 establecida en el módulo de seguridad del sistema operativo (keyring), contacto_id={contact_id}, key_index={key_index}.")
        secure_zero(pem_private_key_bytes_array)
        del pem_private_key_bytes_array
        public_key = private_key.public_key()
        del private_key
        if log_individual:
            log_service.security_event("S.Pki", f"Clave pública X25519 generada, contacto_id={contact_id}, key_index={key_index}.")
        pem_public_key = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        del public_key
        return pem_public_key.decode('utf-8')

    @staticmethod
    def generate_x25519_pem_keypair_batch(contact_id: int, number: int = 100, start_index: int = 0) -> list[dict]:
        """
        Genera múltiples pares de claves X25519 de forma optimizada.

        Args:
            contact_id: Identificador del contacto.
            number: Número de pares de claves a generar (1-10000).
            start_index: Índice inicial para generar las claves (debe venir de count_available_keys).

        Returns:
            list: Lista de diccionarios con claves públicas únicamente.

        Raises:
            VE: Validación.
            RE: Compromiso durante la ejecución.
        """
        if not 1 <= number <= PKI.MAX_KEYPAIR_BATCH_SIZE:
            log_service.exception("S.Pki El número de pares de claves debe estar entre 1 y 10000.")
            raise ValueError("El número de pares de claves debe estar entre 1 y 10000")
        log_service.security_event("S.Pki", f"Iniciando generación batch de {number} claves X25519 para contacto_id={contact_id} (start_index={start_index}).")
        keypair_batch = []
        generate_keys = []
        log_interval = max(10, number // 10)
        for i in range(number):
            key_index = start_index + i
            try:
                pem_public = PKI.generate_x25519_pem_keypair(contact_id, key_index, log_individual=False)
                keypair_batch.append({
                    'public_key': pem_public
                })
                generate_keys.append(key_index)
                if (i + 1) % log_interval == 0 or (i + 1) == number:
                    log_service.info(f"S.Pki Progreso: {i+1}/{number} claves generadas para contacto_id={contact_id} (índices {start_index}-{key_index}).")
            except Exception as e:
                log_service.exception(f"S.Pki Compromiso en generación de pares de claves {i+1}/{number} para contact_id={contact_id}: {str(e)}.")
                for key_idx in generate_keys:
                    keyring.delete_password(
                        PKI.SERVICE_NAME,
                        f"{contact_id}_{key_idx}"
                    )
                keypair_batch.clear()
                del keypair_batch
                del generate_keys
                gc.collect()
                raise RuntimeError(f"Compromiso en generación de pares de claves {i+1}/{number} para contact_id={contact_id}: {str(e)}")
        gc.collect()
        log_service.security_event("S.Pki", f"Completado: {number} pares de claves X25519 generadas para contacto_id={contact_id} (índices {start_index}-{start_index + number - 1}).")
        return keypair_batch

    @staticmethod
    def delete_x25519_keypair_batch(contact_id: int, number: int = 10000) -> bool:
        if not 1 <= number <= PKI.MAX_KEYPAIR_BATCH_SIZE:
            log_service.exception("S.Pki El número de pares de claves debe estar entre 1 y 10000.")
            return False
        deleted_count = 0
        for i in range(number):
            key_id = f"{contact_id}_{i}"
            try:
                keyring.delete_password(PKI.SERVICE_NAME, key_id)
                deleted_count += 1
            except Exception as e:
                log_service.warning(f"S.Pki No se ha podido eliminar la clave {key_id} del módulo de seguridad del sistema operativo: {str(e)}")
        log_service.security_event("S.Pki", f"{deleted_count}/{number} claves X25519 eliminadas del módulo de seguridad del sistema operativo para contacto_id={contact_id}.")
        return deleted_count == number

    @staticmethod
    def delete_x25519_private_key(contact_id: int, key_index: int) -> bool:
        key_id = f"{contact_id}_{key_index}"
        try:
            keyring.delete_password(PKI.SERVICE_NAME, key_id)
            log_service.info(f"S.Pki Clave X25519 {key_id} eliminada.")
            return True
        except Exception as e:
            log_service.warning(f"S.Pki No se ha podido eliminar la clave {key_id} {str(e)}")
            return False

    @staticmethod
    def get_private_pem_key(contact_id: int, key_index: int) -> str:
        """
        Recupera una clave privada X25519 sin cifrar desde el módulo de seguridad del sistema operativo (keyring).

        Args:
            contact_id: Identificador del contacto.
            key_index: Índice de la clave en su agrupación.

        Returns:
            str: Clave privada X25519 en formato PEM.

        Raises:
            VE: Validación.
        """
        key_id = f"{contact_id}_{key_index}"
        private_key_b64 = keyring.get_password(PKI.SERVICE_NAME, key_id)
        if not private_key_b64:
            log_service.exception(f"S.Pki No se encontró la clave privada para {key_id} en el módulo de seguridad del sistema operativo.")
            raise ValueError(f"No se encontró la clave privada para {key_id} en el módulo de seguridad del sistema operativo")
        log_service.security_event("S.Pki", f"Clave privada X25519 obtenida del módulo de seguridad del sistema operativo (keyring), contacto_id={contact_id}, key_index={key_index}.")
        private_key_bytes = bytearray(base64.b64decode(private_key_b64))
        try:
            pem_private_key = bytes(private_key_bytes).decode('utf-8')
            return pem_private_key
        finally:
            secure_zero(private_key_bytes)
            del private_key_bytes
            gc.collect()

    @staticmethod
    def get_ed25519_private_pem_key(user_id: int) -> str:
        """
        Recupera una clave privada Ed25519 sin cifrar desde el módulo de seguridad del sistema operativo (keyring).

        Args:
            user_id: Identificador del usuario.

        Returns:
            str: Clave privada Ed25519 en formato PEM.

        Raises:
            VE: Validación.
        """
        key_id = f"user_{user_id}"
        private_key_b64 = keyring.get_password(PKI.SERVICE_NAME_SIGNATURE, key_id)
        if not private_key_b64:
            log_service.exception(f"S.Pki No se encontró la clave privada Ed25519 para {key_id} en el módulo de seguridad del sistema operativo.")
            raise ValueError(f"No se encontró la clave privada Ed25519 para {key_id} en el módulo de seguridad del sistema operativo")
        log_service.security_event("S.Pki", f"Clave privada Ed25519 obtenida del módulo de seguridad del sistema operativo (keyring), user_id={user_id}.")
        private_key_bytes = bytearray(base64.b64decode(private_key_b64))
        try:
            pem_private_key = bytes(private_key_bytes).decode('utf-8')
            return pem_private_key
        finally:
            secure_zero(private_key_bytes)
            del private_key_bytes
            gc.collect()

    @staticmethod
    def transform_signature(pem_key: str, is_private: bool = False) -> str:
        """
        Transforma una clave Ed25519 (pública o privada) a su equivalente X25519 para ECDHE.
        Utiliza la conversión matemática de Ed25519 a Curve25519 mediante PyNaCl.

        Args:
            pem_key: Clave Ed25519 en formato PEM (pública o privada).
            is_private: True si es clave privada, False si es pública.

        Returns:
            str: Clave X25519 dada en formato PEM.

        Raises:
            VE: Validación.
        """
        if is_private:
            pem_bytes = bytearray(pem_key.encode('utf-8'))
            ed25519_sd_array = None
            ed25519_public_array = None
            ed25519_sk_full_array = None
            curve25519_private_array = None
            pem_x25519_private_bytes_array = None
            try:
                ed25519_private_key = serialization.load_pem_private_key(
                    bytes(pem_bytes),
                    password=None,
                    backend=default_backend()
                )
                if not isinstance(ed25519_private_key, ed25519.Ed25519PrivateKey):
                    log_service.exception("S.Pki La clave proporcionada no es una clave privada Ed25519.")
                    raise ValueError("La clave proporcionada no es una clave privada Ed25519")
                ed25519_private_bytes = ed25519_private_key.private_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PrivateFormat.Raw,
                    encryption_algorithm=serialization.NoEncryption()
                )
                ed25519_sd_array = bytearray(ed25519_private_bytes)
                del ed25519_private_bytes
                ed25519_public_key = ed25519_private_key.public_key()
                ed25519_public_bytes = ed25519_public_key.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw
                )
                ed25519_public_array = bytearray(ed25519_public_bytes)
                del ed25519_public_bytes
                del ed25519_public_key
                del ed25519_private_key
                gc.collect()
                ed25519_sk_full = bytes(ed25519_sd_array) + bytes(ed25519_public_array)
                ed25519_sk_full_array = bytearray(ed25519_sk_full)
                del ed25519_sk_full
                gc.collect()
                curve25519_private_bytes = nacl.bindings.crypto_sign_ed25519_sk_to_curve25519(
                    bytes(ed25519_sk_full_array)
                )
                curve25519_private_array = bytearray(curve25519_private_bytes)
                del curve25519_private_bytes
                gc.collect()
                x25519_private_key = x25519.X25519PrivateKey.from_private_bytes(
                    bytes(curve25519_private_array)
                )
                pem_x25519_private_bytes = x25519_private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption()
                )
                pem_x25519_private_bytes_array = bytearray(pem_x25519_private_bytes)
                del pem_x25519_private_bytes
                del x25519_private_key
                gc.collect()
                pem_x25519_private_str = bytes(pem_x25519_private_bytes_array).decode('utf-8')
                log_service.security_event("S.Pki", "Clave privada Ed25519 transformada a X25519.")
                return pem_x25519_private_str
            except ValueError as ve:
                raise ve
            except Exception as e:
                log_service.exception(f"S.Pki Clave privada comprometida: {str(e)}")
                raise ValueError(f"Clave privada comprometida: {str(e)}")
            finally:
                secure_zero(pem_bytes)
                del pem_bytes
                if ed25519_sd_array is not None:
                    secure_zero(ed25519_sd_array)
                    del ed25519_sd_array
                if ed25519_public_array is not None:
                    secure_zero(ed25519_public_array)
                    del ed25519_public_array
                if ed25519_sk_full_array is not None:
                    secure_zero(ed25519_sk_full_array)
                    del ed25519_sk_full_array
                if curve25519_private_array is not None:
                    secure_zero(curve25519_private_array)
                    del curve25519_private_array
                if pem_x25519_private_bytes_array is not None:
                    secure_zero(pem_x25519_private_bytes_array)
                    del pem_x25519_private_bytes_array
                gc.collect()
        else:
            try:
                ed25519_public_key = serialization.load_pem_public_key(
                    pem_key.encode('utf-8'),
                    backend=default_backend()
                )
                if not isinstance(ed25519_public_key, ed25519.Ed25519PublicKey):
                    log_service.exception("S.Pki La clave proporcionada no es una clave pública Ed25519.")
                    raise ValueError("La clave proporcionada no es una clave pública Ed25519")
                ed25519_public_bytes = ed25519_public_key.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw
                )
                del ed25519_public_key
                gc.collect()
                curve25519_public_bytes = nacl.bindings.crypto_sign_ed25519_pk_to_curve25519(
                    ed25519_public_bytes
                )
                x25519_public_key = x25519.X25519PublicKey.from_public_bytes(curve25519_public_bytes)
                pem_x25519_public = x25519_public_key.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                )
                del x25519_public_key
                gc.collect()             
                log_service.security_event("S.Pki", "Clave pública Ed25519 transformada a X25519.")
                return pem_x25519_public.decode('utf-8')              
            except ValueError as ve:
                raise ve
            except Exception as e:
                log_service.exception(f"S.Pki Clave pública comprometida: {str(e)}")
                raise ValueError(f"Clave pública comprometida: {str(e)}")