"""
Módulo de cifrado autenticado híbrido.

Proporciona funciones para cifrado autenticado híbrido de datos y claves.
"""

import base64
import gc
import os
from contextlib import contextmanager
from typing import Generator, Union

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.backends import default_backend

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
def secure_cipher_key(cipher_key: bytes) -> Generator[bytes, None, None]:
    """
    Context manager para claves de cifrado AES-GCM-256.

    Args:
        cipher_key: Clave de cifrado.

    Yields:
        bytes: Clave de cifrado.
    """
    key_array = bytearray(cipher_key)
    try:
        yield bytes(key_array)
    finally:
        secure_zero(key_array)
        del key_array
        gc.collect()


class Cipher:
    """
    Clase para cifrado autenticado híbrido.

    Implementa cifrado autenticado híbrido.
    AES-256-GCM (Simétrico) y ECDHE (Asíncrono) (X3DH-A) (X25519/25519 Daniel J. Bernstein) (HKDF-SHA256) (Asimétrico).
    """

    AES_KEY_SIZE = 32
    NONCE_SIZE = 12

    @staticmethod
    def cipher_text(plain_text: str, cipher_key: bytes) -> dict:
        """
        Cifra un texto usando AES-GCM-256.

        Args:
            plain_text: Texto plano a cifrar.
            cipher_key: Clave de cifrado de 32 bytes.

        Returns:
            dict: Diccionario con 'text_cipher' y 'nonce' en base64.

        Raises:
            VE: Validación.
            RE: Compromiso durante la ejecución.
        """
        if len(cipher_key) != Cipher.AES_KEY_SIZE:
            log_service.exception("S.Cipher La clave debe ser de 32 bytes (256 bits).")
            raise ValueError("La clave debe ser de 32 bytes (256 bits)")
        nonce = bytearray(os.urandom(Cipher.NONCE_SIZE))
        plain_text_bytes = bytearray(plain_text.encode('utf-8'))
        try:
            with secure_cipher_key(cipher_key) as key:
                text_cipher = AESGCM(key).encrypt(
                    bytes(nonce),
                    bytes(plain_text_bytes),
                    None
                )
            log_service.security_event("S.Cipher", f"Texto cifrado con AES-GCM-256 (tamaño: {len(plain_text_bytes)} bytes).")
            data_cipher = {
                'text_cipher': base64.b64encode(text_cipher).decode('utf-8'),
                'nonce': base64.b64encode(bytes(nonce)).decode('utf-8')
            }
            return data_cipher
        except Exception as e:
            log_service.exception(f"S.Cipher Cifrado comprometido: {str(e)}.")
            raise RuntimeError(f"Cifrado comprometido: {str(e)}")
        finally:
            secure_zero(nonce)
            secure_zero(plain_text_bytes)
            del nonce
            del plain_text_bytes
            gc.collect()

    @staticmethod
    def decipher_text(data_cipher: dict, cipher_key: bytes) -> str:
        """
        Descifra un texto cifrado usando AES-GCM-256.

        Args:
            data_cipher: Diccionario con 'text_cipher' y 'nonce' en base64.
            cipher_key: Clave de cifrado de 32 bytes.

        Returns:
            str: Texto plano descifrado.

        Raises:
            VE: Validación.
            RE: Compromiso durante la ejecución.
        """
        if len(cipher_key) != Cipher.AES_KEY_SIZE:
            log_service.exception("S.Cipher La clave debe ser de 32 bytes (256 bits).")
            raise ValueError("La clave debe ser de 32 bytes (256 bits)")
        try:
            text_cipher = bytearray(base64.b64decode(data_cipher['text_cipher']))
            nonce = bytearray(base64.b64decode(data_cipher['nonce']))
        except Exception as e:
            log_service.exception(f"S.Cipher Datos cifrados comprometidos: {str(e)}.")
            raise ValueError(f"Datos cifrados comprometidos: {str(e)}")
        try:
            with secure_cipher_key(cipher_key) as key:
                plain_text_bytes = AESGCM(key).decrypt(
                    bytes(nonce),
                    bytes(text_cipher),
                    None
                )
            plain_text = plain_text_bytes.decode('utf-8')
            log_service.security_event("S.Cipher", f"Texto descifrado con AES-GCM-256 (tamaño: {len(plain_text_bytes)} bytes).")
            return plain_text
        except Exception as e:
            log_service.exception(f"S.Cipher Descifrado comprometido: {str(e)}.")
            raise RuntimeError(f"Descifrado comprometido: {str(e)}")
        finally:
            secure_zero(nonce)
            secure_zero(text_cipher)
            del nonce
            del text_cipher
            gc.collect()

    @staticmethod
    def generate_cipher_key_a(
        a_ed25519_priv_pem: str,
        a_rot1_priv_pem: str,
        b_ed25519_pub_pem: str,
        b_rot1_pub_pem: str
    ) -> bytes:
        """
        Genera una clave AES-GCM-256 derivada desde un secreto compartido ECDHE con X25519.

        Args:
            a_ed25519_priv_pem: Clave privada de identidad de A (Ed25519) en formato PEM.
            a_rot1_priv_pem: Clave privada de rotación de A (X25519) en formato PEM.
            b_ed25519_pub_pem: Clave pública de identidad de B (Ed25519) en formato PEM.
            b_rot1_pub_pem: Clave pública de rotación de B (X25519) en formato PEM.

        Returns:
            bytes: Clave AES-GCM-256 de 32 bytes derivada con HKDF-SHA256 desde DH1||DH2||DH3.
            
        Raises:
            VE: Validación.
            RE: Compromiso durante la ejecución.
        """
        from Cryptography.pki import PKI
        
        a_id_x_priv_pem = PKI.transform_signature(a_ed25519_priv_pem, is_private=True)
        b_id_x_pub_pem = PKI.transform_signature(b_ed25519_pub_pem, is_private=False)
        a_id_x_priv_bytes = bytearray(a_id_x_priv_pem.encode('utf-8'))
        b_id_x_pub_bytes = bytearray(b_id_x_pub_pem.encode('utf-8'))
        a_rot1_priv_bytes = bytearray(a_rot1_priv_pem.encode('utf-8'))
        b_rot1_pub_bytes = bytearray(b_rot1_pub_pem.encode('utf-8'))
        try:
            a_id_x_priv = serialization.load_pem_private_key(
                bytes(a_id_x_priv_bytes), password=None, backend=default_backend()
            )
            b_id_x_pub = serialization.load_pem_public_key(
                bytes(b_id_x_pub_bytes), backend=default_backend()
            )
            a_rot1_priv = serialization.load_pem_private_key(
                bytes(a_rot1_priv_bytes), password=None, backend=default_backend()
            )
            b_rot1_pub = serialization.load_pem_public_key(
                bytes(b_rot1_pub_bytes), backend=default_backend()
            )
        except Exception as e:
            log_service.exception(f"S.Cipher Claves X25519 comprometidas: {str(e)}.")
            raise ValueError(f"Claves X25519 comprometidas: {str(e)}")
        finally:
            secure_zero(a_id_x_priv_bytes)
            secure_zero(b_id_x_pub_bytes)
            secure_zero(a_rot1_priv_bytes)
            secure_zero(b_rot1_pub_bytes)
            del a_id_x_priv_bytes
            del b_id_x_pub_bytes
            del a_rot1_priv_bytes
            del b_rot1_pub_bytes
            gc.collect()
        # X3DH
        try:
            # DH1 = A_id_x_priv × B_rot1_pub
            dh1 = bytearray(a_id_x_priv.exchange(b_rot1_pub))
            # DH2 = A_rot1_priv × B_id_x_pub
            dh2 = bytearray(a_rot1_priv.exchange(b_id_x_pub))
            # DH3 = A_rot1_priv × B_rot1_pub
            dh3 = bytearray(a_rot1_priv.exchange(b_rot1_pub))
            # Concatenar los tres secretos compartidos: DH1 || DH2 || DH3
            shared_secret = bytearray(bytes(dh1) + bytes(dh2) + bytes(dh3))
            log_service.security_event("S.Cipher", f"X3DH-lite completado: DH1={len(dh1)}B, DH2={len(dh2)}B, DH3={len(dh3)}B.")
            salt_separation_domain = bytearray(
                a_rot1_priv.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw
                ) +
                b_rot1_pub.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw
                )
            )
        except Exception as e:
            log_service.exception(f"S.Cipher X3DH comprometido: {str(e)}.")
            raise RuntimeError(f"X3DH comprometido: {str(e)}")
        finally:
            del a_id_x_priv
            del b_id_x_pub
            del a_rot1_priv
            del b_rot1_pub
            secure_zero(dh1)
            secure_zero(dh2)
            secure_zero(dh3)
            del dh1
            del dh2
            del dh3
            gc.collect()        
        # Generar salt desde las claves públicas de rotación para separación de dominios
        try:
            salt = hashes.Hash(hashes.SHA256(), backend=default_backend())
            salt.update(bytes(salt_separation_domain))
            salt_bytes = bytearray(salt.finalize())
            # Derivar clave AES-GCM-256 con HKDF-SHA256
            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=Cipher.AES_KEY_SIZE,
                salt=bytes(salt_bytes),
                info=b'TimeUp-X3DH-AES-Key-v1',
                backend=default_backend()
            )
            key = hkdf.derive(bytes(shared_secret))
            log_service.security_event("S.Cipher", "Clave AES-GCM-256 derivada desde X3DH con HKDF-SHA256.")
            return key
        except Exception as e:
            log_service.exception(f"S.Cipher Derivación de clave X3DH comprometida: {str(e)}.")
            raise RuntimeError(f"Derivación de clave X3DH comprometida: {str(e)}")
        finally:
            secure_zero(salt_separation_domain)
            secure_zero(salt_bytes)
            secure_zero(shared_secret)
            del salt_separation_domain
            del salt_bytes
            del shared_secret
            gc.collect()

    @staticmethod
    def generate_cipher_key_b(
        b_ed25519_priv_pem: str,
        b_rot1_priv_pem: str,
        a_ed25519_pub_pem: str,
        a_rot1_pub_pem: str
    ) -> bytes:
        """
        Genera una clave AES-GCM-256 derivada desde un secreto compartido ECDHE con X25519.

        Args:
            b_ed25519_priv_pem: Clave privada de identidad de B (Ed25519) en formato PEM.
            b_rot1_priv_pem: Clave privada de rotación de B (X25519) en formato PEM.
            a_ed25519_pub_pem: Clave pública de identidad de A (Ed25519) en formato PEM.
            a_rot1_pub_pem: Clave pública de rotación de A (X25519) en formato PEM.

        Returns:
            bytes: Clave AES-GCM-256 de 32 bytes derivada con HKDF-SHA256 desde DH1||DH2||DH3.
            
        Raises:
            VE: Validación.
            RE: Compromiso durante la ejecución.
        """
        from Cryptography.pki import PKI
        
        b_id_x_priv_pem = PKI.transform_signature(b_ed25519_priv_pem, is_private=True)
        a_id_x_pub_pem = PKI.transform_signature(a_ed25519_pub_pem, is_private=False)
        b_id_x_priv_bytes = bytearray(b_id_x_priv_pem.encode('utf-8'))
        a_id_x_pub_bytes = bytearray(a_id_x_pub_pem.encode('utf-8'))
        b_rot1_priv_bytes = bytearray(b_rot1_priv_pem.encode('utf-8'))
        a_rot1_pub_bytes = bytearray(a_rot1_pub_pem.encode('utf-8'))
        try:
            b_id_x_priv = serialization.load_pem_private_key(
                bytes(b_id_x_priv_bytes), password=None, backend=default_backend()
            )
            a_id_x_pub = serialization.load_pem_public_key(
                bytes(a_id_x_pub_bytes), backend=default_backend()
            )
            b_rot1_priv = serialization.load_pem_private_key(
                bytes(b_rot1_priv_bytes), password=None, backend=default_backend()
            )
            a_rot1_pub = serialization.load_pem_public_key(
                bytes(a_rot1_pub_bytes), backend=default_backend()
            )
        except Exception as e:
            log_service.exception(f"S.Cipher Claves X25519 comprometidas: {str(e)}.")
            raise ValueError(f"Claves X25519 comprometidas: {str(e)}")
        finally:
            secure_zero(b_id_x_priv_bytes)
            secure_zero(a_id_x_pub_bytes)
            secure_zero(b_rot1_priv_bytes)
            secure_zero(a_rot1_pub_bytes)
            del b_id_x_priv_bytes
            del a_id_x_pub_bytes
            del b_rot1_priv_bytes
            del a_rot1_pub_bytes
            gc.collect()
        # X3DH
        try:
            # DH1 = B_rot1_priv × A_id_x_pub
            dh1 = bytearray(b_rot1_priv.exchange(a_id_x_pub))
            # DH2 = B_id_x_priv × A_rot1_pub
            dh2 = bytearray(b_id_x_priv.exchange(a_rot1_pub))
            # DH3 = B_rot1_priv × A_rot1_pub
            dh3 = bytearray(b_rot1_priv.exchange(a_rot1_pub))
            # Concatenar los tres secretos compartidos: DH1 || DH2 || DH3
            shared_secret = bytearray(bytes(dh1) + bytes(dh2) + bytes(dh3))
            log_service.security_event("S.Cipher", f"X3DH-lite completado: DH1={len(dh1)}B, DH2={len(dh2)}B, DH3={len(dh3)}B.")
            salt_separation_domain = bytearray(
                a_rot1_pub.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw
                ) +
                b_rot1_priv.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw
                )
            )
        except Exception as e:
            log_service.exception(f"S.Cipher X3DH comprometido: {str(e)}.")
            raise RuntimeError(f"X3DH comprometido: {str(e)}")
        finally:
            del b_id_x_priv
            del a_id_x_pub
            del b_rot1_priv
            del a_rot1_pub
            secure_zero(dh1)
            secure_zero(dh2)
            secure_zero(dh3)
            del dh1
            del dh2
            del dh3
            gc.collect()        
        # Generar salt desde las claves públicas de rotación para separación de dominios
        try:
            salt = hashes.Hash(hashes.SHA256(), backend=default_backend())
            salt.update(bytes(salt_separation_domain))
            salt_bytes = bytearray(salt.finalize())
            # Derivar clave AES-GCM-256 con HKDF-SHA256
            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=Cipher.AES_KEY_SIZE,
                salt=bytes(salt_bytes),
                info=b'TimeUp-X3DH-AES-Key-v1',
                backend=default_backend()
            )
            key = hkdf.derive(bytes(shared_secret))
            log_service.security_event("S.Cipher", "Clave AES-GCM-256 derivada desde X3DH con HKDF-SHA256.")
            return key
        except Exception as e:
            log_service.exception(f"S.Cipher Derivación de clave X3DH comprometida: {str(e)}.")
            raise RuntimeError(f"Derivación de clave X3DH comprometida: {str(e)}")
        finally:
            secure_zero(salt_separation_domain)
            secure_zero(salt_bytes)
            secure_zero(shared_secret)
            del salt_separation_domain
            del salt_bytes
            del shared_secret
            gc.collect()

    @staticmethod
    def hybrid_encrypt(
        plain_text: str,
        sender_ed25519_private_pem: str,
        sender_rot_private_pem: str,
        receiver_ed25519_public_pem: str,
        receiver_rot_public_pem: str
    ) -> dict:
        """
        Cifra un texto mediante cifrado híbrido usando X3DH (AES-GCM-256 + X25519-ECDHE + Ed25519).

        Args:
            plain_text: Texto plano a cifrar.
            sender_ed25519_private_pem: Clave privada Ed25519 del emisor.
            sender_rot_private_pem: Clave privada X25519 de rotación del emisor.
            receiver_ed25519_public_pem: Clave pública Ed25519 del receptor.
            receiver_rot_public_pem: Clave pública X25519 de rotación del receptor.

        Returns:
            dict: Diccionario con 'text_cipher' y 'nonce' en base64.

        Raises:
            RE: Compromiso durante la ejecución.
        """
        aes_key = bytearray(Cipher.generate_cipher_key_a(
            sender_ed25519_private_pem,
            sender_rot_private_pem,
            receiver_ed25519_public_pem,
            receiver_rot_public_pem
        ))
        try:
            with secure_cipher_key(bytes(aes_key)) as safe_key:
                data_encrypted = Cipher.cipher_text(plain_text, safe_key)
                log_service.security_event("S.Cipher", "Texto cifrado con AES-GCM-256 para cifrado híbrido X3DH.")
            return {
                'text_cipher': data_encrypted['text_cipher'],
                'nonce': data_encrypted['nonce']
            }
        except Exception as e:
            log_service.exception(f"S.Cipher Cifrado híbrido X3DH comprometido: {str(e)}.")
            raise RuntimeError(f"Cifrado híbrido X3DH comprometido: {str(e)}")
        finally:
            secure_zero(aes_key)
            del aes_key
            gc.collect()

    @staticmethod
    def hybrid_decrypt(
        data_encrypted: dict,
        receiver_ed25519_private_pem: str,
        receiver_rot_private_pem: str,
        sender_ed25519_public_pem: str,
        sender_rot_public_pem: str
    ) -> str:
        """
        Descifra un texto mediante cifrado híbrido usando X3DH (X25519-ECDHE + Ed25519 + AES-GCM-256).

        Args:
            data_encrypted: Diccionario con 'text_cipher' y 'nonce' en base64.
            receiver_ed25519_private_pem: Clave privada Ed25519 del receptor.
            receiver_rot_private_pem: Clave privada X25519 de rotación del receptor.
            sender_ed25519_public_pem: Clave pública Ed25519 del emisor.
            sender_rot_public_pem: Clave pública X25519 de rotación del emisor.
        Returns:
            str: Texto plano descifrado.

        Raises:
            RE: Compromiso de ejecución.
        """
        aes_key = bytearray(Cipher.generate_cipher_key_b(
            receiver_ed25519_private_pem,
            receiver_rot_private_pem,
            sender_ed25519_public_pem,
            sender_rot_public_pem
        ))
        try:
            with secure_cipher_key(bytes(aes_key)) as safe_key:
                log_service.security_event("S.Cipher", "Clave AES-GCM-256 derivada con X3DH para descifrado híbrido.")

                plain_text = Cipher.decipher_text({
                    'text_cipher': data_encrypted['text_cipher'],
                    'nonce': data_encrypted['nonce']
                }, safe_key)
                log_service.security_event("S.Cipher", "Texto descifrado con AES-GCM-256 para descifrado híbrido X3DH.")
            return plain_text
        except Exception as e:
            log_service.exception(f"S.Cipher Descifrado híbrido X3DH comprometido: {str(e)}.")
            raise RuntimeError(f"Descifrado híbrido X3DH comprometido: {str(e)}")
        finally:
            secure_zero(aes_key)
            del aes_key
            gc.collect()


