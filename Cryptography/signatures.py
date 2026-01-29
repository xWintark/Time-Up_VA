"""
Módulo de firma digital.

Proporciona funciones para manejar la firma digital.
"""

import base64
import gc
from typing import Union

import keyring
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, ec
from cryptography.exceptions import InvalidSignature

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


SERVICE_NAME_SIGNATURE = "Time-Up_Ed25519_Signatures"
SERVICE_NAME_CERTIFICATE = "Time-Up_User_Certificates"


def generate_ed25519_signature_keypair(user_id: int) -> str:
    """
    Genera un par de claves Ed25519 para firmas digitales y establece la clave privada sin cifrar en el módulo de seguridad del sistema operativo (keyring).

    Args:
        user_id: Identificador del usuario.

    Returns:
        str: Clave pública Ed25519 en formato PEM.

    Raises:
        RE: Compromiso durante la ejecución.
    """
    private_key = ed25519.Ed25519PrivateKey.generate()
    log_service.security_event("S.Signature", f"Clave privada Ed25519 generada, user_id={user_id}.")
    pem_private_key_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    pem_private_key_bytes_array = bytearray(pem_private_key_bytes)
    del pem_private_key_bytes
    gc.collect()
    key_id = f"user_{user_id}"
    try:
        keyring.set_password(
            SERVICE_NAME_SIGNATURE,
            key_id,
            base64.b64encode(bytes(pem_private_key_bytes_array)).decode('utf-8')
        )
    except Exception as e:
        secure_zero(pem_private_key_bytes_array)
        del pem_private_key_bytes_array
        gc.collect()
        log_service.exception(f"S.Signature Módulo de seguridad del sistema operativo, comprometido {key_id}: {str(e)}.")
        raise RuntimeError(f"Módulo de seguridad del sistema operativo, comprometido: {str(e)}")
    log_service.security_event("S.Signature", f"Clave privada Ed25519 establecida en el módulo de seguridad del sistema operativo (keyring), user_id={user_id}.")
    secure_zero(pem_private_key_bytes_array)
    del pem_private_key_bytes_array
    public_key = private_key.public_key()
    del private_key
    gc.collect()
    log_service.security_event("S.Signature", f"Clave pública Ed25519 generada, user_id={user_id}.")
    pem_public_key = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    del public_key
    gc.collect()
    return pem_public_key.decode('utf-8')


def delete_ed25519_signature_keypair(user_id: int) -> bool:
    key_id = f"user_{user_id}"
    try:
        keyring.delete_password(SERVICE_NAME_SIGNATURE, key_id)
        log_service.security_event("S.Signature", f"Clave Ed25519 eliminada del módulo de seguridad del sistema operativo (keyring), user_id={user_id}.")
        return True
    except Exception as e:
        log_service.warning(f"S.Signature No se ha podido eliminar la clave {key_id} del keyring: {str(e)}")
        return False


def store_user_certificate(user_id: int, pem_certificate: str) -> bool:
    key_id = f"user_{user_id}"
    try:
        keyring.set_password(SERVICE_NAME_CERTIFICATE, key_id, pem_certificate)
        log_service.info(f"S.Signature Certificado del usuario {user_id} establecido en keyring")
        return True
    except Exception as e:
        log_service.exception(f"S.Signature Compromiso de certificado para user_id={user_id}: {str(e)}")
        return False


def get_user_certificate(user_id: int) -> str:
    key_id = f"user_{user_id}"
    try:
        certificate = keyring.get_password(SERVICE_NAME_CERTIFICATE, key_id)
        if certificate:
            log_service.debug(f"S.Signature Certificado del usuario {user_id} recuperado de keyring")
        else:
            log_service.warning(f"S.Signature No hay certificado para user_id={user_id} en el keyring")
        return certificate
    except Exception as e:
        log_service.exception(f"S.Signature Compromiso de certificado para user_id={user_id}: {str(e)}")
        return None


def delete_user_certificate(user_id: int) -> bool:
    key_id = f"user_{user_id}"
    try:
        keyring.delete_password(SERVICE_NAME_CERTIFICATE, key_id)
        log_service.info(f"S.Signature Certificado de usuario {user_id} eliminado de keyring")
        return True
    except Exception as e:
        log_service.warning(f"S.Signature No se ha podido eliminar el certificado para user_id={user_id}: {str(e)}")
        return False


def sign_text(user_id: int, text: str) -> str:
    """
    Firma un mensaje usando la clave privada Ed25519 del usuario.
    
    Args:
        user_id: Identificador del usuario.
        message: Mensaje a firmar (texto en base64 del mensaje cifrado).
        
    Returns:
        str: Firma digital en formato base64.
        
    Raises:
        RE: Compromiso durante la ejecución.
    """
    key_id = f"user_{user_id}"
    private_key_b64 = keyring.get_password(SERVICE_NAME_SIGNATURE, key_id)
    if not private_key_b64:
        log_service.exception(f"S.Signature No se encontró la clave privada Ed25519 para user_id={user_id}")
        raise ValueError(f"No se encontró la clave privada Ed25519 para user_id={user_id}")
    private_key_bytes = bytearray(base64.b64decode(private_key_b64))
    try:
        private_key = serialization.load_pem_private_key(
            bytes(private_key_bytes),
            password=None,
            backend=default_backend()
        )
        text_bytes = text.encode('utf-8')
        signature = private_key.sign(text_bytes)
        signature_b64 = base64.b64encode(signature).decode('utf-8')
        log_service.security_event("S.Signature", f"Mensaje firmado con Ed25519 para user_id={user_id}")
        return signature_b64
    except Exception as e:
        log_service.exception(f"S.Signature Compromiso de firma de texto para user_id={user_id}: {str(e)}")
        raise RuntimeError(f"Compromiso de firma de texto texto: {str(e)}")
    finally:
        secure_zero(private_key_bytes)
        del private_key_bytes
        if 'private_key' in locals():
            del private_key
        gc.collect()


def verify_signature(text: str, signature_b64: str, public_key_pem: str) -> bool:
    """
    Verifica la firma digital de un mensaje usando la clave pública Ed25519.
    """
    try:
        public_key = serialization.load_pem_public_key(
            public_key_pem.encode('utf-8'),
            backend=default_backend()
        )
        if not isinstance(public_key, ed25519.Ed25519PublicKey):
            log_service.exception("S.Signature La clave proporcionada no es una clave pública Ed25519")
            return False
        text_bytes = text.encode('utf-8')
        signature = base64.b64decode(signature_b64)
        public_key.verify(signature, text_bytes)
        log_service.security_event("S.Signature", "Firma digital verificada")
        return True
    except InvalidSignature:
        log_service.warning("S.Signature Firma digital inválida")
        return False
    except Exception as e:
        log_service.exception(f"S.Signature Compromiso de verificación de firma: {str(e)}")
        return False


def verify_certificate(certificate_pem: str, server_certificate_pem: str) -> tuple[bool, str]:
    """
    Verifica que un certificado de usuario ha sido firmado por el certificado raíz del servidor.
    
    Args:
        certificate_pem: Certificado del usuario en formato PEM.
        server_certificate_pem: Certificado raíz del servidor en formato PEM.
        
    Returns:
        tuple[bool, str]: (True si válido, clave pública Ed25519 en formato PEM) o (False, mensaje de error).
    """
    try:
        user_certification = x509.load_pem_x509_certificate(
            certificate_pem.encode('utf-8'),
            backend=default_backend()
        )
        server_certification = x509.load_pem_x509_certificate(
            server_certificate_pem.encode('utf-8'),
            backend=default_backend()
        )
        server_public_key = server_certification.public_key()
        try:
            server_public_key.verify(
                user_certification.signature,
                user_certification.tbs_certificate_bytes,
                ec.ECDSA(hashes.SHA256())
            )
        except InvalidSignature:
            log_service.warning("S.Signature Certificado de usuario no firmado por el servidor")
            return False, "Certificado no firmado por el servidor"
        user_public_key = user_certification.public_key()
        if not isinstance(user_public_key, ed25519.Ed25519PublicKey):
            log_service.exception("S.Signature El certificado no contiene una clave")
            return False, "Certificado no contiene una clave"
        user_public_key_pem = user_public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')
        log_service.security_event("S.Signature", "Certificado de usuario verificado")
        return True, user_public_key_pem
    except Exception as e:
        log_service.exception(f"S.Signature Compromiso de verificación de certificado: {str(e)}")
        return False, f"Compromiso de verificación de certificado: {str(e)}"


