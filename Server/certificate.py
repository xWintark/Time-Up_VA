"""
Módulo para generar y gestionar el certificado raíz en el servidor.
Utiliza criptografía de curva elíptica con la curva P-256 (SECP256R1).
"""

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.backends import default_backend
import datetime
import os
import gc
import base64
from typing import Union
import sys

if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from Server.logs import log_server
else:
    from Server.logs import log_server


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


class ServerCertificate:
    """Clase para gestionar el certificado raíz del servidor"""
    
    CERT_DIR = os.path.join(os.path.dirname(__file__), "certificate")
    PRIVATE_KEY_FILE = os.path.join(CERT_DIR, "server_rt_key.pem")
    CERTIFICATE_FILE = os.path.join(CERT_DIR, "server_rt_certificate.pem")
    
    def __init__(self):
        os.makedirs(self.CERT_DIR, exist_ok=True)
        log_server.debug("S.Certificate Inicializado ServerCertificate")
    def generate_rt_certificate(self, 
                                   common_name="Time-Up RT CA",
                                   organization="Time-Up",
                                   country="ES",
                                   validity_days=3650):
        """
        Genera un certificado raíz autofirmado.
        """
        log_server.info(f"S.Certificate Generando certificado raíz: CN={common_name}, O={organization}")
        private_key = ec.generate_private_key(ec.SECP256R1(), default_backend())
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, country),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ])
        certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.now(datetime.UTC))
            .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=validity_days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_cert_sign=True,
                    crl_sign=True,
                    key_encipherment=False,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(private_key.public_key()),
                critical=False,
            )
            .sign(private_key, hashes.SHA256(), default_backend())
        )
        log_server.info(f"S.Certificate Certificado raíz generado exitosamente. Serial: {certificate.serial_number}")
        return private_key, certificate
    
    def save_certificate(self, private_key, certificate):
        log_server.info("S.Certificate Guardando certificado raíz y clave privada en base64")
        pem_private_key_bytes = None
        pem_cert_bytes = None
        try:
            pem_private_key_bytes = bytearray(
                private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption()
                )
            )
            base64_private_key = base64.b64encode(bytes(pem_private_key_bytes)).decode('utf-8')
            with open(self.PRIVATE_KEY_FILE, "w") as f:
                f.write(base64_private_key)
                os.chmod(self.PRIVATE_KEY_FILE, 0o600)
            pem_cert_bytes = bytearray(certificate.public_bytes(serialization.Encoding.PEM))
            base64_cert = base64.b64encode(bytes(pem_cert_bytes)).decode('utf-8')
            with open(self.CERTIFICATE_FILE, "w") as f:
                f.write(base64_cert)
                os.chmod(self.CERTIFICATE_FILE, 0o644)
            log_server.info(f"S.Certificate Certificado guardado en base64 en {self.CERT_DIR}")
        except Exception as e:
            log_server.exception(f"S.Certificate Error al guardar certificado: {str(e)}")
            raise
        finally:
            if pem_private_key_bytes is not None:
                secure_zero(pem_private_key_bytes)
                del pem_private_key_bytes
            if pem_cert_bytes is not None:
                secure_zero(pem_cert_bytes)
                del pem_cert_bytes
            gc.collect()
    def load_certificate(self):
        if not os.path.exists(self.PRIVATE_KEY_FILE) or not os.path.exists(self.CERTIFICATE_FILE):
            log_server.warning("S.Certificate No se encontró certificado raíz existente")
            return None, None
        pem_key_data = None
        pem_certification_data = None
        try:
            with open(self.PRIVATE_KEY_FILE, "r") as f:
                base64_private_key = f.read()
            pem_key_data = bytearray(base64.b64decode(base64_private_key))
            private_key = serialization.load_pem_private_key(
                bytes(pem_key_data),
                password=None,
                backend=default_backend()
            )
            with open(self.CERTIFICATE_FILE, "r") as f:
                base64_cert = f.read()
            pem_certification_data = bytearray(base64.b64decode(base64_cert))
            certificate = x509.load_pem_x509_certificate(
                bytes(pem_certification_data),
                default_backend()
            )
            log_server.info(f"S.Certificate Certificado raíz cargado desde base64. Serial: {certificate.serial_number}")
            return private_key, certificate
        except Exception as e:
            log_server.exception(f"S.Certificate Error al cargar certificado: {str(e)}")
            return None, None
        finally:
            if pem_key_data is not None:
                secure_zero(pem_key_data)
                del pem_key_data
            if pem_certification_data is not None:
                secure_zero(pem_certification_data)
                del pem_certification_data
            gc.collect()
    
    def show_certificate_information(self, certificate):
        print("\n" + "="*20)
        print("INFORMACIÓN - CERTIFICADO RAÍZ")
        print("="*20)
        print(f"Sujeto: {certificate.subject.rfc4514_string()}")
        print(f"Emisor: {certificate.issuer.rfc4514_string()}")
        print(f"Número de serie: {certificate.serial_number}")
        print(f"Válido desde: {certificate.not_valid_before}")
        print(f"Válido hasta: {certificate.not_valid_after}")
        print(f"Algoritmo de firma: {certificate.signature_algorithm_oid._name}")
        print(f"Clave pública: ECC P-256 (SECP256R1)")
        print("="*60 + "\n")
    
    def certificate_signature(self, user_id: int, ed25519_public_key: str) -> str:
        """
        Genera un certificado de usuario firmado por la CA raíz del servidor.
        
        Args:
            user_id: Identificador único del usuario
            ed25519_public_key: Clave pública Ed25519 del usuario en formato PEM
            
        Returns:
            str: Certificado X.509 del usuario en formato PEM
            
        Raises:
            RE: Compromiso durante la ejecución.
        """
        log_server.info(f"S.Certificate Generando certificado de usuario para user_id={user_id}")
        ca_private_key, ca_certificate = self.load_certificate()
        if ca_private_key is None or ca_certificate is None:
            log_server.exception(f"S.Certificate No existe certificado raíz para firmar certificado de user_id={user_id}")
            raise RuntimeError("No existe certificado raíz. Debe generarlo primero.")
        pem_public_key_bytes = None
        try:
            pem_public_key_bytes = bytearray(ed25519_public_key.encode('utf-8'))
            user_public_key = serialization.load_pem_public_key(
                bytes(pem_public_key_bytes),
                backend=default_backend()
            )
        except Exception as e:
            log_server.exception(f"S.Certificate Compromiso de deserialización de clave Ed25519 para user_id={user_id}: {str(e)}")
            raise RuntimeError(f"Compromiso de deserialización de la clave pública Ed25519: {str(e)}")
        finally:
            if pem_public_key_bytes is not None:
                secure_zero(pem_public_key_bytes)
                del pem_public_key_bytes
            gc.collect()
        subject = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "ES"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Time-Up"),
            x509.NameAttribute(NameOID.COMMON_NAME, f"Time-Up User {user_id}"),
            x509.NameAttribute(NameOID.USER_ID, str(user_id)),
        ])
        user_certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_certificate.subject)
            .public_key(user_public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.datetime.now(datetime.UTC))
            .not_valid_after(datetime.datetime.now(datetime.UTC) + datetime.timedelta(days=365))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_cert_sign=False,
                    crl_sign=False,
                    key_encipherment=False,
                    content_commitment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(user_public_key),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_private_key.public_key()),
                critical=False,
            )
            .sign(ca_private_key, hashes.SHA256(), default_backend())
        )
        del ca_private_key
        gc.collect()
        pem_certificate = user_certificate.public_bytes(serialization.Encoding.PEM)
        log_server.info(f"S.Certificate Certificado de usuario generado exitosamente para user_id={user_id}. Serial: {user_certificate.serial_number}")
        return pem_certificate.decode('utf-8')

    def get_server_certificate_pem(self) -> str:
        """
        Obtiene el certificado raíz público del servidor en formato PEM.
        
        Returns:
            str: Certificado raíz del servidor en formato PEM.
            
        Raises:
            RE: Compromiso durante la ejecución.
        """
        if not os.path.exists(self.CERTIFICATE_FILE):
            log_server.exception("S.Certificate No se encontró el certificado raíz del servidor")
            raise RuntimeError("No se encontró el certificado raíz del servidor")
        try:
            with open(self.CERTIFICATE_FILE, "r") as f:
                base64_cert = f.read()
            pem_cert = base64.b64decode(base64_cert)
            log_server.info("S.Certificate Certificado raíz del servidor obtenido")
            return pem_cert.decode('utf-8')
        except Exception as e:
            log_server.exception(f"S.Certificate Compromiso de obtención del certificado del servidor: {str(e)}")
            raise RuntimeError(f"Compromiso de obtención certificado del servidor: {str(e)}")


def terminal():
    """
    Función principal para generar el certificado raíz del servidor (Uso en terminal).
    """
    log_server.info("S.Certificate Iniciando generación de certificado raíz desde terminal")
    certificate_manager = ServerCertificate()
    existing_key, existing_certification = certificate_manager.load_certificate()
    if existing_certification is not None:
        print("Ya existe un certificado raíz.")
        certificate_manager.show_certificate_information(existing_certification)
        respuesta = input("¿Regenerar el certificado? (Yes/No): ").strip().lower()
        if respuesta != 'yes':
            log_server.info("S.Certificate Regeneración de certificado raíz cancelada por el usuario")
            print("Operación cancelada.")
            return
    private_key, certificate = certificate_manager.generate_rt_certificate(
        common_name="Time-Up RT CA",
        organization="Time-Up",
        country="ES",
        validity_days=3650
    )
    certificate_manager.save_certificate(private_key, certificate)
    del private_key
    gc.collect()
    certificate_manager.show_certificate_information(certificate)
    log_server.info(f"S.Certificate Certificado raíz generado y guardado en {certificate_manager.CERT_DIR}")
    print("El certificado raíz ha sido generado.")
    print(f"Ubicación: {certificate_manager.CERT_DIR}")

if __name__ == "__main__":
    terminal()
