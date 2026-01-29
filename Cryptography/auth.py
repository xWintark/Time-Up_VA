"""
Módulo de autenticación.

Proporciona funciones de gestión de autenticación.
"""

import math
import re
import time
import gc
import os
from contextlib import contextmanager
from typing import Generator, Union

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError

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
def secure_secret(secret: str) -> Generator[str, None, None]:
    """
    Context manager para contraseñas.

    Args:
        secret: Contraseña en texto plano.

    Yields:
        str: Contraseña en texto plano.
    """
    secret_bytes = bytearray(secret.encode('utf-8'))
    try:
        yield bytes(secret_bytes).decode('utf-8')
    finally:
        secure_zero(secret_bytes)
        del secret_bytes
        gc.collect()

class Auth:
    """
    Clase para autenticación y gestión de contraseñas.

    Implementa hash y verificación de contraseñas con Argon2.
    Implementa validación de contraseñas con wordlist, entropía y variedad de caracteres.
    Implementa medidas de seguridad contra ataques de fuerza bruta.
    """

    _ph = PasswordHasher(
        time_cost=5,
        memory_cost=524288,
        parallelism=2,
        hash_len=32,
        salt_len=16
    )
    _external_wordlist = None
    _wordlist_loaded = False
    _actual_tries = 0
    _blocked_until = 0
    BLOCK_DURATION = 30
    
    @staticmethod
    def hash(password: str) -> str:
        """
        Hashea una contraseña en texto plano mediante Argon2.

        Args:
            string: Contraseña en texto plano.

        Returns:
            str: Contraseña hasheada.
        """
        with secure_secret(password) as pwd:
            if Auth.check_strength(pwd):
                try:
                    hashed = Auth._ph.hash(pwd)
                    del pwd
                    gc.collect()
                    log_service.security_event("S.Auth", "Contraseña hasheada con Argon2id.")
                    return hashed
                except Exception as e:
                    log_service.exception(f"S.Auth Compromiso en hash de contraseña: {str(e)}")
                    raise e
    
    @staticmethod
    def check_strength(password: str) -> bool:
        """
        Comprueba si una contraseña en texto plano es segura.

        Args:
            string: Contraseña en texto plano.

        Returns:
            bool: Comprobación.

        Raises:
            VE: Validación
        """
        with secure_secret(password) as pwd:
            if len(pwd) < 12:
                log_service.warning("S.Auth Longitud de contraseña insuficiente.")
                raise ValueError("12 caracteres como mínimo")
            elif Auth._is_common_password(pwd):
                log_service.warning("S.Auth Contraseña detectada en wordlist.")
                raise ValueError("La contraseña no es segura\n(Wordlist)")
            elif Auth._calculate_entropy(pwd) < 30:
                log_service.warning("S.Auth Entropía insuficiente.")
                raise ValueError("La contraseña no es segura\n(No cumple los requisitos de entropía)")
            elif not Auth._check_character_variety(pwd):
                log_service.warning("S.Auth Variedad de caracteres insuficiente.")
                raise ValueError("La contraseña no es segura\n(Variedad de caracteres)")
            return True
    
    @staticmethod
    def _is_blocked() -> bool:
        """
        Comprueba si el inicio de sesión está bloqueado.

        Returns:
            bool: Comprobación.
        """
        return time.time() < Auth._blocked_until
    
    @staticmethod
    def _check_block():
        """
        Comprueba si se debe bloquear el inicio de sesión.
        """
        if Auth._actual_tries >= 5:
            Auth._blocked_until = time.time() + Auth.BLOCK_DURATION
            Auth._actual_tries = 0
    
    @staticmethod
    def _is_common_password(password: str) -> bool:
        """
        Comprueba si una contraseña en texto plano está incluida en un wordlist.

        Args:
            string: Contraseña en texto plano.

        Returns:
            bool: Comprobación.
        """
        with secure_secret(password) as pwd:
            pwd_lower = pwd.lower()
            Auth._load_external_wordlist()
            if Auth._external_wordlist and pwd_lower in Auth._external_wordlist:
                return True
            if Auth._check_common_variations(pwd):
                return True
            return False
    
    @staticmethod
    def _check_common_variations(password: str) -> bool:
        """
        Comprueba si una contraseña en texto plano es está derivada de una contraseña en un wordlist.

        Args:
            string: Contraseña en texto plano.

        Returns:
            bool: Comprobación.

        Raises:
            VE: Validación
        """
        base = re.sub(r'\d+$', '', password).lower()
        if len(base) >= 4:
            if Auth._external_wordlist and base in Auth._external_wordlist:
                return True
        base = re.sub(r'[\d!@#$%^&*()_+=\-\[\]{}|;:,.<>?]+$', '', password).lower()
        if len(base) >= 4:
            if Auth._external_wordlist and base in Auth._external_wordlist:
                return True
        base = re.sub(r'^[\d!@#$%^&*()_+=\-\[\]{}|;:,.<>?]+|[\d!@#$%^&*()_+=\-\[\]{}|;:,.<>?]+$', '', password).lower()
        if len(base) >= 4:
            if Auth._external_wordlist and base in Auth._external_wordlist:
                return True
        return False
    
    @staticmethod
    def _load_external_wordlist():
        """
        Carga una wordlist.
        """
        if Auth._wordlist_loaded:
            return None
        p_paths = [
            'rockyou.txt', # Implementación actual (Versión reducida)
            'wordlist.txt',
            'common_passwords.txt',
            os.path.join('Cryptography', 'rockyou.txt'),
            os.path.join('..', 'rockyou.txt')
        ]
        for path in p_paths:
            try:
                if os.path.exists(path):
                    Auth._external_wordlist = set()
                    with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                        for i, line in enumerate(f):
                            if i >= 10000: # Implementación actual (Límite de memoria)
                                break
                            Auth._external_wordlist.add(line.strip().lower())
                    break
            except Exception as e:
                continue 
        Auth._wordlist_loaded = True
        log_service.info("Carga de wordlist completa.")
    
    @staticmethod
    def _calculate_entropy(password: str) -> float:
        """
        Calcula la entropía de una contraseña en texto plano.

        Args:
            string: Contraseña en texto plano.

        Returns:
            float: entropy * length
        """
        if not password:
            return 0
        freq = {}
        for char in password:
            freq[char] = freq.get(char, 0) + 1
        length = len(password)
        entropy = 0
        for count in freq.values():
            probability = count / length
            entropy -= probability * math.log2(probability)
        return entropy * length  # Entropía considerando la longitud
    
    @staticmethod
    def _check_character_variety(password: str) -> bool:
        """
        Comprueba si una contraseña en texto plano cumple con el requisito de variedad de caracteres.

        Args:
            string: Contraseña en texto plano.

        Returns:
            bool: Comprobación.
        """
        has_low = bool(re.search(r'[a-z]', password))
        has_up = bool(re.search(r'[A-Z]', password))
        has_digit = bool(re.search(r'\d', password))
        has_special = bool(re.search(r'[!@#$%^&*(),.?":{}|<>]', password))
        variety_count = sum([has_low, has_up, has_digit, has_special])
        return variety_count >= 3  # Implementación actual

    @staticmethod
    def verify(password: str, hashed: str) -> bool:
        """
        Verifica una contraseña hasheada en Argon2.

        Args:
            string: Contraseña en texto plano.
            string: Contraseña hasheada.

        Returns:
            bool: Comprobación.
        """
        if Auth._is_blocked():
            remaining_time = int(Auth._blocked_until - time.time())
            raise ValueError(f"Bloqueado durante {remaining_time}s")
        with secure_secret(password) as pwd:
            try:
                Auth._ph.verify(hashed, pwd)
                del pwd
                gc.collect()
                Auth._actual_tries = 0
                log_service.security_event("S.Auth", "Verificación de contraseña completada.")
                return True
            except (VerifyMismatchError, VerificationError, InvalidHashError):
                Auth._actual_tries += 1
                Auth._check_block()
                return False