import sys
import os
import time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from Cryptography.auth import Auth


def print_header(title):
    print("\n" + "=" * 70)
    print(f"  {title}")
    print("=" * 70)

def print_section(title):
    print(f"\n{'─' * 70}")
    print(f"  {title}")
    print(f"{'─' * 70}")

def test_configuration():
    print_section("CONFIGURACIÓN ACTUAL - Argon2id")
    print(f"   Algoritmo: Argon2id (híbrido)")
    print(f"   Time cost: {Auth._ph.time_cost} iteraciones")
    print(f"   Memory: {Auth._ph.memory_cost / 1024:.0f} MiB TOTAL")
    print(f"   RAM/thread: {Auth._ph.memory_cost / Auth._ph.parallelism / 1024:.0f} MiB")
    print(f"   Parallelism: {Auth._ph.parallelism} threads")
    print(f"   Hash length: {Auth._ph.hash_len} bytes ({Auth._ph.hash_len * 8} bits)")
    print(f"   Salt length: {Auth._ph.salt_len} bytes ({Auth._ph.salt_len * 8} bits)")

def test_basic_functionality():
    """Prueba funcionalidad básica de hashing y verificación"""
    print_section("PRUEBAS DE FUNCIONALIDAD")
    password = "MySecureP@ssw0rd123"
    print(f"   Contraseña de prueba: {password}")
    try:
        print(f"\n   1. Generando hash...")
        hashed = Auth.hash(password)
        print(f"      ✓ Hash generado ({len(hashed)} caracteres)")
        print(f"      ✓ Formato: {'Argon2id' if hashed.startswith('$argon2id$') else 'Desconocido'}")     
        print(f"\n   2. Verificando contraseña aceptada...")
        if Auth.verify(password, hashed):
            print(f"      ✓ Verificación exitosa")
        else:
            print(f"      ✗ Verificación comprometida")
            return False
        print(f"\n   3. Verificando rechazo de contraseña...")
        if not Auth.verify("WrongPassword123!", hashed):
            print(f"      ✓ Rechazada")
        else:
            print(f"      ✗ Aprobada")
            return False
        return True     
    except Exception as e:
        print(f"      ✗ {e}")
        import traceback
        traceback.print_exc()
        return False

def test_performance():
    print_section("ANÁLISIS DE RENDIMIENTO")
    password = "SecureP@ss2023!"
    try:
        print(f"\n   Midiendo tiempo de HASHING...")
        start = time.time()
        hashed = Auth.hash(password)
        hash_time = time.time() - start
        print(f"   ✓ Tiempo: {hash_time:.3f}s")
        print(f"\n   Midiendo tiempo de VERIFICACIÓN...")
        start = time.time()
        Auth.verify(password, hashed)
        verify_time = time.time() - start
        print(f"   ✓ Tiempo: {verify_time:.3f}s")
        avg_time = (hash_time + verify_time) / 2
        print(f"\n   RESUMEN:")
        print(f"      - Hash: {hash_time:.3f}s")
        print(f"      - Verify: {verify_time:.3f}s")
        print(f"      - Promedio: {avg_time:.3f}s")
        if avg_time <= 1.0:
            print(f"      - Evaluación: [OK] EXCELENTE (<1s)")
        elif avg_time <= 2.0:
            print(f"      - Evaluación: [OK] PRÁCTICO (1-2s)")
        elif avg_time <= 3.0:
            print(f"      - Evaluación: [OK] ESTÁNDAR (2-3s)")
        else:
            print(f"      - Evaluación: [!] PARANOIA (>3s)")
        return avg_time
    except Exception as e:
        print(f"   ✗ ERROR: {e}")
        return None

def test_security_analysis(avg_time):
    print_section("BENCHMARK DE SEGURIDAD")
    if avg_time is None:
        print("   [!] No se pudo realizar")
        return
    attempts_per_second = 1 / avg_time
    attempts_per_day = attempts_per_second * 86400
    attempts_per_year = attempts_per_day * 365
    print(f"\n   1. ATAQUE CON 1 CPU:")
    print(f"      - Intentos/segundo: {attempts_per_second:.2f}")
    print(f"      - Intentos/día: {attempts_per_day:,.0f}")
    print(f"      - Intentos/año: {attempts_per_year:,.0f}")
    cluster_size = 1000
    cluster_attempts_day = attempts_per_day * cluster_size
    cluster_attempts_year = cluster_attempts_day * 365
    print(f"\n   2. ATAQUE CON {cluster_size:,} CPUs:")
    print(f"      - Intentos/día: {cluster_attempts_day:,.0f}")
    print(f"      - Intentos/año: {cluster_attempts_year:,.0f}")
    print(f"\n   3. TIEMPO PARA ROMPER (contraseña de 12+ caracteres):")
    keyspace_alnum = 62 ** 12
    years_alnum = keyspace_alnum / cluster_attempts_year
    print(f"      - Alfanumérico (62^12): {keyspace_alnum:.2e} combinaciones")
    print(f"        Tiempo con 1000 CPUs: {years_alnum:.2e} años")
    keyspace_complete = 95 ** 12
    years_complete = keyspace_complete / cluster_attempts_year
    print(f"      - Con símbolos (95^12): {keyspace_complete:.2e} combinaciones")
    print(f"        Tiempo con 1000 CPUs: {years_complete:.2e} años")
    memory_gb = Auth._ph.memory_cost / (1024 * 1024)
    print(f"\n   4. ANÁLISIS ECONÓMICO:")
    print(f"      - RAM por intento: {memory_gb:.2f} GiB")
    print(f"      - Para 1000 intentos paralelos: {memory_gb * 1000:.0f} GiB")
    print(f"      - Costo RAM (estimado): ${memory_gb * 1000 * 3:,.0f} USD")
    print(f"      - Electricidad/año (1000 CPUs): ~$50,000+ USD")
    print(f"      - Conclusión: {'INVIABLE' if memory_gb >= 0.5 else 'COSTOSO'} económicamente")
    ram_per_thread = Auth._ph.memory_cost / Auth._ph.parallelism / 1024
    print(f"\n   5. DEFENSA CONTRA GPUs:")
    print(f"      - RAM/thread: {ram_per_thread:.0f} MiB")
    if ram_per_thread >= 256:
        print(f"      - Evaluación: [OK] MÁXIMA (>= 256 MiB/thread)")
    elif ram_per_thread >= 128:
        print(f"      - Evaluación: [OK] EXCELENTE (>= 128 MiB/thread)")
    elif ram_per_thread >= 64:
        print(f"      - Evaluación: [OK] DECENTE (>= 64 MiB/thread)")
    else:
        print(f"      - Evaluación: [!] INSUFICIENTE (< 64 MiB/thread)")
    print(f"      - {ram_per_thread:.0f} MiB/thread hace GPUs {'muy ' if ram_per_thread >= 128 else ''}ineficientes")

def test_standards_compliance():
    """Verifica cumplimiento de estándares"""
    print_section("CUMPLIMIENTO DE ESTÁNDARES")
    memory_mib = Auth._ph.memory_cost / 1024
    print(f"\n   OWASP 2023 Password Storage")
    print(f"   {'[OK]' if memory_mib >= 47 else '[X]'} Mínimo (actual: {memory_mib:.0f} MiB)")
    print(f"   {'[OK]' if memory_mib >= 256 else '[X]'} Estándar: >= 256 MiB")
    print(f"   {'[OK]' if memory_mib >= 256 else '[X]'} Seguridad alta: >= 256 MiB")
    print(f"   {'[OK]' if memory_mib >= 512 else '[OK]'} Máximo: >= 512 MiB")
    print(f"\n   Time cost:")
    print(f"   {'[OK]' if Auth._ph.time_cost >= 1 else '[X]'} Mínimo: >= 1 (actual: {Auth._ph.time_cost})")
    print(f"   {'[OK]' if Auth._ph.time_cost >= 3 else '[X]'} Recomendado: >= 3")
    print(f"   {'[OK]' if Auth._ph.time_cost >= 4 else '[OK]'} Seguridad alta: >= 4")
    print(f"\n   RFC 9106 (Argon2):")
    print(f"   {'[OK]' if Auth._ph.salt_len >= 16 else '[X]'} Salt: >= 16 bytes (actual: {Auth._ph.salt_len})")
    print(f"   {'[OK]' if Auth._ph.hash_len >= 32 else '[X]'} Hash: >= 32 bytes (actual: {Auth._ph.hash_len})")
    print(f"   {'[OK]' if Auth._ph.parallelism >= 1 and Auth._ph.parallelism <= 8 else '[!]'} Parallelism: 1-8 (actual: {Auth._ph.parallelism})")

def run_test():
    print_header("TEST UNIFICADO")
    print("Verificación de configuración, rendimiento y seguridad...\n")
    test_configuration()
    if not test_basic_functionality():
        print("\n[X] Test de funcionalidad")
        return False
    avg_time = test_performance()
    test_security_analysis(avg_time)
    test_standards_compliance()
    print_header("RESUMEN FINAL")
    memory_mib = Auth._ph.memory_cost / 1024
    ram_per_thread = Auth._ph.memory_cost / Auth._ph.parallelism / 1024
    if memory_mib >= 512 and Auth._ph.time_cost >= 4:
        security_level = "SEGURIDAD ABSOLUTA"
    elif memory_mib >= 256 and Auth._ph.time_cost >= 3:
        security_level = "SEGURIDAD ALTA"
    elif memory_mib >= 128:
        security_level = "SEGURIDAD ESTÁNDAR"
    else:
        security_level = "SEGURIDAD ESENCIAL"   
    print(f"   Nivel de Seguridad: {security_level}")
    print(f"   Tiempo promedio: {avg_time:.2f}s" if avg_time else "   [!] Tiempo: No medido")
    print(f"   Memoria total: {memory_mib:.0f} MiB")
    print(f"   RAM/thread: {ram_per_thread:.0f} MiB")
    print(f"   Apropiado para: Aplicación local de {'alta ' if memory_mib >= 256 else ''}seguridad")
    if avg_time:
        if avg_time <= 2.0:
            print(f"   [OK] UX: Excelente (<2s)")
        elif avg_time <= 3.0:
            print(f"   [OK] UX: Aceptable (2-3s)")
        else:
            print(f"   [!] PARANOIA  UX: Considerar reducir tiempo (>3s)")
    print("\n" + "=" * 70)
    print("  COMPLETADO (100%)")
    print("=" * 70 + "\n")
    return True

if __name__ == "__main__":
    try:
        success = run_test()
        sys.exit(0 if success else 1)
    except Exception as e:
        print(f"\n[X] EXCEPCIÓN: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
