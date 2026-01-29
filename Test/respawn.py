"""
Elimina todas las credenciales situadas en el módulo de seguridad del sistema operativo.
Script de desinstalación/reinstalado (Pendiente).
"""

import keyring


def clear_keyring():
    """
    Elimina todas las credenciales
    """
    services = {
        "Time-Up_X25519_Keys": "Claves X25519 para PKI",
        "Time-Up_Ed25519_Signatures": "Claves Ed25519 para firmas",
        "Time-Up_User_Certificates": "Certificados de usuario"
    }
    
    total_deleted = 0
    
    for service_name, description in services.items():
        print(f"\nServicio: {service_name}")
        deleted_in_service = 0
        if service_name == "Time-Up_X25519_Keys":
            print("  Buscando claves X25519")
            for contact_id in range(1, 101):
                for key_index in range(100):
                    key_id = f"{contact_id}_{key_index}"
                    credential = keyring.get_password(service_name, key_id)
                    if credential:
                        keyring.delete_password(service_name, key_id)
                        print(f"    Eliminada: {key_id}")
                        deleted_in_service += 1
        elif service_name == "Time-Up_Ed25519_Signatures":
            print("  Buscando claves Ed25519")
            for user_id in range(1, 101):
                key_id = f"user_{user_id}"
                credential = keyring.get_password(service_name, key_id)
                if credential:
                    keyring.delete_password(service_name, key_id)
                    print(f"    Eliminada: {key_id}")
                    deleted_in_service += 1
        elif service_name == "Time-Up_User_Certificates":
            print("  Buscando certificados")
            for user_id in range(1, 101):
                key_id = f"user_{user_id}"
                credential = keyring.get_password(service_name, key_id)
                if credential:
                    keyring.delete_password(service_name, key_id)
                    print(f"    Eliminada: {key_id}")
                    deleted_in_service += 1
        if deleted_in_service > 0:
            print(f"{deleted_in_service} credenciales eliminadas de este servicio")
            total_deleted += deleted_in_service
        else:
            print(f"No hay credenciales en este servicio")
    print()
    if total_deleted == 0:
        print("Sin credenciales")
    else:
        print(f"Total eliminado: {total_deleted} credenciales")

if __name__ == "__main__":
    print("  Eliminación de credenciales - Time-Up")
    clear_keyring()
    print("\nProceso completado")
