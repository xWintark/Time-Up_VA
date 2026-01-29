# Time-Up | Chat Temporal Seguro

Aplicación de chat efímero con criptografía avanzada, diseñada para conversaciones espontáneas y discusiones.

Consulte PR.pdf para documentarse sobre el protocolo X3DH-A ECDHE de criptosistema asimétrico y demás condiciones implementadas, visibles con la ejecución directa en la versión académica.

## Tecnologías

- **Python 3.12+**
- **Criptografía**: `cryptography` | `argon2id` | `keyring` | `PyNaCl`
- **Base de datos**: SQLite3 (Versión académica)
- **Interfaz**: Tkinter (Escritorio)
- **Servidor**: Simulado en local

## Requisitos /Sistema

- **Python**: 3.8 o superior, 3.12+ ...
- **Sistema Operativo**: Windows 10/11, Linux (con keyring), macOS 10.15+
- **Disco**: 100 MB disponibles
- **RAM**: 512 MB mínimo (recomendado 2 GB)
- **Requisitos Adicionales**:
  - Sistema de keyring por SO funcional (Windows Credential Manager, GNOME Keyring, macOS Keychain)
  - Permisos de escritura en directorio de usuario

## Instalación

### 1. Clonar el repositorio

```bash
git clone <repository-url>
cd Time-Up
```

### 2. Crear entorno virtual

```bash
# Windows
python -m venv venv
venv\Scripts\activate

# Linux/macOS
python3 -m venv venv
source venv/bin/activate
```

### 3. Instalar dependencias

(Solo requirements.txt)

### Verificar wordlist

Asegurarse de que el archivo `rockyou.txt` está presente en la raíz del proyecto para la validación de contraseñas.

### Generar certificado de servidor (Raíz) simulado

Ejecutar el script de generación de certificado raíz simulado (incluido en el proyecto).

### 4. Ejecutar la aplicación

py/py3/python...

```bash
python main.py
```

## Estructura

```text
Time-Up/
├── main.py                 # Punto de entrada principal
├── requirements.txt        # Dependencias
├── README.md               # Documentación
├── rockyou.txt             # Wordlist para validación de contraseñas
│
├── Cryptography/           # Módulos criptográficos
│   ├── __init__.py
│   ├── auth.py             # Autenticación (Argon2id, validación)
│   ├── cipher.py           # Cifrado autenticado (AES-256-GCM, ECDHE)
│   ├── pki.py              # PKI (X3DH-A ECDHE, gestión de claves)
│   └── signatures.py       # Firmas digitales /Certificados
│
├── Server/                 # Infraestructura del servidor
│   ├── __init__.py
│   ├── certificate.py      # Gestión de certificados en el servidor (Versión académica)
│   └── logs.py             # Documentación automática
│
├── Services/               # Lógica de negocio
│   ├── __init__.py
│   ├── user.py             # Gestión de usuarios y mensajería
│   ├── request.py          # Capa de simulación cliente-servidor
│   └── logs.py             # Documentación automática
│
├── SQL/                    # Base de datos (Servidor) SQLite (Versión académica)
│   ├── __init__.py
│   ├── db.py               # Operaciones de base de datos
│   └── clean.py            # Limpieza y continuidad (Versión académica)
│
├── UI/                     # Interfaz gráfica
│   ├── __init__.py
│   ├── login.py            # Inicio de sesión y registro
│   ├── contacts.py         # Gestión de contactos y solicitudes
│   └── chat.py             # Ventana de conversación
│
└── Test/                   # Suite de pruebas
    ├── __init__.py
    ├── auth.py             # Tests de autenticación
    ├── desktop.py          # Tests de interfaz
    ├── respawn.py          # Tests de resiliencia
    ├── auto_login_a1.py    # Tests automatizados
    └── auto_login_a2.py    # Tests automatizados
```

## Uso

### Registro (Scripts previos)

1. Ejecutar la aplicación
2. Hacer clic en "Crear cuenta"
3. Ingresar nombre de usuario y contraseña (Criterios)
4. El sistema generará automáticamente:
   - Par de claves (Firma digital)
   - Código único de búsqueda de 8 dígitos
   - Certificado de usuario

### Inicio de sesión

1. Ingresar credenciales
2. El sistema verifica mediante Argon2id
3. Se abre la ventana de contactos
4. Inicio de documentación /automática

### Agregar

1. En la ventana de contactos, buscar mediante el código de 8 dígitos
2. Enviar solicitud de contacto
3. El receptor acepta/rechaza la solicitud
4. Cuando se acepta, se genera automáticamente el conjunto de claves de cifrado

### Enviar mensajes

1. Elegir el contacto de la lista
2. Abrir ventana de chat (Requerido)
3. Escribir mensaje
4. Mensaje enviado con garantías de seguridad

### Visualizar

- Los mensajes se descargan y descifran automáticamente
- Verificación transparente (Versión académica)
- Notificación de mensajes recibidos
- Eliminación automática tras lectura

### Pruebas

- En /Test tiene ruebas de ejecución doble por terminal, con creación previa de los usuarios indicados, parámetros de autenticación...

## Consideraciones de seguridad /informática

### Implementadas

- Forward secrecy mediante conjunto de claves de cifrado en rotación
- Verificación de certificados en cadena de confianza (Versión académica)
- Validación de firma digital por certificado, DB y X3DH en ECDHE
- Limpieza de memoria reiterativa para secretos
- Seguridad contra ataques de fuerza bruta
- Gestión segura de claves mediante OS keyring
- Logs de auditoría de eventos de seguridad
- ... (Consultar en PR.pdf)

### Recomendaciones (En caso de continuar implementación)

- Seguir con el sistema operativo actualizado
- Utilizar contraseñas únicas y robustas
- No compartir códigos de búsqueda públicamente
- Verificar la integridad de los contactos mediante canales alternativos
- Realizar copias de seguridad de la base de datos de forma cifrada
- No hay problema con el reinicio, en caso de excepciones...

## Versión académica

Esta implementación esta diseñada con propósitos demostrativos y educativos de conceptos de criptografía avanzada.
Es una versión local con simulación de arquitectura-cliente servidor.
Puedes descargar la versión global de código abierto desde:
(Más adelante)

### Características Actuales

- Arquitectura cliente-servidor simulada en local
- Base de datos SQLite compartida entre cliente y servidor
- Generación y gestión completa de claves criptográficas
- Sistema de certificados con cadena de confianza
- Mensajería efímera con destrucción automática
- Logs detallados de operaciones criptográficas

## Contribuciones

Es un proyecto académico. Las contribuciones están abiertas para mejoras en:

- Optimización de rendimiento criptográfico
- Mejoras en la interfaz de usuario
- Ampliación de la suite de pruebas
- Documentación adicional
- Auditorías de seguridad (+++)

## Licencia

Copyright (c) 2025 Adrián F. C.

Este trabajo está licenciado bajo la licencia CC BY-NC 4.0 International.

**Usted es libre de:**

- **Compartir** — copiar y redistribuir en cualquier formato
- **Adaptar** — Transformar y construir

**Bajo los siguientes términos:**

- **Atribución** — Debe dar crédito apropiado, proporcionar un enlace a la licencia e indicar si se han realizado cambios. Puede hacerlo de cualquier forma, pero no de forma que sugiera que el licenciante le respalda a usted o su uso, siempre con un link.

- **NoComercial** — No puede usar el material con fines comerciales, se incluye el entrenamiento de modelos de IA.

- **Sin restricciones adicionales** — No puede aplicar términos legales o medidas tecnológicas que restrinjan legalmente a otros hacer lo que la licencia permita.

Para ver una copia de esta licencia, visite:
<https://creativecommons.org/licenses/by-nc/4.0/>

**Proyecto académico personal** - Universidad Carlos III de Madrid (UC3M)

Curso: Criptografía y Seguridad Informática

## Autor

100522389 /Adrián F. C.
**100522389** - Proyecto de Criptografía y Seguridad Informática
