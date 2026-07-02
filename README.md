# A-R Criptography

**A-R Criptography** es una suite de seguridad que implementa un sistema de **cifrado híbrido basado en atributos**.
Para escalar el cifrado de documentos por roles a nivel de organización.
Permite a las organizaciones proteger y controlar sus archivos y directorios mediante políticas lógicas descriptivas (ej. `ACTIVE AND (ADMIN OR SECURITY)`), garantizando que solo los usuarios con los roles exigidos puedan descifrar la información.

---

## Características

- **Cifrado basado en atributos:** Utiliza la librería matemática de emparejamiento bilineal (Stanford / Charm-Crypto) para condicionar el descifrado al cumplimiento de políticas, no a contraseñas individuales de archivos.
- **Arquitectura híbrida de alta velocidad:** El sistema cifra el contenido real mediante **AES-256 GCM** (Criptografía simétrica) y atributos (Asimétrica) para la clave.
- **Seguridad de claves en reposo:** Las claves matriz y las privadas por usuarios nunca se exponen en texto plano en el disco. Se protegen en la base de datos mediante derivación de contraseñas robustas usando `Scrypt` y cifrado AES.
- **Carga Segura en RAM:** Las funciones criptográficas más sensibles en el administrador se dan de forma volátil.
- **Desintegración de archivos (Wiping):** Cuando se encripta un archivo, el original no solo se elimina, sino que se sobrescribe con bytes aleatorios múltiples veces para evitar su recuperación mediante análisis forense en el hardware.
- **Soporte Multi-Archivo:** Capacidad nativa para cifrar/descifrar tanto carpetas completas (ZIP automático) como archivos individuales.
- **Panel de administración:** Gestión de identidades (Creación, listado y revocación/eliminación) simple por línea de comandos CLI.

---

## Arquitectura

El proyecto consta de los siguientes componentes clave:

1. **`main.py`:** Interfaz de línea de comandos interactiva para la gestión, encriptación y desencriptación.
2. **`system.py`:** Orquesta Charm-Crypto, el algoritmo de cifrado BSW07, el wiping y la lógica de envolver claves en reposo.
3. **`database.py`:** Gestor SQLite para hashes de contraseñas y criptogramas de claves de usuario.
4. **`test.py`:** Entorno de pruebas (Benchmark) para medir los tiempos de ejecución de generación de claves y cifrado bajo políticas abstractas masivas y comparación con sistema de carácter iterativo (**system_iterative.py**).

---

## Instalación y despliegue

Por la dependencia de librerías en C de bajo nivel (Stanford), se recomienda encarecidamente utilizar contenedores para un despliegue sin fricciones.

### Despliegue con Docker

```bash
# Construir la imagen de Docker
docker build -t ar-criptography .

# Ejecutar el sistema interactivo montando la persistencia de datos
docker run -it -v $(pwd)/data:/abe/crypto_suite/data ar-criptography

# Ejecutar el benchmark de rendimiento (comparativa sistema bilineal vs. sistema iterativo)
docker run --rm ar-criptography test.py

# Reiniciar el sistema desde cero (elimina BD, MSK y claves de usuario)
rm -rf data/   # Linux / macOS
Remove-Item -Recurse -Force .\data\   # Windows PS
```

### Ejecución en Linux/WSL (Development)

Si deseas operar sobre tu terminal Linux o WSL en Windows:

**1. Instala dependencias del sistema y compila las librerías nativas:**

```bash
sudo apt-get install -y build-essential git python3-venv python3-pip python3-dev libgmp-dev libssl-dev bison flex wget cmake

# Compilar Stanford PBC
wget -qO- https://crypto.stanford.edu/pbc/files/pbc-0.5.14.tar.gz | tar xvz
cd pbc-0.5.14 && ./configure && make && sudo make install && sudo ldconfig && cd ..

# Crear entorno virtual e instalar Charm-Crypto
python3 -m venv .venv_wsl && source .venv_wsl/bin/activate
git clone https://github.com/JHUISI/charm.git
cd charm && ./configure.sh && make && pip install . && cd ..
pip install cryptography
```

**2. Inicia la aplicación:**

```bash
source .venv_wsl/bin/activate
python3 main.py
```

---

## Uso (Criptosistema) CLI

Al ejecutar la aplicación por primera vez, el sistema solicitará:

1. Definir los atributos globales de la organización (hay un conjunto de ejemplo por defecto).
2. Establecer una **Contraseña maestra**, la cual protege físicamente la MSK y otorga el rol de administrador.

Una vez configurado, el menú interactivo te permitirá:

- **Añadir Usuarios:** Asignándoles sus atributos y una credencial propia para proteger su clave privada.
- **Cifrar Archivos:** Solicitará la ruta del archivo y una regla lógica. Por ejemplo: `(ADMIN OR IT) AND ACTIVE`.
- **Descifrar Archivos:** El usuario introduce su identificador y contraseña personal. Si sus atributos satisfacen la política del archivo cifrado, se libera el documento original.

**Panel de administrador:** Mediante `%` en el menú principal se accede al panel de control de identidades, útil para revocar claves eliminando registros de la base de datos.

---

## Benchmark

El archivo `test.py` ejecuta una suite de pruebas comparativas entre el criptosistema CP-ABE bilineal (`system.py`) y la implementación iterativa primitiva (`system_iterative.py`).

Para mayor especificación sobre las características de la implementación, consultar `A-R_Cryptography.md`

### Comparativa de políticas (1-6)

Mide los tiempos de **KeyGen**, **Encrypt** y **Decrypt** para 6 políticas de complejidad creciente, desde una conjunción simple hasta árboles con múltiples ramas OR anidadas. El objetivo es cuantificar cómo cada sistema responde a la complejidad lógica.

### Overhead ABE vs. tamaño de fichero

Demuestra que el coste de ABE es **independiente del fichero**. Se cifran archivos de 100 B, 10 KB y 1 MB con la misma política. ABE solo encapsula la clave AES (decenas de bytes); AES-GCM cifra el contenido y su overhead es lineal y mínimo.

### Benchmark Threshold (t-de-n)

Genera políticas de la forma"cualquier combinación de `t` atributos tomados de un conjunto de `n`". El número de ramas OR crece como **C(n, t)**, lo que colapsa al sistema iterativo al superar el límite mientras el bilineal lo resuelve en tiempo constante.

### Un cifrado, múltiples destinatarios

Ilustra la ventaja estructural de CP-ABE: el emisor cifra **una única vez** con una política. Cualquier usuario cuyos atributos satisfagan la política puede descifrar de forma independiente, sin necesidad de cifrados adicionales por destinatario.

### Combinaciones AND/OR — universo requerido {D, C, S, R}

Recorre de forma exhaustiva **todas las estructuras de política posibles** sobre el universo requerido de 4 atributos `{D, C, S, R}`.
**Total: 40 casos.**

Para cada política, el usuario recibe el **conjunto mínimo satisfactorio** de atributos: todos en AND puro, solo uno en OR puro, y la primera combinación válida en los casos mixtos. La columna `OR` de la tabla indica el número de operadores OR presentes en la política, que es el factor que determina el número de ramas DNF y, por tanto, el coste del sistema iterativo.

La prueba pone de manifiesto que el sistema bilineal asegura un **coste prácticamente constante** independientemente de la estructura lógica de la política, mientras que el sistema iterativo se ve penalizado en cuanto aparecen ramas OR que obligan a cifrar la DEK una vez por cada combinación posible.

---

## Contribuciones

El sistema actual es un prototipo con una lógica criptográfica sólida. Aún así, se identifican las siguientes líneas de mejora:

### Base de datos externa

Actualmente se utiliza **SQLite** local (`data/abe_database.db`), que no soporta escrituras paralelizadas eficientes. La migración consiste en adaptar `database.py` para conectar a **PostgreSQL** o **MySQL** y añadir un servicio a `docker-compose.yml`.

### Hardware de claves maestras

La MSK se protege en reposo mediante Scrypt + AES-256-GCM, pero sigue residiendo como fichero local. En entornos críticos debería migrarse a un gestor especializado como **AWS KMS**, **Azure Key Vault** o **HashiCorp Vault**.

### Interfaz REST (FastAP)

`system.py` está diseñado para consumo por CLI. Para orquestación debería adaptarse **FastAPI**: un endpoint que reciba el fichero y los atributos en una JWT y devuelva el binario cifrado, procesando las tareas de forma asíncrona.

### RELIC

La criptografía depende de **Charm-Crypto** sobre **Stanford PBC** (2006). La migración consiste en recompilar el backend de emparejamiento bilineal por RELIC, que tiene soporte, curvas modernas (BN-256, BLS12-381) y rendimiento optimizado para hardware contemporáneo, aunque en este caso, solo se debe utilizar el proyecto para benchmark, ya que RELIC no garantiza ningún tipo de seguridad en la implementación. EN todo caso, el impacto se limita a `system.py` y el contenedor.
El cambio de parser para el CLI/benchmark.

## Licencia

Copyright (c) 2026 Adrián F. C.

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

**Proyecto académico personal** - Crypto-Club - Universidad Carlos III de Madrid - CNI

Con la colaboración de Jose María de Fuentes García de Tejada

---

*Proyecto personal para entornos que requieren confidencialidad absoluta, compartimentación de datos por roles y tolerancia a robos de hardware por escala.*
