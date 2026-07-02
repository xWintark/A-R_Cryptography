# Interfaz de línea de comandos para el sistema de cifrado por atributos (CP-ABE).
# Gestiona la configuración inicial, usuarios, cifrado y descifrado de archivos.
import os
import sys
import getpass
import argparse
import hashlib
import json
import secrets
import shutil
from system import Cryptosystem

CONFIG_DIR = "data"
CONFIG_FILE = os.path.join(CONFIG_DIR, ".crypto_configuration.json")

def set_up_master():
    """Solicita y almacena una nueva contraseña maestra con salt aleatorio y hash derivado con scrypt."""
    print("\n[!] Configuración Inicial: No hay contraseña maestra.")
    if not os.path.exists(CONFIG_DIR):
        os.makedirs(CONFIG_DIR, exist_ok=True)
    while True:
        pwd = getpass.getpass("Establece una nueva contraseña maestra: ")
        pwd_confirm = getpass.getpass("Confirma la contraseña maestra: ")
        if pwd == pwd_confirm and pwd:
            salt = secrets.token_bytes(32)
            key = hashlib.scrypt(pwd.encode(), salt=salt, n=16384, r=8, p=1)
            if os.path.exists(CONFIG_FILE):
                with open(CONFIG_FILE, 'r') as f:
                    configuration_data = json.load(f)
            else:
                configuration_data = {}
            configuration_data["salt"] = salt.hex()
            configuration_data["hash"] = key.hex()
            with open(CONFIG_FILE, 'w') as f:
                json.dump(configuration_data, f)
            if os.name != 'nt':
                os.chmod(CONFIG_FILE, 0o600)
            print("[+] Configuración completada.\n")
            return pwd
        else:
            print("[-] Excepción de contraseña.")

def get_crypto_configuration():
    """Inicializa el archivo de configuración del sistema, incluyendo los atributos."""
    if not os.path.exists(CONFIG_DIR):
        os.makedirs(CONFIG_DIR, exist_ok=True)
    if os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE, 'r') as f:
            config = json.load(f)
        if 'A' not in config or not config['A']:
            print("\n[!] Configuración: No hay configuración de atributos.")
            print(f"Sugerencia (Enter para usar): {', '.join(UNIVERSE)}")
            atributos = input("Introduce los atributos del sistema separados por comas: ")
            A = [attr.strip().upper() for attr in atributos.split(',') if attr.strip()]
            if not A:
                A = list(UNIVERSE)
                print("[*] Usando atributos sugeridos por defecto.")
            config['A'] = A
            with open(CONFIG_FILE, 'w') as f:
                json.dump(config, f)
            if os.name != 'nt':
                os.chmod(CONFIG_FILE, 0o600)
            print(f"[+] Atributos del sistema configurados: {config['A']}")
        return config
    print("\n[!] Configuración: No hay configuración de atributos.")
    print(f"Sugerencia (Enter para usar): {', '.join(UNIVERSE)}")
    atributos = input("Introduce los atributos del sistema separados por comas: ")
    A = [attr.strip().upper() for attr in atributos.split(",") if attr.strip()]
    if not A:
        A = list(UNIVERSE)
        print("[*] Usando atributos sugeridos por defecto.")
    config = {"A": A}
    with open(CONFIG_FILE, 'w') as f:
        json.dump(config, f)
    if os.name != 'nt':
        os.chmod(CONFIG_FILE, 0o600)
    print(f"[+] Atributos del sistema configurados: {A}")
    return config

def setup_master():
    """Solicita y confirma una contraseña maestra sin almacenarla."""
    print("\n[!] Configuración Inicial: MSK.")
    while True:
        pwd = getpass.getpass("Introduce master: ")
        pwd_confirm = getpass.getpass("Confirma la contraseña: ")
        if pwd == pwd_confirm and pwd:
            return pwd
        print("[-] Las contraseñas no coinciden.")

def verify_master(pwd, config):
    """Verifica que la contraseña coincida con el hash almacenado en la configuración."""
    try:
        salt = bytes.fromhex(config['salt'])
        expected_hash = config['hash']
        derived_key = hashlib.scrypt(pwd.encode(), salt=salt, n=16384, r=8, p=1)
        return secrets.compare_digest(derived_key.hex(), expected_hash)
    except Exception:
        return False

# Conjunto de atributos predeterminado que se propone al administrador en la configuración inicial.
UNIVERSE = ["ADMIN", "USER", "RT", "DEVELOPER", "UNIVERSITY", "COMPANY", "KERNEL", "LOGS", "HOME", "ACTIVE"]

def init_system():
    """Instancia el criptosistema con el universo de atributos predefinido."""
    try:
        return Cryptosystem(UNIVERSE)
    except Exception as e:
        print(f"[!] Excepción de inicialización (Entorno y dependencias): {e}")
        sys.exit(1)

def new_user_interactive(crypto):
    """Flujo interactivo para crear un nuevo usuario: solicita atributos y contraseña."""
    print("\n--- Añadir Nuevo Usuario ---")
    config = get_crypto_configuration()
    valid_attrs = set(config['A'])
    mpwd = getpass.getpass("Contraseña maestra: ")
    if not verify_master(mpwd, config):
        print("[!] Operación inválida.")
        return
    user_id = input("Introduce el ID para el nuevo usuario: ").strip()
    if not user_id:
        print("[!] El ID no puede estar vacío.")
        return
    if crypto.db.get_user_key(user_id) is not None:
        print(f"[!] El usuario '{user_id}' ya existe.")
        return
    print(f"Atributos disponibles: {', '.join(sorted(valid_attrs))}")
    while True:
        position_input = input("Introduce los atributos separados por coma: ").strip()
        if not position_input:
            print("[!] Debes asignar al menos un atributo.")
            continue
        a = [attr.strip().upper() for attr in position_input.split(',') if attr.strip()]
        invalid = [attr for attr in a if attr not in valid_attrs]
        if invalid:
            print(f"[!] Atributos no reconocidos: {', '.join(invalid)}")
            print(f"    Válidos: {', '.join(sorted(valid_attrs))}")
            continue
        break
    user_pwd = getpass.getpass(f"Asigna una contraseña para el usuario '{user_id}': ")
    user_pwd_confirm = getpass.getpass("Confirmación: ")
    if not user_pwd or user_pwd != user_pwd_confirm:
        print("[!] Las contraseñas no coinciden o están vacías.")
        return
    try:
        crypto.load_msk_in_memory(mpwd)
        crypto.new_user(user_id, a, user_pwd)
        crypto.unload_msk_from_memory()
        salt = secrets.token_bytes(32)
        key = hashlib.scrypt(user_pwd.encode(), salt=salt, n=16384, r=8, p=1)
        crypto.db.store_user_password(user_id, salt.hex(), key.hex())
        crypto.db.store_user_attrs(user_id, json.dumps(a))
        print(f"[+] Usuario '{user_id}' creado con atributos: {a} y contraseña asignada.")
    except Exception as e:
        crypto.unload_msk_from_memory()
        print(f"[!] Excepción de usuario: {e}")

def encrypt_action(crypto, target_path, policy):
    """Cifra un archivo o directorio con la política indicada y elimina el original de forma segura."""
    if not os.path.exists(target_path):
        print(f"[!] La ruta '{target_path}' no existe.")
        print(f"    Asegúrate de que el archivo está dentro de la carpeta 'data/' y usa la ruta completa (Caso de uso).")
        print(f"    Ejemplo: data/AFC.pdf")
        return False
    is_dir = os.path.isdir(target_path)
    if is_dir:
        print("[*] Comprimiendo directorio...")
        shutil.make_archive(target_path, 'zip', target_path)
        file_to_encrypt = target_path + ".zip"
        output_file = target_path + ".zip.enc"
    else:
        file_to_encrypt = target_path
        output_file = target_path + ".enc"
    print(f"[*] Aplicando política: '{policy}'...")
    try:
        crypto.encrypt(file_to_encrypt, output_file, policy)
        print(f"[*] Cifrado completado.")
        crypto._secure_delete_file(target_path)
        if is_dir:
            crypto._secure_delete_file(file_to_encrypt)
        print(f"[+] → '{output_file}'")
        print(f"[+] Original '{target_path}' eliminado.")
        return True
    except Exception as e:
        print(f"[!] Excepción de cifrado: {e}")
        return False

def decrypt_action(crypto, user_id, enc_path, pwd=None):
    """Verifica las credenciales del usuario y descifra el archivo o directorio indicados."""
    if not os.path.exists(enc_path):
        print(f"[!] El archivo '{enc_path}' no existe.")
        return False   
    db_result = crypto.db.get_user_password(user_id)
    if not db_result or not db_result[0] or not db_result[1]:
        print(f"[!] No existe contraseña configurada para '{user_id}' o el usuario no existe.")
        return False
    if not pwd:
        pwd = getpass.getpass(f"Contraseña para '{user_id}': ")
    stored_salt = bytes.fromhex(db_result[0])
    stored_hash = db_result[1]
    derived_key = hashlib.scrypt(pwd.encode(), salt=stored_salt, n=16384, r=8, p=1).hex()
    if not secrets.compare_digest(derived_key, stored_hash):
        print("[!] Contraseña incorrecta. Acceso denegado.")
        return False
    is_dir = enc_path.endswith(".zip.enc")
    if is_dir:
        output_file = enc_path[:-4] # quita .enc, queda .zip
    elif enc_path.endswith(".enc"):
        output_file = enc_path[:-4]
    else:
        output_file = input("Ruta de destino para el archivo descifrado: ").strip()
    print(f"[*] Verificando política y clave para '{user_id}'...")
    try:
        crypto.decrypt(user_id, pwd, enc_path, output_file)
        print(f"[*] Descifrado completado.")
        crypto._secure_delete_file(enc_path)
        if is_dir:
            final_dir = output_file[:-4] # quita .zip
            print("[*] Descomprimiendo carpeta...")
            shutil.unpack_archive(output_file, final_dir)
            crypto._secure_delete_file(output_file)
            target_name = final_dir
        else:
            target_name = output_file
        print(f"[+] → '{target_name}'")
        print(f"[+] Archivo cifrado '{enc_path}' eliminado de forma segura.")
        return True
    except Exception as e:
        print(f"[!] Excepción de descifrado: {e}")
        return False

def encrypt_interactive(crypto):
    """Flujo interactivo para solicitar la ruta y la política, y ejecutar el cifrado."""
    import re
    print("\n--- Encriptar Archivo o Directorio ---")
    print("    (Los archivos deben estar dentro de la carpeta 'data/', ej: data/AFC.pdf)")
    target_path = input("Ruta para encriptar: ").strip()
    if not target_path:
        print("[!] La ruta no puede estar vacía.")
        return
    if target_path.endswith(".enc"):
        print(f"[!] '{target_path}' ya está cifrado. No se puede volver a cifrar un archivo .enc.")
        return
    if not os.path.exists(target_path):
        print(f"[!] No se ha encontrado '{target_path}'.")
        print(f"    Asegúrate de que el archivo está en la carpeta 'data/' y escribe la ruta completa.")
        print(f"    Ejemplo: data/AFC.pdf")
        return
    is_dir = os.path.isdir(target_path)
    expected_out = (target_path + ".zip.enc") if is_dir else (target_path + ".enc")
    print(f"[*] Archivo encontrado {'(directorio)' if is_dir else ''}. Se guardará como: '{expected_out}'")
    valid_attrs = set(crypto.A)
    print(f"Atributos disponibles para la política: {', '.join(sorted(valid_attrs))}")
    print("Ejemplo de política: ADMIN AND ACTIVE  /  (IT OR SECURITY) AND ACTIVE")
    while True:
        policy = input("Introduce la política a exigir: ").strip()
        if not policy:
            print("[!] La política no puede estar vacía.")
            continue
        keywords = {'AND', 'OR', 'NOT'}
        tokens = [t for t in re.findall(r'[A-Z_]+', policy.upper()) if t not in keywords]
        invalid = [t for t in tokens if t not in valid_attrs]
        if invalid:
            print(f"[!] La política contiene atributos no válidos: {', '.join(invalid)}")
            print(f"    Válidos: {', '.join(sorted(valid_attrs))}")
            continue
        break
    encrypt_action(crypto, target_path, policy)

def decrypt_interactive(crypto):
    """Flujo interactivo para solicitar usuario y ruta del archivo cifrado, y ejecutar el descifrado."""
    print("\n--- Desencriptar Archivo o Directorio ---")
    user_id = input("Introduce tu ID de usuario: ").strip()
    if not user_id:
        print("[!] El ID no puede estar vacío.")
        return
    if crypto.db.get_user_key(user_id) is None:
        print(f"[!] El usuario '{user_id}' no existe en el sistema.")
        return
    enc_path = input("Ruta del archivo encriptado (.enc): ").strip()
    if not enc_path:
        print("[!] La ruta no puede estar vacía.")
        return
    if not os.path.exists(enc_path):
        print(f"[!] No se ha encontrado '{enc_path}'.")
        print(f"    Ejemplo: data/AFC.pdf.enc")
        return
    if not enc_path.endswith(".enc"):
        print(f"[!] El archivo '{enc_path}' no parece un archivo cifrado (.enc).")
        return
    decrypt_action(crypto, user_id, enc_path)

def admin_panel(crypto):
    """Panel de administración protegido por contraseña maestra: lista y revoca usuarios."""
    print("\n" + "-"*40)
    print(" PANEL DE ADMINISTRACIÓN ")
    print("-"*40)
    config = get_crypto_configuration()
    pwd = getpass.getpass("Introduce la contraseña maestra (Administrador): ")
    if not verify_master(pwd, config):
        print("[!] Denegado.")
        return
    while True:
        print("\n--- Opciones de Admin ---")
        print("1. Listar todos los usuarios")
        print("2. Eliminar (Revocar) a un usuario")
        o = input("Elige: ").strip()
        if o == '1':
            usuarios = crypto.db.get_list()
            print("\nUsuarios registrados en el sistema:")
            if not usuarios:
                print(" No hay usuarios registrados.")
            for u in usuarios:
                raw = crypto.db.get_user_attrs(u)
                attrs = json.loads(raw) if raw else ["(sin atributos registrados)"]
                print(f" - {u}  |  Atributos: {', '.join(attrs)}")     
        elif o == '2':
            user_id = input("Introduce el ID del usuario a eliminar: ").strip()
            if not user_id:
                print("[!] El ID no puede estar vacío.")
                continue
            if crypto.db.get_user_key(user_id) is None:
                print(f"[-] No se encontró el usuario '{user_id}'.")
                continue
            confirm = input(f"¿Estás seguro de revocar a '{user_id}'? (s/N): ").strip().lower()
            if confirm == 's':
                if crypto.db.delete_user(user_id):
                    print(f"[+] Usuario '{user_id}' eliminado y revocado con éxito.")
                else:
                    print(f"[-] No se encontró el usuario '{user_id}'.")
            else:
                print("Operación cancelada.")   
        else:
            break

def show_policy_interactive(crypto):
    """Muestra la política de cifrado embebida en un archivo .enc sin descifrarlo."""
    import base64
    from charm.core.engine.util import bytesToObject
    print("\n--- Ver política de un archivo cifrado ---")
    enc_path = input("Ruta del archivo .enc: ").strip()
    if not enc_path:
        print("[!] La ruta no puede estar vacía.")
        return
    if not enc_path.endswith(".enc"):
        print("[!] El archivo no es un archivo cifrado (.enc).")
        return
    if not os.path.exists(enc_path):
        print(f"[!] No se ha encontrado '{enc_path}'.")
        return
    try:
        with open(enc_path, 'r') as f:
            data = json.load(f)
        ct_abe = bytesToObject(base64.b64decode(data['ct_abe']), crypto.group)
        policy = ct_abe['policy']
        print(f"\n[*] Política requerida: {policy}")
        print(f"    Atributos del sistema: {', '.join(sorted(crypto.A))}")
    except Exception as e:
        print(f"[!] Excepción: {e}")

def main_interactive(crypto: Cryptosystem):
    """Bucle principal del menú interactivo de la aplicación."""
    from getpass import getpass
    while True:
        print("\n" + "-"*50)
        print(" Sistema por atributos")
        print("-"*50)
        print("1. Añadir nuevo usuario")
        print("2. Encriptar un archivo/carpeta")
        print("3. Desencriptar...")
        print("-. Ver política de un archivo cifrado")
        print("Salir")
        print("-"*50)
        option = input("Elige una opción Admin '%'): ").strip()
        if option == '1':
            new_user_interactive(crypto)
        elif option == '2':
            encrypt_interactive(crypto)
        elif option == '3':
            decrypt_interactive(crypto)
        elif option == '-':
            show_policy_interactive(crypto)
        elif option == '%':
            admin_panel(crypto)
        else:
            print("Saliendo...")
            break

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Suite de cifrado por atributos)")
    args = parser.parse_args()
    config = get_crypto_configuration()
    msk_enc_path = os.path.join("data", "msk.dat.enc")
    if os.path.exists(msk_enc_path):
        print("[+] Sistema.")
        crypto = Cryptosystem(config['A'], master_password=None)
    else:
        print("Se va a configurar por primera vez.")
        mpwd = set_up_master()
        crypto = Cryptosystem(config['A'], master_password=mpwd)
        print("[+] Entorno inicializado y guardado con Key Wrapping.")
        crypto.unload_msk_from_memory()
    try:
        main_interactive(crypto)
    except KeyboardInterrupt:
        print("\n[!] Salida.")
        sys.exit(0)