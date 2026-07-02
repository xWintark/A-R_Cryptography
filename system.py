# Módulo principal con emparejamiento bilineal.
# Implementa cifrado híbrido: CP-ABE para encapsular la clave simétrica y AES-GCM para el fichero.
import json
import base64
import os
from database import Database
from charm.toolbox.pairinggroup import PairingGroup, GT
from charm.schemes.abenc.abenc_bsw07 import CPabe_BSW07
from charm.core.engine.util import objectToBytes, bytesToObject
import hashlib
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

def wrap_key(password: str, payload: bytes) -> str:
    """Cifra un bloque de bytes con AES-GCM usando una clave derivada de la contraseña (scrypt).
    Devuelve el resultado codificado en Base64 con el salt y el nonce incluidos.
    """
    salt = secrets.token_bytes(32)
    kdf = Scrypt(salt=salt, length=32, n=16384, r=8, p=1)
    key = kdf.derive(password.encode())
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, payload, None)
    return base64.b64encode(salt + nonce + ciphertext).decode('utf-8')

def unwrap_key(password: str, wrapped_payload_b64: str) -> bytes:
    """Descifra un bloque previamente cifrado con wrap_key."""
    try:
        data = base64.b64decode(wrapped_payload_b64)
        salt = data[:32]
        nonce = data[32:44]
        ciphertext = data[44:]
        kdf = Scrypt(salt=salt, length=32, n=16384, r=8, p=1)
        key = kdf.derive(password.encode())
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(nonce, ciphertext, None)
    except Exception as e:
        raise e("X Desempaquetad de clave" + str(e))

class Cryptosystem:
    """
    Orquestador para el sistema de cifrado híbrido basado en atributos mediante Charm Crypto.
    (Requiere ejecución en un entorno con Charm-Crypto instalado, ej. WSL).
    """

    def __init__(self, A: list, master_password: str = None):
        """Inicializa el grupo de emparejamiento, el esquema CP-ABE y carga o genera las claves maestras.

        Args:
            A: Lista de atributos que conforman el universo del sistema.
            master_password: Contraseña maestra para descifrar o generar la MSK. Requerida en el primer arranque.
        """
        self.A = set(A)
        self.db = Database()
        self.group = PairingGroup('SS512')
        self.cpabe = CPabe_BSW07(self.group)
        self.keys_dir = "data"
        if not os.path.exists(self.keys_dir):
            os.makedirs(self.keys_dir, exist_ok=True)
        self.master_password = master_password
        self.msk = None # RAM
        self._load_or_create_master()

    def _load_or_create_master(self):
        """Carga las claves maestra y pública desde disco, o las genera si no existen."""
        pk_file = os.path.join(self.keys_dir, "pk.dat")
        msk_file = os.path.join(self.keys_dir, "msk.dat.enc")
        both_exist = os.path.exists(pk_file) and os.path.exists(msk_file)
        if both_exist:
            with open(pk_file, "r") as f:
                pk_data = f.read()
            self.pk = bytesToObject(base64.b64decode(pk_data), self.group)
        else:
            # Primer arranque o inconsistencia (pk presente sin msk)
            if not self.master_password:
                if os.path.exists(pk_file):
                    # Solo se carga la PK; la MSK no está disponible (modo solo lectura)
                    with open(pk_file, "r") as f:
                        pk_data = f.read()
                    self.pk = bytesToObject(base64.b64decode(pk_data), self.group)
                    return
                raise Exception("Se requiere contraseña maestra para crear las claves")
            # Se regeneran ambas claves (primer arranque o inconsistencia)
            self.pk, self.msk = self.cpabe.setup()
            with open(pk_file, "w") as f:
                f.write(base64.b64encode(objectToBytes(self.pk, self.group)).decode('utf-8'))
            msk_bytes = objectToBytes(self.msk, self.group)
            wrapped_msk = wrap_key(self.master_password, msk_bytes)
            with open(msk_file, "w") as f:
                f.write(wrapped_msk)
            if os.name != 'nt':
                os.chmod(msk_file, 0o600)

    def load_msk_in_memory(self, master_password: str):
        """Descifra y carga la MSK en RAM. Necesario para operaciones de generación de claves."""
        msk_file = os.path.join(self.keys_dir, "msk.dat.enc")
        with open(msk_file, "r") as f:
            wrap_msk = f.read()
        try:
            msk_bytes = unwrap_key(master_password, wrap_msk)
            self.msk = bytesToObject(msk_bytes, self.group)
        except Exception:
            raise Exception("No master")
        
    def unload_msk_from_memory(self):
        """Elimina la referencia a la MSK de la memoria para minimizar exposición."""
        self.msk = None

    def new_user(self, ID: str, positions: list, user_pwd: str) -> bool:
        """Genera la clave secreta CP-ABE para el usuario y la almacena cifrada con su contraseña."""
        if not self.msk:
            raise Exception("No hay MSK cargada para generar el usuario")
        invalid_A = [attr for attr in positions if attr not in self.A]
        if invalid_A:
            raise Exception(f"Atributos no válidos detectados: {invalid_A}") 
        positions_normalized = [str(x).upper() for x in positions]
        sk = self.cpabe.keygen(self.pk, self.msk, positions_normalized)     
        sk_bytes = objectToBytes(sk, self.group)
        wrap_sk = wrap_key(user_pwd, sk_bytes)
        self.db.store_user_key(ID, wrap_sk)
        return True
        
    def _secure_delete_file(self, filepath: str, ciclos: int = 3):
        """Sobrescribe el archivo con datos aleatorios antes de eliminarlo del disco."""
        length = os.path.getsize(filepath)
        with open(filepath, "ba+", buffering=0) as f:
            for _ in range(ciclos):
                f.seek(0)
                f.write(os.urandom(length))
        os.remove(filepath)

    def encrypt(self, input_file: str, output_file: str, policy: str) -> bool:
        """Cifra un archivo con AES-GCM y encapsula la clave simétrica con CP-ABE según la política."""
        with open(input_file, 'rb') as f:
            msg_bytes = f.read()
        parsed_policy = policy.upper().replace(' AND ', ' and ').replace(' OR ', ' or ')
        sym_key = self.group.random(GT)
        sym_key_bytes = hashlib.sha256(objectToBytes(sym_key, self.group)).digest()
        # Cifrar archivo con AES
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        import os
        aesgcm = AESGCM(sym_key_bytes)
        nonce = os.urandom(12)
        ct_sym_bytes = nonce + aesgcm.encrypt(nonce, msg_bytes, None)
        # Ciframos la clave simétrica según la política exigida
        ct_abe = self.cpabe.encrypt(self.pk, sym_key, parsed_policy)
        output_data = {
            'ct_abe': base64.b64encode(objectToBytes(ct_abe, self.group)).decode('utf-8'),
            'ct_sym': base64.b64encode(ct_sym_bytes).decode('utf-8')
        }
        with open(output_file, 'w') as f:
            json.dump(output_data, f)
        return True

    def decrypt(self, ID: str, user_pwd: str, input_file: str, output_file: str) -> bool:
        """Descifra un archivo si los atributos del usuario satisfacen la política del cifrado."""
        user_wrap_sk = self.db.get_user_key(ID)
        if not user_wrap_sk:
            raise Exception(f"No hay clave secreta (SK) registrada para el usuario {ID}")
        sk_bytes = unwrap_key(user_pwd, user_wrap_sk)
        user_sk = bytesToObject(sk_bytes, self.group)
        with open(input_file, 'r') as f:
            ciphertext_data = json.load(f)
        ct_abe = bytesToObject(base64.b64decode(ciphertext_data['ct_abe']), self.group)
        ct_sym_bytes = base64.b64decode(ciphertext_data['ct_sym'])
        # Descifrar la clave simétrica
        sym_key = self.cpabe.decrypt(self.pk, user_sk, ct_abe)
        if not sym_key:
            raise Exception(f"El usuario {ID} no cumple con la política")
        sym_key_bytes = hashlib.sha256(objectToBytes(sym_key, self.group)).digest()
        # Descifrar el archivo con AES
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            aesgcm = AESGCM(sym_key_bytes)
            nonce = ct_sym_bytes[:12]
            ciphertext = ct_sym_bytes[12:]
            msg_bytes = aesgcm.decrypt(nonce, ciphertext, None)
        except Exception:
            raise Exception("Fallo en la autenticación / descifrado simétrico")
        with open(output_file, 'wb') as f:
            f.write(msg_bytes)
        return True
        
