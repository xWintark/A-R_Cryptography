# Implementación iterativa para comparación de rendimiento.
import json
import os
from database import Database
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import base64

class Cryptosystem_Iterative:
    """
    Orquestador para el sistema de cifrado basado en atributos de forma iterativa 
    con la librería cryptography.
    Visualiza las limitaciones de escalar esquemas primitivos frente a emparejamiento bilineal.
    """

    # Límite impuesto para evitar el colapso exponencial.
    MAX_A_LIMIT = 10000

    def __init__(self, A: list):
        """Inicializa el criptosistema con la lista universal de atributos permitidos."""
        self.A = set(A)
        self.db = Database("iterative_keys.db")  # Base de datos simulada
        self.msk_file = "iterative_msk.key"
        self._set_up()

    def _set_up(self):
        """Genera y persiste la clave maestra base si aun no existe."""
        if os.path.exists(self.msk_file):
            return
        # Generamos una MSK base (32 bytes para AES-256) que se usaría para derivar las claves de cada atributo
        msk = base64.urlsafe_b64encode(os.urandom(32)).decode('utf-8')
        with open(self.msk_file, "w") as f:
            f.write(msk)

    def _get_msk(self):
        """Devuelve la clave maestra almacenada en disco."""
        with open(self.msk_file, "r") as f:
            return f.read().strip()

    def _derive_key_from_position(self, position: str, msk: bytes) -> bytes:
        """Deriva una clave AES de 32 bytes para un atributo combinando su nombre con la MSK."""
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"simulated_abe_salt",
            iterations=1000,
        )
        key = base64.urlsafe_b64encode(kdf.derive(position.encode() + msk))
        return key

    def new_user(self, ID: str, positions: list) -> bool:
        """Genera y almacena una clave derivada por cada atributo asignado al usuario."""
        if len(positions) > self.MAX_A_LIMIT:
            raise Exception(f"Límite de atributos excedido. En un entorno real con datos reales, "
                            f"asignar {len(positions)} atributos iterativamente rompe la combinación. "
                            f"Límite actual: {self.MAX_A_LIMIT}.")
        invalid_A = [attr for attr in positions if attr not in self.A]
        if invalid_A:
            raise Exception(f"Atributos no válidos detectados: {invalid_A}") 
        msk = self._get_msk()
        if not msk:
            raise Exception("Clave Maestra (MSK) no encontrada.")
        # Generamos un set de claves iterativo por cada atributo
        user_keys = {}
        for attr in positions:
            user_keys[attr] = self._derive_key_from_position(attr, msk.encode()).decode('utf-8')
        self.db.store_user_key(ID, json.dumps(user_keys))
        return True

    def _extract_combinations(self, policy: str) -> list:
        """
        Interpreta la política resolviendo la precedencia real de paréntesis y AND/OR 
        para generar DNF de los caminos posibles.
        """
        import re
        class PolicyNode:
            def __init__(self, paths):
                self.paths = paths
            def __and__(self, other):
                # Producto cartesiano para los AND: Cada ruta de self combinada con cada ruta de other
                return PolicyNode([p1 + p2 for p1 in self.paths for p2 in other.paths])
            def __or__(self, other):
                # Unión de caminos para el OR
                return PolicyNode(self.paths + other.paths)
        # Validar parentesis
        if policy.count('(') != policy.count(')'):
            raise Exception("Política Inválida: Los paréntesis no están balanceados.")
        expr = policy.upper().replace(' AND ', ' & ').replace(' OR ', ' | ')
        # Convierte atributos base a nodos: "Alfa" -> PolicyNode([['Alfa']])
        expr = re.sub(r'([A-Z0-9]+)', r'PolicyNode([["\g<1>"]])', expr)
        try:
            return eval(expr).paths
        except Exception as e:
            print(f"Árbol lógico: {e}")
            return []
    def encrypt(self, input_file: str, output_file: str, policy: str) -> bool:
        """
        Simula el cifrado iterativo evaluando la política con OR y AND
        Para simular "OR" con enfoques primitivos iterativos, debemos cifrar la clave 
        simétrica por cada camino de la política.
        """
        # Extraer los caminos
        combinations = self._extract_combinations(policy)
        if not combinations:
            return False
        # El número total de cifrados a generar en las capas
        total_positions = sum(len(c) for c in combinations)
        if total_positions > self.MAX_A_LIMIT:
            raise Exception(f"La política es inviable de forma iterativa. "
                            f"En un escenario de cifrado iterativo real, el operador OR causa una "
                            f"excepción de combinación de cifrado múltiple por cada rama (total ops: {total_positions}).")
        msk = self._get_msk()
        case_map = {a.upper(): a for a in self.A}
        try:
            with open(input_file, 'rb') as f:
                data = f.read()
            # 1. Generamos una clave para todo el archivo
            dek = os.urandom(32)
            aesgcm = AESGCM(dek)
            nonce = os.urandom(12)
            # Ciframos el archivo real solo una vez
            encrypted_data = nonce + aesgcm.encrypt(nonce, data, None)
            # 2. Ciframos la clave para cada posible combinación de acceso permitida por los "ORs"
            encrypted_deks = []
            for combo in combinations:
                current_dek = dek
                # Cada combinación aplica sus capas iterativas
                for attr in combo:
                    orig_attr = case_map.get(attr.upper(), attr)
                    key_b64 = self._derive_key_from_position(orig_attr, msk.encode())
                    key = base64.urlsafe_b64decode(key_b64)
                    layer_aesgcm = AESGCM(key)
                    layer_nonce = os.urandom(12)
                    current_dek = layer_nonce + layer_aesgcm.encrypt(layer_nonce, current_dek, None)
                encrypted_deks.append(base64.urlsafe_b64encode(current_dek).decode('utf-8'))
            # Escribir el payload final (Simulación)
            payload = {
                "policy": policy,
                "ciphertext": base64.urlsafe_b64encode(encrypted_data).decode('utf-8'),
                "encrypted_deks": encrypted_deks
            }
            with open(output_file, 'w') as f:
                json.dump(payload, f)
            return True
        except Exception as e:
            print(f"Cifrado: {e}")
            return False

    def decrypt(self, ID: str, input_file: str, output_file: str) -> bool:
        """Descifra el archivo si el usuario tiene los atributos que satisfacen la política."""
        user_sk_json = self.db.get_user_key(ID)
        if not user_sk_json:
            raise Exception(f"No hay clave secreta (SK) registrada para el usuario {ID}")
        user_keys = json.loads(user_sk_json)
        try:
            with open(input_file, 'r') as f:
                payload = json.load(f)
            policy = payload.get("policy", "")
            encrypted_data = base64.urlsafe_b64decode(payload.get("ciphertext", "").encode('utf-8'))
            encrypted_deks = payload.get("encrypted_deks", [])
            # Reconstruimos los caminos usando el mismo parser que encrypt (respeta paréntesis y precedencia)
            combinations = self._extract_combinations(policy)
            # _extract_combinations devuelve atributos en mayúsculas; normalizamos user_keys igual
            upper_user_keys = {k.upper(): v for k, v in user_keys.items()}
            # Buscamos si el usuario cumple con una de las combinaciones (El "OR")
            valid_index = -1
            for i, comb in enumerate(combinations):
                if all(attr in upper_user_keys for attr in comb):
                    valid_index = i
                    break
            if valid_index == -1:
                print("El usuario no cumple con las combinaciones de la política.")
                return False
            # Recuperar la clave usando la configuración válida que encontró
            target_combo = combinations[valid_index]
            decrypted_dek = base64.urlsafe_b64decode(encrypted_deks[valid_index])
            # Descifrado iterativo de la clave (ANDs)
            for attr in reversed(target_combo):
                key_b64 = upper_user_keys[attr].encode('utf-8')
                key = base64.urlsafe_b64decode(key_b64)
                layer_aesgcm = AESGCM(key)
                
                layer_nonce = decrypted_dek[:12]
                layer_ciphertext = decrypted_dek[12:]
                decrypted_dek = layer_aesgcm.decrypt(layer_nonce, layer_ciphertext, None)
            # Se descifra el documento
            aesgcm = AESGCM(decrypted_dek)
            file_nonce = encrypted_data[:12]
            file_ciphertext = encrypted_data[12:]
            final_data = aesgcm.decrypt(file_nonce, file_ciphertext, None)
            with open(output_file, 'wb') as f:
                f.write(final_data)
            return True
        except Exception as e:
            print(f"Descifrado: {e}")
            return False
