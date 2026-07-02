# Módulo de datos. Gestiona el almacenamiento de claves y credenciales de usuarios
"""
Esquema de la tabla ``user_keys``::

    user_id   TEXT PRIMARY KEY   -- Identificador único del usuario.
    secret_key TEXT NOT NULL      -- SK CP-ABE cifrada con wrap_key (Base64).
    pwd_salt   TEXT               -- Salt hexadecimal de 32 bytes para la contraseña.
    pwd_hash   TEXT               -- Hash hexadecimal derivado con Scrypt.
    attrs      TEXT               -- Atributos asignados (JSON).
"""
import sqlite3
import os

class Database:
    """Capa de persistencia SQLite para claves secretas y contraseñas de usuarios."""

    def __init__(self, db_path='data/abe_database.db'):
        """Inicializa la conexión y crea las tablas necesarias si no existen."""
        self.db_path = db_path
        db_dir = os.path.dirname(self.db_path)
        if db_dir and not os.path.exists(db_dir):
            os.makedirs(db_dir, exist_ok=True)
        self._initialize_database()

    def _initialize_database(self):
        """Crea la tabla de claves de usuario si aún no existe."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS user_keys (
                    user_id TEXT PRIMARY KEY,
                    secret_key TEXT NOT NULL,
                    pwd_salt TEXT,
                    pwd_hash TEXT,
                    attrs TEXT
                )
            """)

    def store_user_key(self, user_id: str, secret_key: str):
        """Almacena o actualiza la clave secreta cifrada de un usuario."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO user_keys (user_id, secret_key) 
                VALUES (?, ?) 
                ON CONFLICT(user_id) DO UPDATE SET secret_key=excluded.secret_key
            """, (user_id, secret_key))
            conn.commit()

    def store_user_password(self, user_id: str, salt: str, pwd_hash: str):
        """Almacena el salt y el hash derivado de la contraseña de un usuario."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE user_keys 
                SET pwd_salt = ?, pwd_hash = ? 
                WHERE user_id = ?
            """, (salt, pwd_hash, user_id))
            conn.commit()

    def get_user_password(self, user_id: str):
        """Devuelve (salt, hash) de la contraseña del usuario, o (None, None) si no existe."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT pwd_salt, pwd_hash FROM user_keys WHERE user_id = ?", (user_id,))
            result = cursor.fetchone()
            return result if result else (None, None)

    def get_user_key(self, user_id: str) -> str:
        """Devuelve la clave secreta cifrada del usuario, o None si no existe."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT secret_key FROM user_keys WHERE user_id = ?", (user_id,))
            result = cursor.fetchone()
            return result[0] if result else None

    def store_user_attrs(self, user_id: str, attributes: str):
        """Almacena los atributos (JSON) asignados a un usuario."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE user_keys SET attrs = ? WHERE user_id = ?",
                (attributes, user_id)
            )
            conn.commit()

    def get_user_attrs(self, user_id: str):
        """Devuelve los atributos del usuario como cadena JSON, o None si no existen."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT attrs FROM user_keys WHERE user_id = ?", (user_id,))
            result = cursor.fetchone()
            return result[0] if result else None

    def get_list(self) -> list:
        """Devuelve la lista de identificadores de todos los usuarios registrados."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT user_id FROM user_keys")
            return [row[0] for row in cursor.fetchall()]

    def delete_user(self, user_id: str) -> bool:
        """Elimina el registro de un usuario. Devuelve True si fue encontrado y eliminado."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM user_keys WHERE user_id = ?", (user_id,))
            deleted = cursor.rowcount > 0
            conn.commit()
            return deleted

