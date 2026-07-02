# Benchmark comparativo
# Mide tiempos de generación de claves, cifrado y descifrado para distintas políticas y escenarios.
import sys
import time
import os
import re
import tempfile
import contextlib
from system import Cryptosystem
from system_iterative import Cryptosystem_Iterative

def _combinations(pool, r):
    if r == 0:
        yield ()
        return
    for i, item in enumerate(pool):
        for rest in _combinations(pool[i+1:], r - 1):
            yield (item,) + rest


@contextlib.contextmanager
def _suppress_output():
    """Redirige stdout y stderr a /dev/null para suprimir la salida durante las mediciones."""
    sys.stdout.flush()
    sys.stderr.flush()
    devnull = os.open(os.devnull, os.O_WRONLY)
    saved_out, saved_err = os.dup(1), os.dup(2)
    os.dup2(devnull, 1)
    os.dup2(devnull, 2)
    try:
        yield
    finally:
        os.dup2(saved_out, 1)
        os.dup2(saved_err, 2)
        os.close(devnull)
        os.close(saved_out)
        os.close(saved_err)


def measure_time(func, *args, **kwargs):
    """Ejecuta una función suprimiendo su salida y devuelve el tiempo de ejecución en segundos."""
    with _suppress_output():
        start = time.perf_counter()
        func(*args, **kwargs)
        end = time.perf_counter()
    return end - start

def run_test_for_system(system_name, system_type, universal_a, test_cases, input_file):
    """Ejecuta los casos de prueba sobre un criptosistema y devuelve los tiempos medidos."""
    results = {"name": system_name, "setup": 0, "cases": []}
    is_bilineal = (system_type is Cryptosystem)
    with _suppress_output():
        start = time.perf_counter()
        if is_bilineal:
            sys_instance = system_type(universal_a, master_password="test_master")
            sys_instance.load_msk_in_memory("test_master")
        else:
            sys_instance = system_type(universal_a)
        results["setup"] = time.perf_counter() - start
    for i, case in enumerate(test_cases, 1):
        or_count = len(re.findall(r'\bOR\b', case['policy']))
        case_res = {"name": case["name"], "or_count": or_count, "keygen": None, "encrypt": None, "decrypt": None}
        user_id = f"test_user_{i}"
        user_pwd = f"pwd_{i}"
        enc_file = f"enc_{i}.json"
        dec_file = f"dec_{i}.bin"
        if is_bilineal:
            case_res["keygen"] = measure_time(sys_instance.new_user, user_id, case['user_a'], user_pwd)
        else:
            case_res["keygen"] = measure_time(sys_instance.new_user, user_id, case['user_a'])
        try:
            case_res["encrypt"] = measure_time(sys_instance.encrypt, input_file, enc_file, case['policy'])
        except Exception:
            pass
        if case_res["encrypt"] is not None:
            try:
                if is_bilineal:
                    dec_time = measure_time(sys_instance.decrypt, user_id, user_pwd, enc_file, dec_file)
                else:
                    dec_time = measure_time(sys_instance.decrypt, user_id, enc_file, dec_file)
                if os.path.exists(dec_file):
                    with open(dec_file, 'rb') as f_dec, open(input_file, 'rb') as f_orig:
                        if f_dec.read() == f_orig.read():
                            case_res["decrypt"] = dec_time
            except Exception:
                pass
        if os.path.exists(enc_file): os.remove(enc_file)
        if os.path.exists(dec_file): os.remove(dec_file)
        results["cases"].append(case_res)
    return results

def summary(res1, res2):
    """Imprime la tabla comparativa de tiempos entre los dos sistemas evaluados."""
    n1, n2 = res1['name'], res2['name']
    w = max(len(n1), len(n2), 14) + 2
    print("\n--- Comparación de rendimiento: Políticas (1-6)\n")

    def fmt(val):
        return f"{val:>{w-1}.6f}s" if val is not None else f"{'FALLA':>{w}}"

    sep = "-" * (25 + 3 + w + 3 + w)
    print(f"{'Fase / Caso':<25} | {n1:<{w}} | {n2:<{w}}")
    print(sep)
    print(f"{'Setup (Inicialización)':<25} | {fmt(res1['setup'])} | {fmt(res2['setup'])}")
    print(sep)
    for c1, c2 in zip(res1['cases'], res2['cases']):
        or_info = f" (OR×{c1['or_count']})" if c1.get('or_count', 0) > 0 else ""
        print(f"{c1['name']}{or_info}:")
        print(f"{'  KeyGen':<25} | {fmt(c1['keygen'])} | {fmt(c2['keygen'])}")
        print(f"{'  Encrypt':<25} | {fmt(c1['encrypt'])} | {fmt(c2['encrypt'])}")
        print(f"{'  Decrypt':<25} | {fmt(c1['decrypt'])} | {fmt(c2['decrypt'])}")
        print(sep)

def run_size_benchmark(a_universe, policy, user_attrs):
    """Demuestra que el overhead ABE es constante"""
    w = 17
    hdr = f"{'Tamaño':<10} | {'Enc bilineal':>{w}} | {'Enc iterativo':>{w}} | {'Dec bilineal':>{w}} | {'Dec iterativo':>{w}}"
    W = len(hdr)
    print("\n--- Overhead ABE vs. fichero")
    print(f"    Política: {policy}")
    print("    (El coste ABE cifra solo la clave — AES cifra el contenido, su overhead es constante)")
    with tempfile.TemporaryDirectory() as size_dir:
        orig = os.getcwd()
        os.chdir(size_dir)
        try:
            b_sys = Cryptosystem(a_universe, master_password="size_master")
            b_sys.load_msk_in_memory("size_master")
            b_sys.new_user("size_user", user_attrs, "size_pwd")
            i_sys = Cryptosystem_Iterative(a_universe)
            i_sys.new_user("size_user", user_attrs)
            sizes = [("100 B", 100), ("10 KB", 10 * 1024), ("1 MB", 1024 * 1024)]
            sep = "-" * W
            print(sep)
            print(hdr)
            print(sep)
            for label, size in sizes:
                in_f = "sz_in.bin"
                enc_b, enc_i = "sz_enc_b.json", "sz_enc_i.json"
                dec_b, dec_i = "sz_dec_b.bin", "sz_dec_i.bin"
                with open(in_f, 'wb') as f:
                    f.write(bytes(size))
                t_eb = measure_time(b_sys.encrypt, in_f, enc_b, policy)
                t_ei = measure_time(i_sys.encrypt, in_f, enc_i, policy)
                t_db = measure_time(b_sys.decrypt, "size_user", "size_pwd", enc_b, dec_b)
                t_di = measure_time(i_sys.decrypt, "size_user", enc_i, dec_i)
                print(f"{label:<10} | {t_eb:>{w-1}.6f}s | {t_ei:>{w-1}.6f}s | {t_db:>{w-1}.6f}s | {t_di:>{w-1}.6f}s")
        finally:
            os.chdir(orig)


def run_threshold_benchmark(a_universe):
    """Demuestra el crecimiento combinatorio de las ramas OR que colapsa al sistema iterativo."""
    w = 16
    hdr = f"{'Caso':<20} | {'Ramas OR':>9} | {'Enc bilineal':>{w}} | {'Enc iterativo':>{w}} | {'Dec bilineal':>{w}} | {'Dec iterativo':>{w}}"
    W = len(hdr)
    print("\n--- Benchmark: Threshold (t-de-n)")
    print("    Política = OR de todas las combinaciones de t atributos tomados de un n.")
    print("    El número de ramas OR crece como C(n,t) — exponencial para el sistema iterativo.\n")

    cases = [
        (2, ['Alfa', 'Beta', 'Charlie', 'Delta']),
        (2, ['Alfa', 'Beta', 'Charlie', 'Delta', 'Echo', 'Foxtrot']),
        (3, ['Alfa', 'Beta', 'Charlie', 'Delta', 'Echo', 'Foxtrot']),
        (3, ['Alfa', 'Beta', 'Charlie', 'Delta', 'Echo', 'Foxtrot', 'Golf', 'Hotel']),
        (4, ['Alfa', 'Beta', 'Charlie', 'Delta', 'Echo', 'Foxtrot', 'Golf', 'Hotel']),
        (4, ['Alfa', 'Beta', 'Charlie', 'Delta', 'Echo', 'Foxtrot', 'Golf', 'Hotel', 'India', 'Juliet']),
        (5, ['Alfa', 'Beta', 'Charlie', 'Delta', 'Echo', 'Foxtrot', 'Golf', 'Hotel', 'India', 'Juliet']),
    ]

    with tempfile.TemporaryDirectory() as tmpdir:
        orig = os.getcwd()
        os.chdir(tmpdir)
        try:
            b_sys = Cryptosystem(a_universe, master_password="thresh_master")
            b_sys.load_msk_in_memory("thresh_master")
            i_sys = Cryptosystem_Iterative(a_universe)

            in_f = "thresh_in.txt"
            with open(in_f, 'w') as f:
                f.write("Mensaje de prueba para benchmark threshold.")

            sep = "-" * W
            print(sep)
            print(hdr)
            print(sep)

            def fv(v):
                return f"{v:>{w-1}.6f}s" if v is not None else f"{'FALLA':>{w}}"

            for t, pool in cases:
                n = len(pool)
                combos = list(_combinations(pool, t))
                or_count = len(combos)
                policy = "(" + " OR ".join("(" + " AND ".join(c) + ")" for c in combos) + ")"
                user_attrs = pool[:t]
                label = f"t={t} de n={n}"

                enc_b, enc_i = "t_enc_b.json", "t_enc_i.json"
                dec_b, dec_i = "t_dec_b.bin", "t_dec_i.bin"

                b_sys.new_user("t_user", user_attrs, "t_pwd")
                i_sys.new_user("t_user", user_attrs)

                t_eb = t_ei = t_db = t_di = None
                try:
                    t_eb = measure_time(b_sys.encrypt, in_f, enc_b, policy)
                except Exception:
                    pass
                try:
                    t_ei = measure_time(i_sys.encrypt, in_f, enc_i, policy)
                except Exception:
                    pass
                if t_eb is not None:
                    try:
                        t_db = measure_time(b_sys.decrypt, "t_user", "t_pwd", enc_b, dec_b)
                    except Exception:
                        pass
                if t_ei is not None:
                    try:
                        t_di = measure_time(i_sys.decrypt, "t_user", enc_i, dec_i)
                    except Exception:
                        pass

                print(f"{label:<20} | {or_count:>9} | {fv(t_eb)} | {fv(t_ei)} | {fv(t_db)} | {fv(t_di)}")

                for fn in [enc_b, enc_i, dec_b, dec_i]:
                    if os.path.exists(fn):
                        os.remove(fn)

        finally:
            os.chdir(orig)


def run_multiuser_benchmark(a_universe):
    """Demuestra: un solo cifrado descifrable por múltiples usuarios independientes."""
    w = 14
    hdr = f"  {'Usuario':<22} | {'Atributos':<22} | {'Esperado':>9} | {'Bilineal':>{w}} | {'Iterativo':>{w}}"
    W = len(hdr)
    print("\n--- Benchmark: Un cifrado, múltiples destinatarios")
    print("    Ventaja estructural de CP-ABE: el emisor cifra UNA sola vez con una política.")
    print("    Cualquier usuario con atributos que satisfagan la política puede descifrar.\n")

    policy = "((Alfa AND Beta) OR (Charlie AND Delta))"
    users = [
        {"id": "user_alfa_beta",    "attrs": ['Alfa', 'Beta'],    "pwd": "p1", "expect": True},
        {"id": "user_charlie_delta", "attrs": ['Charlie', 'Delta'], "pwd": "p2", "expect": True},
        {"id": "user_denegado",      "attrs": ['Alfa', 'Delta'],   "pwd": "p3", "expect": False},
    ]

    with tempfile.TemporaryDirectory() as tmpdir:
        orig = os.getcwd()
        os.chdir(tmpdir)
        try:
            b_sys = Cryptosystem(a_universe, master_password="multi_master")
            b_sys.load_msk_in_memory("multi_master")
            i_sys = Cryptosystem_Iterative(a_universe)

            for u in users:
                b_sys.new_user(u['id'], u['attrs'], u['pwd'])
                i_sys.new_user(u['id'], u['attrs'])

            in_f = "multi_in.txt"
            with open(in_f, 'w') as f:
                f.write("Contenido confidencial — política de atributos.")

            enc_b, enc_i = "multi_enc_b.json", "multi_enc_i.json"
            print(f"  Política : {policy}")
            t_enc_b = measure_time(b_sys.encrypt, in_f, enc_b, policy)
            t_enc_i = measure_time(i_sys.encrypt, in_f, enc_i, policy)
            print(f"  Encrypt bilineal  (×1): {t_enc_b:.6f}s")
            print(f"  Encrypt iterativo (×1): {t_enc_i:.6f}s\n")

            print(hdr)
            print("  " + "-" * (W - 2))

            for u in users:
                dec_b = f"dec_{u['id']}_b.bin"
                dec_i = f"dec_{u['id']}_i.bin"
                expect_str = "SI" if u['expect'] else "DENEGADO"

                try:
                    t_db = measure_time(b_sys.decrypt, u['id'], u['pwd'], enc_b, dec_b)
                    res_b = f"{t_db:>{w-1}.6f}s" if u['expect'] else f"{'[BRECHA!]':>{w}}"
                except Exception:
                    res_b = f"{'DENEGADO ✓':>{w}}" if not u['expect'] else f"{'ERROR':>{w}}"

                try:
                    t_di = measure_time(i_sys.decrypt, u['id'], enc_i, dec_i)
                    if not os.path.exists(dec_i):
                        raise RuntimeError("acceso denegado")
                    res_i = f"{t_di:>{w-1}.6f}s" if u['expect'] else f"{'[BRECHA!]':>{w}}"
                except Exception:
                    res_i = f"{'DENEGADO ✓':>{w}}" if not u['expect'] else f"{'ERROR':>{w}}"

                print(f"  {u['id']:<22} | {str(u['attrs']):<22} | {expect_str:>9} | {res_b} | {res_i}")

                for fn in [dec_b, dec_i]:
                    if os.path.exists(fn):
                        os.remove(fn)
        finally:
            os.chdir(orig)


def run_required_benchmark():
    """Prueba todas las combinaciones AND y OR del universo requerido {D, C, S, R}."""
    pool = ['D', 'C', 'S', 'R']
    all_cases = []

    # caso trivial, AND = OR
    for a in pool:
        all_cases.append({"policy": a, "user_a": [a], "group": "1"})

    # AND puro y OR puro para cada subconjunto
    for r in range(2, len(pool) + 1):
        grp = "AND/OR puros"
        for combo in _combinations(pool, r):
            attrs = list(combo)
            and_p = "(" + " AND ".join(attrs) + ")"
            or_p  = "(" + " OR ".join(attrs) + ")"
            # AND: el usuario necesita todos los atributos del subconjunto
            all_cases.append({"policy": and_p, "user_a": attrs[:],  "group": grp})
            # OR: el usuario solo necesita el primero (conjunto mínimo satisfactorio)
            all_cases.append({"policy": or_p,  "user_a": attrs[:1], "group": grp})

    grp3 = "3 — mixtos (AND-OR / OR-AND)"
    for combo in _combinations(pool, 3):
        a, b, c = combo
        # (A AND B) OR C — satisfecho con {A,B} o solo {C}; usamos {A,B}
        all_cases.append({"policy": f"(({a} AND {b}) OR {c})",  "user_a": [a, b], "group": grp3})
        # A AND (B OR C) — satisfecho con {A,B} o {A,C}; usamos {A,B}
        all_cases.append({"policy": f"({a} AND ({b} OR {c}))", "user_a": [a, b], "group": grp3})

    d, c, s, r = pool
    grp4 = "4 — mixtos"
    all_cases += [
        # (D AND C) OR (S AND R)  — 2 ramas AND
        {"policy": f"(({d} AND {c}) OR ({s} AND {r}))",          "user_a": [d, c],    "group": grp4},
        # (D OR C) AND (S OR R)   — producto cartesiano 2×2 = 4 ramas DNF
        {"policy": f"(({d} OR {c}) AND ({s} OR {r}))",           "user_a": [d, s],    "group": grp4},
        # ((D AND C) AND S) OR R  — 2 ramas; una AND-larga y un attr
        {"policy": f"((({d} AND {c}) AND {s}) OR {r})",          "user_a": [d, c, s], "group": grp4},
        # D AND ((C OR S) AND R)  — D y R obligatorios, C ó S opcionales (2 ramas DNF)
        {"policy": f"({d} AND (({c} OR {s}) AND {r}))",          "user_a": [d, c, r], "group": grp4},
        # (D AND C AND S AND R) ya está en AND puro tamaño 4 — añadimos OR total
        # combinado: (D OR C) OR (S AND R) — 3 ramas DNF
        {"policy": f"(({d} OR {c}) OR ({s} AND {r}))",           "user_a": [s, r],    "group": grp4},
        # (D AND (C OR S)) OR R  — 3 ramas DNF
        {"policy": f"(({d} AND ({c} OR {s})) OR {r})",           "user_a": [d, c],    "group": grp4},
    ]

    COL_POL  = 34
    COL_OR   = 3
    COL_ATTR = 22
    COL_T    = 12

    def fv(v):
        return f"{v:.6f}s".rjust(COL_T) if v is not None else "FALLA".rjust(COL_T)

    hdr = (f"  {'Política':<{COL_POL}} | {'OR':^{COL_OR}} | {'User-attrs':<{COL_ATTR}} | "
           f"{'Enc Bilineal':>{COL_T}} | {'Enc Iterativo':>{COL_T}} | "
           f"{'Dec Bilineal':>{COL_T}} | {'Dec Iterativo':>{COL_T}}")
    W      = len(hdr)
    sep_hv = "=" * W
    sep_lt = "-" * W

    print("\n--- Benchmark: Todas las combinaciones AND/OR del universo requerido {D, C, S, R}")
    print("    AND puro · OR puro · mixtos AND-OR y OR-AND para tamaños 1 a 4.")
    print("    Columna OR = número de operadores OR en la política.\n")
    print(sep_hv)
    print(hdr)
    print(sep_hv)

    with tempfile.TemporaryDirectory() as tmpdir:
        orig = os.getcwd()
        os.chdir(tmpdir)
        try:
            b_sys = Cryptosystem(pool, master_password="req_master")
            b_sys.load_msk_in_memory("req_master")
            i_sys = Cryptosystem_Iterative(pool)

            in_f = "req_in.txt"
            with open(in_f, 'w') as f:
                f.write("Mensaje de prueba para benchmark de combinaciones requeridas.")

            current_group = None
            for idx, case in enumerate(all_cases):
                if case["group"] != current_group:
                    current_group = case["group"]
                    # Nombre del grupo como fila separadora dentro de la tabla
                    print(sep_lt)
                    label = f"  {current_group}"
                    print(f"{label}")
                    print(sep_lt)

                policy    = case["policy"]
                attrs     = case["user_a"]
                attrs_str = str(attrs)
                uid    = f"req_user_{idx}"
                upwd   = f"req_pwd_{idx}"
                enc_b  = f"req_enc_b_{idx}.json"
                enc_i  = f"req_enc_i_{idx}.json"
                dec_b  = f"req_dec_b_{idx}.bin"
                dec_i  = f"req_dec_i_{idx}.bin"

                or_count = len(re.findall(r'\bOR\b', policy))

                b_sys.new_user(uid, attrs, upwd)
                i_sys.new_user(uid, attrs)

                t_eb = t_ei = t_db = t_di = None
                try:
                    t_eb = measure_time(b_sys.encrypt, in_f, enc_b, policy)
                except Exception:
                    pass
                try:
                    t_ei = measure_time(i_sys.encrypt, in_f, enc_i, policy)
                except Exception:
                    pass
                if t_eb is not None:
                    try:
                        t_db = measure_time(b_sys.decrypt, uid, upwd, enc_b, dec_b)
                    except Exception:
                        pass
                if t_ei is not None:
                    try:
                        t_di = measure_time(i_sys.decrypt, uid, enc_i, dec_i)
                    except Exception:
                        pass

                print(f"  {policy:<{COL_POL}} | {or_count:^{COL_OR}} | {attrs_str:<{COL_ATTR}} | "
                      f"{fv(t_eb)} | {fv(t_ei)} | {fv(t_db)} | {fv(t_di)}")

                for fn in [enc_b, enc_i, dec_b, dec_i]:
                    if os.path.exists(fn):
                        os.remove(fn)

            print(sep_hv)
        finally:
            os.chdir(orig)



if __name__ == "__main__":
    A = ['Alfa', 'Beta', 'Charlie', 'Delta', 'Echo', 'Foxtrot', 'Golf', 'Hotel', 'India',
         'Juliet', 'Kilo', 'Lima', 'Mike', 'November', 'X', 'Y']
    test_cases = [
        {
            "name": "Política 1",
            "user_a": ['Alfa', 'Beta'],
            "policy": "(Alfa AND Beta)"
        },
        {
            "name": "Política 2",
            "user_a": ['Alfa', 'Beta', 'Charlie', 'Delta'],
            "policy": "((Alfa AND Beta) OR (Charlie AND Delta))"
        },
        {
            "name": "Política 3",
            "user_a": ['Alfa', 'Beta', 'Charlie', 'Delta', 'Echo', 'Foxtrot', 'Golf', 'Hotel', 'India', 'Juliet'],
            "policy": "((((Alfa AND Beta) AND (Charlie OR Delta)) AND ((Echo OR Foxtrot) AND (Golf OR Hotel))) AND (India AND Juliet))"
        },
        {
            "name": "Política 4",
            "user_a": A.copy(),
            "policy": "(((((Alfa OR Beta) AND (Charlie OR Delta)) AND ((Echo OR Foxtrot) AND (Golf OR Hotel))) AND (((India OR Juliet) AND (Kilo OR Lima)) AND ((Mike OR November)))) AND ((Alfa AND Charlie) OR (Beta AND Delta)))"
        },
        {
            "name": "Política 5",
            "user_a": A.copy(),
            "policy": "((((Alfa OR Beta) AND (Charlie OR Delta)) AND ((Echo OR Foxtrot) AND (Golf OR Hotel))) AND (((India OR Kilo) AND (Juliet OR Lima)) AND ((Mike OR X) AND (November OR Y))))" 
        },
        {
            "name": "Política 6",
            "user_a": ['Alfa', 'Beta', 'Charlie', 'Delta', 'Echo', 'Foxtrot'],  
            "policy": "(((((Alfa AND Beta) AND (Charlie AND Delta)) OR ((Echo AND Foxtrot) AND (Golf AND Hotel))) OR (((Alfa AND Echo) AND (India AND Juliet)) OR (((Beta AND Foxtrot) AND (Kilo AND Lima)) OR (((Charlie AND Golf) AND (Mike AND November)) OR ((Delta AND Hotel) AND (India AND Lima)))))))"
        }
    ]
    original_dir = os.getcwd()
    with tempfile.TemporaryDirectory() as tmpdir:
        os.chdir(tmpdir)
        try:
            test_input_filename = "test_input_benchmark.txt"
            with open(test_input_filename, "w") as f:
                f.write("Este es un mensaje de prueba para medir el rendimiento de los criptosistemas híbridos basados en atributos.")
            print("Ejecutando CP-ABE - bilineal...", end=" ", flush=True)
            res_cpabe = run_test_for_system("CP-ABE con emparejamiento bilineal", Cryptosystem, A, test_cases, test_input_filename)
            print("Ejecutando CP-ABE - iterativo.", end=" ", flush=True)
            res_iterative = run_test_for_system("CP-ABE iterativo", Cryptosystem_Iterative, A, test_cases, test_input_filename)
            summary(res_cpabe, res_iterative)
            run_size_benchmark(A, "(Alfa AND Beta)", ['Alfa', 'Beta'])
            run_threshold_benchmark(A)
            run_multiuser_benchmark(A)
            run_required_benchmark()
        finally:
            os.chdir(original_dir)