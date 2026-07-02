# A-R Criptography

---

## Descripción

**A-R Criptography** implementa un sistema de **cifrado híbrido basado en atributos** orientado a un control por roles en organizaciones. El núcleo es una comparativa directa entre 2 enfoques criptográficos para resolver el descifrado de un documento con una **política lógica de atributos** y la evaluación de rendimiento.

### Cifrado híbrido

Ambos sistemas siguen el mismo esquema de 2 capas:

Archivo original  ──AES-256-GCM──►  Ciphertext simétrico
Clave AES (DEK)   ──[Sistema]────►  DEK cifrada

La clave de cifrado para el documento (DEK) se cifra mediante el mecanismo diferenciador de cada sistema. El archivo real siempre se cifra con AES-256-GCM, independientemente de la complejidad de la política. Esto implica que el **overhead sobre el fichero es constante** y ajeno a los atributos o ramas OR de la política.

---

## Sistema bilineal: CP-ABE (BSW07)

### Fundamentos (Matemáticas)

El sistema bilineal implementa el esquema **Ciphertext-Policy ABE de Bethencourt, Sahai y Waters** a través de la librería Charm-Crypto, operando sobre el grupo de emparejamiento bilineal de tipo A **SS512** (curva supersingular de 512 bits, grado de inmersión 2).

Un emparejamiento bilineal es una aplicación:

$$e: \mathbb{G}_1 \times \mathbb{G}_2 \to \mathbb{G}_T$$

con las propiedades de bilinealidad ($e(g^a, g^b) = e(g,g)^{ab}$), no degeneración y computabilidad eficiente. Esta estructura matemática permite que la **política quede embebida algebraicamente en el criptograma**, de modo que la verificación de cumplimiento de la política sucede implícitamente durante el descifrado, sin ramificaciones computacionales.

Explicación: con una clave convencional, abres exactamente el bloqueo para el que fue fabricada. Con el emparejamiento bilineal, en cambio, la clave de cada usuario es un conjunto de fragmentos matemáticos, uno por cada atributo que se le asigna (por ejemplo, «X» y «Y»). Cuando se intenta descifrar un documento, el sistema combina esos fragmentos siguiendo la estructura de la política y comprueba si el resultado encaja, sin buscar en ninguna lista de usuarios o revelar qué atributos concretos tiene el destinatario.

**Fases y complejidad computacional**
El sistema pasa por 4 fases bien diferenciadas, cada una con un perfil de coste distinto.

El **Setup** es la inicialización única del sistema. Se generan la clave pública maestra ($PK$) y la clave secreta maestra ($MSK$) calculando elementos dentro del grupo bilineal SS512. Su coste crece proporcionalmente al universo de atributos $|\mathcal{A}|$, y al ser una operación que se ejecuta una sola vez al arrancar el sistema, es asumible.

El **KeyGen** sucede cada vez que se registra un usuario nuevo. Por cada atributo que se le asigna, se calculan varios elementos de grupo mediante multiplicaciones y exponenciaciones bilineales. El tiempo crece linealmente con el número de atributos de cada usuario $k$, lo que lo hace manejable incluso para perfiles con más atributos.

El **Encrypt** parsea el árbol de la política y por cada atributo que aparece como hoja, calcula y almacena 2 elementos de grupo. El coste es proporcional al número de atributos distintos en la política $L$, no a un número de caminos posibles que la política admite; esto es lo que diferencia estructuralmente este sistema del iterativo.

El **Decrypt** es la operación más costosa en términos continuos. Por cada atributo que el usuario aporta para satisfacer la política, se ejecuta una operación de emparejamiento $e(\cdot,\cdot)$. En el grupo SS512 cada emparejamiento es significativamente, por lo que el descifrado es el diferenciador a favor de la iteración. El coste es proporcional a un número de atributos que participan en la verificación $m$.

### Tratamiento algebraico de OR

La clave del sistema bilineal es que **los operadores OR y AND de la política se codifican en el árbol** del criptograma, usando polinomios de secreto compartido de Shamir. El descifrado parsea el árbol evaluando qué hojas puede "abrir" el usuario con sus atributos. No se generan copias de la DEK por rama: existe **un único criptograma** independientemente de cuántos caminos alternativos admita la política.

El artículo de BSW07 contempla además puertas umbral generales t-de-n: un nodo umbral con $n$ hijos y umbral $t$ usa un polinomio de Shamir de grado $t-1$, de modo que cifrar una política t-de-n costaría $O(n)$ en lugar de $O\binom{n}{t}$. Sin embargo, la implementación concreta de Charm-Crypto (`abenc_bsw07.py`) solo soporta nodos AND (2-de-2) y OR (1-de-2) en su árbol (binario); no existe sintaxis de umbral en su parser. Por tanto, cualquier política t-de-n debe expresarse como DNF explícita antes de pasársela al sistema bilineal, lo que coloca a ambas implementaciones en igualdad de condiciones en el benchmark de umbrales: **el crecimiento combinatorio en los benchmarks de threshold no es una limitación de diseño de BSW07 sino una limitación de la implementación**.

**Seguridad**
BSW07 demuestra seguridad adaptativa bajo el **supuesto de decisión lineal (DLIN)** en el modelo de oráculo aleatorio. La formalidad garantiza que ningún adversario con capacidad polinomial puede distinguir un criptograma real de uno aleatorio sin tener los atributos que satisfagan la política, siempre que DLIN sea un problema difícil en el grupo bilineal empleado.

La propiedad más relevante en la práctica es la **resistencia a colusión**. Cada clave de usuario generada por KeyGen incorpora componentes aleatorios independientes, elegidos de nuevo para cada usuario. Esto impide que w usuarios con conjuntos de atributos complementarios combinen sus claves para construir un paso que ninguno debería tener por separado.

El criptograma no revela información sobre la política más que  su estructura de árbol, y no filtra quién está autorizado o cuántos destinatarios existen. Esta propiedad es especialmente relevante cuando la propia política es información confidencial.

---

## Sistema iterativo: PBKDF2 + AES-GCM

### Implementación

El sistema iterativo (`system_iterative.py`) simula el control por atributos usando **únicamente primitivas simétricas estándar**: derivación de claves con `PBKDF2-HMAC-SHA256` y cifrado con `AES-256-GCM`. No requiere emparejamientos bilineales/bibliotecas matemáticas especializadas.

**Estructura de claves:**

- `MSK`: 32 bytes aleatorios, persistidos en disco.
- `SK_usuario[attr]`: clave AES de 32 bytes derivada de `PBKDF2(MSK || attr_name, salt_fijo, iter=1000)`.

El sistema convierte la política a su **Forma Normal Disyuntiva (DNF)**: una lista de combinaciones, donde cada combinación es una secuencia de atributos que deben cumplirse simultáneamente (AND). El OR entre combinaciones se resuelve **cifrando una copia de la DEK por cada rama**:

DEK cifrada para rama_1 = AES(SK[A]) ∘ AES(SK[B])   ← "A AND B"
DEK cifrada para rama_2 = AES(SK[C]) ∘ AES(SK[D])   ← "C AND D"
...
DEK cifrada para rama_r = AES(SK[X1]) ∘ ... ∘ AES(SK[Xn])

El criptograma final almacena **todas las DEKs cifradas** y el receptor busca la primera rama que sus atributos le permiten descifrar.

**Fases y complejidad computacional**
El sistema también pasa por 4 fases, pero con un perfil de coste que cambia al bilineal.

El **Setup** es trivial: basta con generar 32 bytes aleatorios que actuarán como clave maestra y guardarlos en disco. No hay aritmética de grupo o curvas elípticas; la operación es prácticamente instantánea.

El **KeyGen** deriva, para cada atributo asignado al usuario, una clave AES de 32 bytes aplicando PBKDF2-HMAC-SHA256 con 1000 (solo en comparación de rendimiento) iteraciones sobre la clave maestra y el nombre del atributo. El coste crece linealmente con el número de atributos $k$, y al ser PBKDF2 mucho más rápido que las exponenciaciones bilineales, esta fase es más ágil que su equivalente en el sistema bilineal.

El **Encrypt** es donde hay más factor diferenciador a favor del emparejamiento bilineal. La política se convierte primero a su DNF (una lista de todas las combinaciones AND que la satisfacen). Por cada combinación resultante, la DEK se cifra en capas sucesivas, una por atributo. Si la política tiene más alternativas OR, el trabajo se multiplica directamente: 10 ramas implican 10 DEKs cifradas, 100 ramas implican 100. El coste total es la suma de los tamaños de todas las ramas.

El **Decrypt** es, en cambio, más eficiente: el receptor localiza la primera rama que sus atributos le permiten descifrar y deshace las capas AES en orden inverso. Solo se procesa esa rama, sin importar cuántas otras existan en el criptograma. El coste es proporcional únicamente a un número de atributos de la rama satisfecha.

El problema fundamental es el crecimiento de $r$ con políticas de umbral. Para una política **t-de-n** (cualquier subconjunto de $t$ atributos de un universo de $n$ es válido):

$$r = \binom{n}{t}$$

Para valores mínimos de $n$ y $t$ el número de ramas es manejable y el sistema completa sin problema: con $t=2$ de 4 se generan 6 ramas, con $t=2$ de 6 son 15, con $t=3$ de 8 son 56 y con $t=4$ de 8 son 70. A partir de $t=5$ de 10, con 252 ramas y 1260 operaciones totales de clave, completando aún en el límite establecido pero en tiempos ya impracticables (~200 ms). Cada rama añade una DEK cifrada independiente al fichero, por lo que el tamaño del criptograma crece junto al número de ramas.

El límite `MAX_A_LIMIT = 10000` impuesto en `system_iterative.py` es artificial: en un entorno real sin él, el sistema intentaría generar y almacenar cientos de DEKs cifradas, haciendo el cifrado impracticable tanto en tiempo como en el fichero.

El sistema ABE **no tiene este inconveniente**: en BSW07, cualquier política monotónica se representa en el árbol sin ramificación de DEKs, y el coste de cifrado es $O(L)$ donde $L$ es el número de hojas del árbol, no el número de caminos posibles.

**Seguridad**
El sistema iterativo presenta vulnerabilidades estructurales que ningún ajuste de límites puede evitar.

El **OR como cifrado múltiple** expone la política y multiplica las superficies de ataque. Cada rama OR es una DEK cifrada independiente almacenada en el fichero. Un atacante que obtenga el criptograma puede contar cuántas ramas existen, inferir la estructura aproximada de la política y atacar cada rama de forma aislada. En CP-ABE el OR es algebraico: no hay ramas separadas que identificar/atacar individualmente.

La **formalización** es la limitación. El sistema iterativo no tiene formalidad respecto a ningún problema computacional. Si un atacante obtiene las claves de atributo de 2 usuarios distintos puede intentar combinarlas para construir el paso a una combinación que ninguno de los 2 debería tener individualmente. BSW07 demuestra formalmente bajo el supuesto de decisión lineal (DLIN) que esto es computacionalmente imposible: cada clave generada incorpora componentes aleatorios independientes por usuario que impiden la recombinación.

El **criptograma** con la complejidad de la política no es solo un problema de rendimiento sino también de confidencialidad: el fichero cifrado revela información sobre cuántas entidades están autorizadas y cómo se organiza la política, filtrando metadatos.

---

## Entorno de ejecución

Las mediciones se realizaron en un contenedor Docker basado en **Ubuntu 22** ejecutado sobre Windows 11 con WSL2.
La librería **PBC 0.5.14** se ha compilado desde con los flags `-O3 -march=native`, y **Charm-Crypto** se instaló desde su repositorio oficial sobre un entorno virtual Python 3. El grupo bilineal utilizado es **SS512** (curva supersingular de tipo A, campo de 512 bits, grado de inmersión 2).

---

## Análisis comparativo de rendimiento

Análisis comparativo de rendimiento: políticas con distinta densidad de OR, overhead por fichero, umbrales t-de-n, cifrado multiusuario y exhaustivo sobre todas las combinaciones AND/OR (universo requerido) `{D, C, S, R}`. Los resultados cubren las fases criptográficas (Setup, KeyGen, Encrypt, Decrypt) sin I/O de disco (Benchmark).

### Referencia

```text
--- Comparación de rendimiento: Políticas (1-6)

Fase / Caso               | CP-ABE con emparejamiento bilineal   | CP-ABE iterativo                    
-------------------------------------------------------------------------------------------------------
Setup (Inicialización)    |                            0.128983s |                            0.009283s
-------------------------------------------------------------------------------------------------------
Política 1:
  KeyGen                  |                            0.047116s |                            0.006017s
  Encrypt                 |                            0.009995s |                            0.001703s
  Decrypt                 |                            0.040285s |                            0.001017s
-------------------------------------------------------------------------------------------------------
Política 2 (OR×1):
  KeyGen                  |                            0.053246s |                            0.006986s
  Encrypt                 |                            0.015029s |                            0.001302s
  Decrypt                 |                            0.039809s |                            0.000600s
-------------------------------------------------------------------------------------------------------
Política 3 (OR×3):
  KeyGen                  |                            0.071890s |                            0.007322s
  Encrypt                 |                            0.032874s |                            0.009261s
  Decrypt                 |                            0.048714s |                            0.000740s
-------------------------------------------------------------------------------------------------------
Política 4 (OR×8):
  KeyGen                  |                            0.088883s |                            0.009225s
  Encrypt                 |                            0.056658s |                            0.352823s
  Decrypt                 |                            0.054042s |                            0.000902s
-------------------------------------------------------------------------------------------------------
Política 5 (OR×8):
  KeyGen                  |                            0.089661s |                            0.029906s
  Encrypt                 |                            0.052481s |                            0.315805s
  Decrypt                 |                            0.051684s |                            0.000950s
-------------------------------------------------------------------------------------------------------
Política 6 (OR×5):
  KeyGen                  |                            0.060781s |                            0.027496s
  Encrypt                 |                            0.075563s |                            0.004451s
  Decrypt                 |                            0.048079s |                            0.000759s
-------------------------------------------------------------------------------------------------------

--- Overhead ABE vs. fichero
    Política: (Alfa AND Beta)
    (El coste ABE cifra solo la clave — AES cifra el contenido, su overhead es constante)
------------------------------------------------------------------------------------------
Tamaño     |      Enc bilineal |     Enc iterativo |      Dec bilineal |     Dec iterativo
------------------------------------------------------------------------------------------
100 B      |         0.008870s |         0.000942s |         0.039714s |         0.000799s
10 KB      |         0.009329s |         0.000853s |         0.039728s |         0.000703s
1 MB       |         0.016753s |         0.009968s |         0.054774s |         0.007493s

--- Benchmark: Threshold (t-de-n)
    Política = OR de todas las combinaciones de t atributos tomados de un n.
    El número de ramas OR crece como C(n,t) — exponencial para el sistema iterativo.

------------------------------------------------------------------------------------------------------------
Caso                 |  Ramas OR |     Enc bilineal |    Enc iterativo |     Dec bilineal |    Dec iterativo
------------------------------------------------------------------------------------------------------------
t=2 de n=4           |         6 |        0.039003s |        0.002437s |        0.041691s |        0.000707s
t=2 de n=6           |        15 |        0.094783s |        0.005335s |        0.045921s |        0.000809s
t=3 de n=6           |        20 |        0.186036s |        0.010107s |        0.053307s |        0.000925s
t=3 de n=8           |        56 |        0.514907s |        0.027070s |        0.075971s |        0.001614s
t=4 de n=8           |        70 |        0.852765s |        0.045471s |        0.100702s |        0.002429s
t=4 de n=10          |       210 |        2.574856s |        0.135743s |        0.218041s |        0.005525s
t=5 de n=10          |       252 |        3.919271s |        0.206850s |        0.324836s |        0.008373s

--- Benchmark: Un cifrado, múltiples destinatarios
    Ventaja estructural de CP-ABE: el emisor cifra UNA sola vez con una política.
    Cualquier usuario con atributos que satisfagan la política puede descifrar.

  Política : ((Alfa AND Beta) OR (Charlie AND Delta))
  Encrypt bilineal  (×1): 0.015973s
  Encrypt iterativo (×1): 0.001128s

  Usuario                | Atributos              |  Esperado |       Bilineal |      Iterativo
  ---------------------------------------------------------------------------------------------
  user_alfa_beta         | ['Alfa', 'Beta']       |        SI |      0.043773s |      0.001005s
  user_charlie_delta     | ['Charlie', 'Delta']   |        SI |      0.043340s |      0.000585s
  user_denegado          | ['Alfa', 'Delta']      |  DENEGADO |     DENEGADO ✓ |     DENEGADO ✓

--- Benchmark: Todas las combinaciones AND/OR del universo requerido {D, C, S, R}
    AND puro · OR puro · mixtos AND-OR y OR-AND para tamaños 1 a 4.
    Columna OR = número de operadores OR en la política.

=================================================================================================================================
  Política                           | OR  | User-attrs             | Enc Bilineal | Enc Iterativo | Dec Bilineal | Dec Iterativo
=================================================================================================================================
---------------------------------------------------------------------------------------------------------------------------------
  1
---------------------------------------------------------------------------------------------------------------------------------
  D                                  |  0  | ['D']                  |    0.007259s |    0.000744s |    0.039801s |    0.000820s
  C                                  |  0  | ['C']                  |    0.005998s |    0.000660s |    0.039246s |    0.000696s
  S                                  |  0  | ['S']                  |    0.007451s |    0.000762s |    0.049690s |    0.000746s
  R                                  |  0  | ['R']                  |    0.006478s |    0.000620s |    0.040692s |    0.000621s
---------------------------------------------------------------------------------------------------------------------------------
  AND/OR puros
---------------------------------------------------------------------------------------------------------------------------------
  (D AND C)                          |  0  | ['D', 'C']             |    0.009650s |    0.000704s |    0.045553s |    0.000655s
  (D OR C)                           |  1  | ['D']                  |    0.010238s |    0.000863s |    0.039513s |    0.000659s
  (D AND S)                          |  0  | ['D', 'S']             |    0.010075s |    0.000832s |    0.041662s |    0.000647s
  (D OR S)                           |  1  | ['D']                  |    0.009557s |    0.000660s |    0.042973s |    0.000971s
  (D AND R)                          |  0  | ['D', 'R']             |    0.009810s |    0.001042s |    0.040818s |    0.000606s
  (D OR R)                           |  1  | ['D']                  |    0.010489s |    0.000903s |    0.039966s |    0.000643s
  (C AND S)                          |  0  | ['C', 'S']             |    0.009911s |    0.000655s |    0.040825s |    0.000601s
  (C OR S)                           |  1  | ['C']                  |    0.009301s |    0.000674s |    0.039154s |    0.000586s
  (C AND R)                          |  0  | ['C', 'R']             |    0.009843s |    0.000742s |    0.040857s |    0.000571s
  (C OR R)                           |  1  | ['C']                  |    0.009632s |    0.000681s |    0.040220s |    0.000700s
  (S AND R)                          |  0  | ['S', 'R']             |    0.010318s |    0.000881s |    0.041515s |    0.000713s
  (S OR R)                           |  1  | ['S']                  |    0.009338s |    0.000771s |    0.039875s |    0.000673s
  (D AND C AND S)                    |  0  | ['D', 'C', 'S']        |    0.012772s |    0.000882s |    0.042975s |    0.000780s
  (D OR C OR S)                      |  2  | ['D']                  |    0.012629s |    0.000919s |    0.040459s |    0.000610s
  (D AND C AND R)                    |  0  | ['D', 'C', 'R']        |    0.012807s |    0.000872s |    0.042900s |    0.000611s
  (D OR C OR R)                      |  2  | ['D']                  |    0.012955s |    0.000928s |    0.040651s |    0.000602s
  (D AND S AND R)                    |  0  | ['D', 'S', 'R']        |    0.012792s |    0.001006s |    0.046111s |    0.000912s
  (D OR S OR R)                      |  2  | ['D']                  |    0.012537s |    0.001005s |    0.040572s |    0.000686s
  (C AND S AND R)                    |  0  | ['C', 'S', 'R']        |    0.012614s |    0.000872s |    0.042521s |    0.000750s
  (C OR S OR R)                      |  2  | ['C']                  |    0.013111s |    0.000912s |    0.039772s |    0.000651s
  (D AND C AND S AND R)              |  0  | ['D', 'C', 'S', 'R']   |    0.016027s |    0.001093s |    0.043756s |    0.000584s
  (D OR C OR S OR R)                 |  3  | ['D']                  |    0.015159s |    0.001064s |    0.039616s |    0.000598s
---------------------------------------------------------------------------------------------------------------------------------
  3 — mixtos (AND-OR / OR-AND)
---------------------------------------------------------------------------------------------------------------------------------
  ((D AND C) OR S)                   |  1  | ['D', 'C']             |    0.012645s |    0.001410s |    0.044254s |    0.000752s
  (D AND (C OR S))                   |  1  | ['D', 'C']             |    0.012359s |    0.001002s |    0.041287s |    0.000639s
  ((D AND C) OR R)                   |  1  | ['D', 'C']             |    0.013044s |    0.000991s |    0.041404s |    0.000752s
  (D AND (C OR R))                   |  1  | ['D', 'C']             |    0.013831s |    0.000977s |    0.041854s |    0.000658s
  ((D AND S) OR R)                   |  1  | ['D', 'S']             |    0.012841s |    0.000837s |    0.042051s |    0.000670s
  (D AND (S OR R))                   |  1  | ['D', 'S']             |    0.012680s |    0.001129s |    0.041219s |    0.000564s
  ((C AND S) OR R)                   |  1  | ['C', 'S']             |    0.012422s |    0.001254s |    0.041408s |    0.000693s
  (C AND (S OR R))                   |  1  | ['C', 'S']             |    0.014407s |    0.001077s |    0.043539s |    0.000669s
---------------------------------------------------------------------------------------------------------------------------------
  4 — mixtos
---------------------------------------------------------------------------------------------------------------------------------
  ((D AND C) OR (S AND R))           |  1  | ['D', 'C']             |    0.015433s |    0.001216s |    0.042182s |    0.000572s
  ((D OR C) AND (S OR R))            |  2  | ['D', 'S']             |    0.016662s |    0.001789s |    0.041522s |    0.000689s
  (((D AND C) AND S) OR R)           |  1  | ['D', 'C', 'S']        |    0.017193s |    0.001587s |    0.044812s |    0.000719s
  (D AND ((C OR S) AND R))           |  1  | ['D', 'C', 'R']        |    0.015321s |    0.001325s |    0.043268s |    0.000722s
  ((D OR C) OR (S AND R))            |  2  | ['S', 'R']             |    0.016087s |    0.001060s |    0.041941s |    0.000644s
  ((D AND (C OR S)) OR R)            |  2  | ['D', 'C']             |    0.015504s |    0.001481s |    0.041958s |    0.000641s
=================================================================================================================================
```

Los tiempos se han medido con `time.perf_counter()` para cada operación criptográfica de forma aislada.

### Rendimiento

**Setup.** La inicialización del sistema bilineal tarda 0.1 s frente a los 0.01 s del sistema iterativo, una diferencia de más de 10 veces que proviene de las exponenciaciones en SS512 para 16 atributos, en este caso. Al ejecutarse una única vez al arrancar, no es representativo en ningún caso de la implementación.

**AND.** El sistema iterativo es entre 10 y 15 veces más rápido en cifrado y hasta 50 veces en descifrado. Para la política más simple,  el bilineal necesita ~10 ms de cifrado y ~40 ms de descifrado; el iterativo, ~1 ms y menos de 1 ms respectivamente. El descifrado bilineal está dominado por los emparejamientos bilineales, uno por atributo participante, operaciones costosas en SS512 independientemente de la política.

**OR.** El impacto sobre el sistema iterativo no depende del número de operadores OR en la expresión sino de su posición en el árbol.

Cuando los OR están entre grupos AND completos (OR de nivel superior), la DNF crece linealmente: cada rama OR añade una copia más de la DEK. La Política 6 tiene 5 operadores OR pero son la unión de 6 grupos AND-de-4-atributos → solo 6 ramas DNF × 4 atributos = 24 operaciones → cifrado iterativo de 5 ms, inferior a 75 ms.

Cuando los OR están dentro de grupos AND (entre atributos individuales), la DNF se expande multiplicativamente. Las Políticas 4 y 5 tienen 8 operadores OR de ese tipo → la DNF genera ~256 ramas × ~8 atributos cada una → cifrado iterativo de 310–350 ms, mientras el bilineal tarda 50 ms. El bilineal es aquí aproximadamente 6 veces más rápido.

El sistema bilineal es inmune a esta distinción: OR y AND se codifican en el árbol y el cifrado procesa cada hoja exactamente una vez. El descifrado iterativo siempre es eficiente (< 1 ms), ya que el receptor solo procesa la primera rama que sus atributos satisfacen.

### Overhead por fichero

Para 100 B y 10 KB los tiempos son prácticamente idénticos dentro de cada sistema, lo que confirma que el coste lo determina la operación ABE sobre la DEK y no el cifrado sobre el contenido. Para 1 MB aparece el overhead de AES-256-GCM sobre el megabyte. Aún así, en ningún caso el tamaño del fichero es el factor limitante.

### Benchmark: Threshold (t-de-n)

Ambas implementaciones expanden la política a DNF explícita por la limitación de Charm-Crypto, ambas escalan como $O\binom{n}{t} \cdot t$. La ratio de tiempos entre sistemas es estable sobre 18–20× (a favor de la iteración) desde t=2, n=4 hasta t=5, n=10, lo que confirma la misma complejidad asintótica con distinta constante de coste por operación. A partir de t=4, n=10 (210 ramas) los tiempos alcanzan 2.6 s y 0.13 s respectivamente, haciendo ambos impracticables a mayor escala, aunque como se ha comentado previamente, en el sistema bilineal, esto se debe a la implementación en el parser.

El descifrado bilineal también escala con el árbol: aunque el usuario solo aporte los $t$ atributos mínimos. La causa es que la verificación debe parsear el árbol completo para calcular los coeficientes de Lagrange antes. El descifrado iterativo, en cambio, crece solo con $t$ (el número de atributos de la rama satisfecha, no el número total de ramas).

### Benchmark: Un cifrado, múltiples destinatarios

El usuario sin atributos suficientes es denegado en ambos sistemas. El iterativo logra el escenario multiusuario almacenando 2 DEK cifradas en el mismo fichero, una por rama OR; el bilineal lo resuelve con un único criptograma algebraico. Esta diferencia no es visible con N=2 grupos, pero escala: en el sistema bilineal, añadir un grupo más a la política incorpora los atributos nuevos sin modificar el criptograma; en el iterativo cada grupo adicional añade una DEK cifrada en el fichero y lo proporcional en el cifrado.

### Benchmark: {D, C, S, R}

Se ejecutan todas las políticas posibles sobre los 4 atributos {D, C, S, R} para tamaños 1 a 4, mezclando AND puro, OR puro y combinaciones híbridas.

**Para el sistema bilineal, AND y OR cuestan prácticamente lo mismo.** `(D AND C AND S)` tarda 10 ms de cifrado y 40 ms de descifrado; `(D OR C OR S)` tarda 10 ms y 40 ms aproximadamente. La razón es que el cifrado procesa cada hoja exactamente una vez, y `(D AND C AND S)` y `(D OR C OR S)` tienen las mismas 3 hojas. El operador lógico que las conecta no altera el número de exponenciaciones bilineales necesarias.

**Para el sistema iterativo, lo que determina el coste es el número total de operaciones**, que es la suma de los tamaños de todas las ramas DNF. Para `(D AND C AND S)` hay 1 rama de 3 atributos = 3 operaciones; para `(D OR C OR S)` hay 3 ramas de 1 atributo = también 3 operaciones. Por eso los tiempos son análogos (~0.9 ms frente a ~0.9 ms). La divergencia aparece con los mixtos: `((D OR C) AND (S OR R))` se expande a 4 ramas de 2 atributos = 8 operaciones → 1.80 ms, mientras que `((D AND C) OR (S AND R))` produce solo 2 ramas de 2 = 4 operaciones → 1.20 ms. El número de operadores OR en la expresión no predice el coste; lo predice la cardinalidad de la DNF resultante.

El sistema bilineal es agnóstico a la estructura lógica de la política (AND/OR, plana o anidada) dentro de los límites, a la vez que en el sistema iterativo, el diseño de la política tiene un impacto directo y predecible en el tiempo de cifrado.

---

## Ventajas y desventajas

### Sistema bilineal

La mayor ventaja es que **la política es una estructura algebraica**, no una lista de claves. Gracias a los polinomios de secreto compartido de Shamir, los operadores AND y OR quedan codificados en el criptograma, en forma de árbol y el descifrado los evalúa implícitamente. Esto significa que añadir alternativas a la política no genera copias adicionales de la clave: el cifrado siempre procesa cada atributo exactamente una vez, independientemente de cuántos caminos alternativos admita la política.

Esta propiedad hace que el sistema sea **multiusuario**: el emisor cifra una única vez con una política, y cualquier destinatario cuyos atributos la satisfagan puede descifrar de forma independiente, sin que el emisor tenga que conocer a los destinatarios ni preparar un criptograma distinto para cada uno.

La mayor desventaja es el **coste de descifrado**. Cada atributo que participa en la verificación requiere ejecutar una operación de emparejamiento bilineal sobre el grupo SS512, que es intrínsecamente costosa. Esta operación domina el tiempo de descifrado y lo hace significativamente más lento que su equivalente iterativo, con independencia de la complejidad de la política. Además, el setup no es instantáneo: generar los parámetros públicos exige varias exponenciaciones de grupo, lo que lo hace considerablemente más lento que la inicialización iterativa, aunque al tratarse de una operación única, su impacto real es nulo.

Existe además una **limitación práctica de la implementación** como se ha mencionado antes: Charm-Crypto solo soporta nodos AND y OR binarios en su parser. Políticas de umbral t-de-n, que el artículo BSW07 podría manejar en tiempo lineal, deben expandirse a DNF explícita antes de pasárselas, lo que neutraliza esa ventaja teórica y sitúa a ambas implementaciones en igualdad de condiciones en ese escenario concreto (término de rendimiento).

---

### Sistema iterativo

La ventaja inmediata es su **portabilidad y simplicidad operativa**. No requiere librerías matemáticas especializadas, curvas elípticas o compilación de dependencias externas; funciona en cualquier entorno donde esté disponible Python estándar. El setup es trivial, el registro de usuarios es rápido, y el descifrado es extremadamente eficiente porque el receptor localiza la primera rama que sus atributos satisfacen y procesa únicamente esa, sin importar cuántas otras existan en el criptograma, esto sobre la implementación realizada.

La estructura falla en el cifrado, cuando la política contiene operadores OR. El sistema convierte la política a su DNF y cifra una copia independiente de la clave por cada rama resultante. Cuando los OR están entre grupos AND de nivel superior la expansión es lineal y el impacto es manejable (término de rendimiento). Sin embargo, cuando los OR conectan atributos individuales dentro de grupos AND, la DNF crece multiplicativamente: cada OR adicional en esa posición puede doblar el número de ramas, haciendo que el cifrado se vuelva impracticable rápidamente.

---

## Conclusión

El sistema iterativo cumple la función establecida: demostrar con primitivas estándar y código comprensible qué significa controlar por atributos, y servir de referencia de rendimiento. Para ficheros individuales con políticas AND simples es funcional. Aún así su diseño no escala: la explosión combinatoria en OR internos a pesar de la optimización hardware y la ausencia de seguridad formal lo descalifican como solución en cualquier contexto donde la política sea compleja, los destinatarios sean múltiples o los datos sean sensibles.

El sistema bilineal lo resuelve forma simultánea y con garantías demostrables. A cambio de coste en el descifrado y la dependencia de una pila criptográfica especializada. Ese coste es fijo por atributo participante y predecible; no crece con la complejidad de la política o con el número de destinatarios. En un sistema real, el descifrado es una vez por paso, por lo que la latencia es asumible.

La decisión no es técnica sino de requisitos. Si el entorno es controlado, las políticas son AND puros y la portabilidad prima sobre la seguridad formal, el iterativo es suficiente. Si la política puede incluir OR, los destinatarios no son conocidos en el momento o la seguridad necesita ser justificable ante terceros con garantías de confidencialidad, la impelementación de CP-ABE bilineal es la única opción razonable de las 2.
