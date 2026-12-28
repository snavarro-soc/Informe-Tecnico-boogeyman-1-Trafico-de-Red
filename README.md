# Informe Técnico de Análisis de Red — Laboratorio Boogeyman 1 (Tarea 4: Network)
Metodología y bitácora personal en primera persona para resolver el Laboratorio Boogeyman 1 — Tarea 4 (Network / Análisis de Tráfico de Red) en TryHackMe. Incluye preguntas en español, comandos y filtros destacados, flujo Wireshark/Linux/KeePass y el razonamiento del analista detrás de cada hallazgo.
# 📘 Informe Técnico de Análisis de Red — Laboratorio Boogeyman 1 (Tarea 4: Network)

![TryHackMe](https://img.shields.io/badge/TryHackMe-SOC_Level_1-0969DA?style=for-the-badge)
![Laboratorio](https://img.shields.io/badge/Laboratorio-Boogeyman_1-1A7F37?style=for-the-badge)
![Tarea](https://img.shields.io/badge/Tarea_4-Network_Traffic_Analysis-0550AE?style=for-the-badge)
![Estado](https://img.shields.io/badge/Estado-Completado-2DA44E?style=for-the-badge)

**Autor:** Sebastián Navarro M. (`snavarro-soc`)  
**Plataforma:** TryHackMe — Ruta SOC Level 1  
**Herramientas utilizadas:** Wireshark (GUI), `tshark`, `xxd`, KeePassXC / KeePass2  

> [!NOTE]
> **Sobre el enfoque de este repositorio:** Esta bitácora documenta mi **metodología personal en primera persona** para resolver la **Tarea 4 (Network / Análisis de Tráfico de Red)** del laboratorio *Boogeyman 1*. No busca ser solo una lista de respuestas, sino una guía práctica y un recordatorio técnico para replicar el proceso completo poniendo foco en el **razonamiento del analista** detrás de cada pregunta, filtro y comando.

---

## 🔹 Tabla de contenidos

1. [Pregunta 1 — Protocolo o canal utilizado por el atacante](#pregunta-1--protocolo-o-canal-utilizado-por-el-atacante)
2. [Pregunta 2 — Dominio sospechoso de las consultas maliciosas](#pregunta-2--dominio-sospechoso-de-las-consultas-maliciosas)
3. [Pregunta 3 — Archivo exfiltrado mediante consultas DNS](#pregunta-3--archivo-exfiltrado-mediante-consultas-dns)
4. [Pregunta 4 — Contraseña maestra del archivo exfiltrado](#pregunta-4--contraseña-maestra-del-archivo-exfiltrado)
5. [Pregunta 5 — Número de tarjeta de crédito almacenado en la bóveda](#pregunta-5--número-de-tarjeta-de-crédito-almacenado-en-la-bóveda)
6. [Flujo estándar paso a paso (Pregunta 5): Wireshark vs. Terminal Linux vs. KeePass](#flujo-estándar-paso-a-paso-pregunta-5)
7. [Resumen de artefactos e indicadores (IOCs)](#resumen-de-artefactos-e-indicadores-iocs)
8. [Conclusión y aprendizaje](#conclusión-y-aprendizaje)

---

## 🔵 Pregunta 1 — Protocolo o canal utilizado por el atacante

> [!NOTE]
> **Pregunta:** ¿Qué protocolo o servicio utilizó el atacante para comunicarse con el servidor de comando y control o exfiltrar información fuera de la red?

### Razonamiento del analista

Cuando abro una captura de red (`.pcapng`) de un incidente, no busco a ciegas entre miles de paquetes. Primero necesito identificar qué canales salen hacia dominios externos inusuales o generan patrones anómalos, como tráfico HTTP POST sospechoso o subdominios largos codificados dentro de consultas DNS.

### Procedimiento y comandos

**Entorno:** Wireshark (Interfaz gráfica)

Aplico el siguiente filtro para aislar las consultas DNS salientes dirigidas al dominio sospechoso identificado en el tráfico:

```text
dns.qry.name contains "bpakcaging.xyz" and dns.flags.response == 0
```

> [!IMPORTANT]
> **Respuesta:** **DNS** (para la exfiltración del archivo) y **HTTP** (para la extracción de artefactos previos y el envío de datos de `plum.sqlite`).

> [!TIP]
> **Importancia / Para qué sirve este dato:** Detectar el canal de salida me permite entender qué técnica usó el atacante para evadir controles perimetrales —por ejemplo, firewalls que bloquean puertos no estándar pero dejan pasar DNS y HTTP— y definir reglas concretas de detección o bloqueo en el SIEM y el firewall.

---

## 🔵 Pregunta 2 — Dominio sospechoso de las consultas maliciosas

> [!NOTE]
> **Pregunta:** ¿Cuál es el dominio sospechoso al que se realizaron las consultas maliciosas desde el equipo comprometido?

### Razonamiento del analista

Al revisar las consultas DNS en la captura, busco dominios con nombres poco comunes o errores tipográficos intencionales (*typosquatting*) que no correspondan a servicios legítimos de la empresa ni a la infraestructura de nube.

### Procedimiento y comandos

**Entorno:** Wireshark (Interfaz gráfica)

Filtro las consultas DNS salientes excluyendo el ruido de infraestructura interna para aislar el dominio controlado por el atacante:

```text
dns.flags.response == 0 and !(dns.qry.name contains "amazonaws.com") and !(dns.qry.name contains "compute.internal")
```

> [!IMPORTANT]
> **Respuesta:** `bpakcaging.xyz`

> [!TIP]
> **Importancia / Para qué sirve este dato:** Este dominio es un **Indicador de Compromiso (IOC)** crítico. Sirve para bloquear la comunicación en el servidor DNS interno o firewall, realizar búsquedas retrospectivas en los logs de toda la red para verificar si otros equipos lo resolvieron y dimensionar el alcance real del incidente.

---

## 🔵 Pregunta 3 — Archivo exfiltrado mediante consultas DNS

> [!NOTE]
> **Pregunta:** ¿Qué archivo fue exfiltrado mediante consultas DNS?

### Razonamiento del analista

En la captura observo múltiples consultas DNS hacia subdominios compuestos por cadenas hexadecimales dirigidas a `bpakcaging.xyz`. Al concatenar los primeros bytes, necesito identificar la firma mágica (*magic bytes*) del encabezado para determinar con exactitud qué tipo de archivo salió de la red.

### Procedimiento y comandos

**Entorno:** Wireshark (Interfaz gráfica)

Filtro únicamente las consultas DNS salientes que transportan fragmentos en hexadecimal, descartando los subdominios legítimos de descarga o CDN (`files` y `cdn`):

```text
dns.qry.name contains "bpakcaging.xyz" and dns.flags.response == 0 and !(dns.qry.name contains "files") and !(dns.qry.name contains "cdn")
```

Al revisar el inicio del payload concatenado en hexadecimal, aparece la siguiente firma de archivo:

```text
03 d9 a2 9a
```

> [!IMPORTANT]
> **Respuesta:** `protected_data.kdbx` (base de datos cifrada de contraseñas de **KeePass 2.x**).

> [!TIP]
> **Importancia / Para qué sirve este dato:** Identificar el tipo de archivo exfiltrado define la gravedad del impacto. Aquí no salió un texto plano cualquiera, sino una bóveda completa de contraseñas (`KDBX`), lo que obliga a asumir el compromiso potencial de todas las credenciales y datos sensibles almacenados en su interior.

---

## 🔵 Pregunta 4 — Contraseña maestra del archivo exfiltrado

> [!NOTE]
> **Pregunta:** ¿Cuál es la contraseña utilizada para desbloquear el archivo exfiltrado?

### Razonamiento del analista

Un archivo `.kdbx` está cifrado, por lo que reconstruirlo desde la red no basta para leer su contenido: necesito encontrar la contraseña maestra. Si el atacante tuvo acceso al equipo, es habitual que haya revisado notas locales —como *Sticky Notes* de Windows, cuya base de datos es `plum.sqlite`— y enviado esa información por HTTP hacia su servidor.

### Procedimiento y comandos

**Entorno:** Wireshark (Interfaz gráfica)

Filtro el tráfico HTTP saliente mediante peticiones `POST` para inspeccionar los datos que el equipo comprometido envió al servidor del atacante:

```text
http.request.method == "POST"
```

> [!IMPORTANT]
> **Respuesta:** `%p9³!lL^Mz47E2GaT^y`

> [!TIP]
> **Importancia / Para qué sirve este dato:** Esta credencial permite confirmar de forma fehaciente la apertura de la bóveda durante la investigación forense. Desde el enfoque defensivo, deja en evidencia el riesgo crítico de almacenar contraseñas maestras en texto plano en herramientas locales como *Sticky Notes*.

---

## 🔵 Pregunta 5 — Número de tarjeta de crédito almacenado en la bóveda

> [!NOTE]
> **Pregunta:** ¿Cuál es el número de tarjeta de crédito almacenado en el archivo exfiltrado?

### Razonamiento del analista

No puedo leer un archivo `.kdbx` exportando un solo paquete desde Wireshark, porque el atacante lo dividió en decenas de consultas DNS. La forma más confiable y reproducible de llegar a la respuesta es automatizar la extracción con `tshark`, transformar la cadena hexadecimal en un archivo binario real con `xxd` y abrir la bóveda en KeePass con la contraseña obtenida en la Pregunta 4.

### Procedimiento y comandos

**Entorno:** Terminal de Linux

**Paso 1 —** Extraigo todos los subdominios hexadecimales en orden, elimino duplicados y los concateno en un único archivo de texto:

```bash
tshark -r capture.pcapng -Y 'dns.qry.name contains "bpakcaging.xyz" and dns.flags.response == 0 and !(dns.qry.name contains "files") and !(dns.qry.name contains "cdn")' -T fields -e dns.qry.name | cut -d '.' -f 1 | uniq | tr -d '\n' > archivo_hex.txt
```

**Paso 2 —** Convierto la cadena hexadecimal a su archivo binario original `.kdbx`:

```bash
xxd -r -p archivo_hex.txt protected_data.kdbx
```

**Paso 3 —** Abro la bóveda cifrada con KeePass e ingreso la contraseña maestra `%p9³!lL^Mz47E2GaT^y`:

```bash
keepassxc protected_data.kdbx
```

> [!IMPORTANT]
> **Respuesta:** `4024007128269551`

> [!TIP]
> **Importancia / Para qué sirve este dato:** Confirmar con precisión qué información fue exfiltrada permite cuantificar el impacto financiero, legal y de cumplimiento normativo (como **PCI-DSS** al tratarse de datos de tarjetas de pago). Este hallazgo define si corresponde activar notificaciones obligatorias y la rotación inmediata de credenciales y medios de pago.

---

## 🟢 Flujo estándar paso a paso (Pregunta 5)

Esta sección resume exactamente **en qué programa estoy trabajando** en cada etapa para que pueda replicar el procedimiento sin confusiones al enfrentarme a un caso similar de exfiltración DNS.

### 💻 1. En Wireshark (Interfaz gráfica — solo mirar y comprobar)

```text
dns.qry.name contains "bpakcaging.xyz" and dns.flags.response == 0 and !(dns.qry.name contains "files") and !(dns.qry.name contains "cdn")
```

* **Objetivo:** Validar visualmente que estoy capturando las consultas DNS salientes que llevan los fragmentos hexadecimales. Aquí **no** exporto paquetes individuales; únicamente compruebo que el filtro sea el correcto antes de pasar a la terminal.

### ⚙️ 2. En la Terminal de Linux (Línea de comandos — unir y reconstruir)

**Comando 1 — Extraer y concatenar los trozos hexadecimales:**

```bash
tshark -r capture.pcapng -Y 'dns.qry.name contains "bpakcaging.xyz" and dns.flags.response == 0 and !(dns.qry.name contains "files") and !(dns.qry.name contains "cdn")' -T fields -e dns.qry.name | cut -d '.' -f 1 | uniq | tr -d '\n' > archivo_hex.txt
```

**Comando 2 — Convertir el texto hexadecimal en un archivo real `.kdbx`:**

```bash
xxd -r -p archivo_hex.txt protected_data.kdbx
```

### 🧩 3. En KeePass (Gestor de contraseñas — abrir la bóveda cifrada)

```bash
keepassxc protected_data.kdbx
```

*(También puede ejecutarse con `keepass2 protected_data.kdbx`, según la versión instalada en el entorno Linux).*

> [!TIP]
> **Verificación final:** Cuando KeePass solicita la contraseña maestra, ingreso `%p9³!lL^Mz47E2GaT^y` (recuperada en la Pregunta 4 desde el tráfico HTTP de `plum.sqlite`) y adentro encuentro registrado el número de tarjeta **`4024007128269551`**.

---

## 🟢 Resumen de artefactos e indicadores (IOCs)

| Categoría | Valor / Artefacto | Rol en el incidente |
| :--- | :--- | :--- |
| **Protocolos abusados** | DNS / HTTP POST | Canal de exfiltración y envío de datos |
| **Dominio malicioso (IOC)** | `bpakcaging.xyz` | Destino de las consultas DNS exfiltradas |
| **Firma mágica (Hex)** | `03 d9 a2 9a` | Encabezado estándar de KeePass 2.x (`.kdbx`) |
| **Archivo exfiltrado** | `protected_data.kdbx` | Bóveda cifrada de contraseñas |
| **Fuente de credencial** | `plum.sqlite` (Sticky Notes) | Base de datos revisada para extraer la clave |
| **Contraseña maestra** | `%p9³!lL^Mz47E2GaT^y` | Clave utilizada para desbloquear la bóveda |
| **Dato comprometido** | `4024007128269551` | Número de tarjeta almacenado en la bóveda |

---

## ✅ Conclusión y aprendizaje

Resolver la **Tarea 4 de Boogeyman 1** me permitió afianzar un flujo real y completo de análisis de tráfico de red e *Incident Response*: pasar de la inspección visual en **Wireshark** a la extracción automatizada en la terminal de Linux con **`tshark`** y **`xxd`**, para luego reconstruir un archivo binario cifrado (**KeePass `.kdbx`**) y validar su contenido real utilizando la contraseña recuperada del tráfico HTTP de `plum.sqlite`.

Uno de los aprendizajes más importantes de esta práctica fue comprender los límites de trabajar solo con paquetes individuales en la interfaz gráfica: frente a una exfiltración fragmentada en decenas de consultas DNS, separar claramente el rol de cada herramienta (Wireshark para verificar el filtro, Linux para automatizar la reconstrucción y KeePass para abrir el artefacto final) evita errores humanos y acelera el diagnóstico.

Más allá de completar las cinco preguntas del laboratorio, documentar en primera persona mi **razonamiento del analista** cumple un doble objetivo para mi crecimiento profesional como analista SOC: funciona como un manual propio y replicable cada vez que necesite investigar exfiltración DNS en el futuro, y refuerza la mentalidad de no quedarse en la superficie de una alerta, sino seguir toda la cadena hasta dimensionar con exactitud qué datos fueron comprometidos y cuál es su impacto real.

---

**Repositorio mantenido por:** Sebastián Navarro M. (`snavarro-soc`) — Ruta de aprendizaje defensivo y portafolio SOC Level 1.
