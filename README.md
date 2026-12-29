# TollWatch

**Un SOC de nivel 1 para tu propia PC, sin permisos de administrador.** Vigila conexiones, procesos, archivos, registros
y tráfico web de un usuario, aplica reglas en formato Sigma y muestra las alertas en un panel local.

*English: a local, no-admin, level-1 SOC for a single machine, with live "neural network" and "highway" views of its traffic. Sigma-format rules,
ATT&CK matrix, triage workflow, one-click process response. Runs on Linux, WSL + Windows, Windows and macOS. The UI and docs are in Spanish.*

![Red neuronal](docs/neuronal.png)

Toma ideas de Wazuh (niveles 0–15, vigilancia de archivos), Security Onion (alertas de Suricata), Elastic Security (procesos y
su proceso padre) y OpenSearch Security Analytics (reglas Sigma). No incluye código ni reglas de esos proyectos, y no los
reemplaza: ellos centralizan muchos equipos; esto mira uno solo, sin servidores ni instalación.

**¿Primera vez? Empezá por la [guía de uso](docs/USO.md):** pantallas, rutina diaria, qué hacer con cada alerta y problemas comunes.

## Inicio rápido

| Sistema | Cómo |
|---|---|
| Windows (con o sin WSL) | Doble clic en `SOC.cmd` |
| Linux, macOS, WSL, Android con Termux | `sh soc.sh` |
| Celular, tablet u otra PC, solo para mirar | [Abrir el panel desde otro dispositivo](#abrir-el-panel-desde-otro-dispositivo) |
| Probar con datos inventados | `python3 tools/demo.py` |

La carretera queda en <http://127.0.0.1:3054> y el panel completo en <http://127.0.0.1:8900>. Solo necesita Python 3.9 o posterior y PyYAML, que se instala en `.venv` si falta.
Para detenerlo, Ctrl+C o cerrar la ventana. De fábrica solo observa y avisa; [pausar, terminar o aislar](#responder) lo decidís vos.

| Otra acción | Comando |
|---|---|
| Descargar listas de IPs y dominios maliciosos | `./soc.sh --update-iocs` |
| Validar las reglas | `./soc.sh --check-rules` |
| No iniciar el proxy | `./soc.sh --sin-proxy` |
| Pedir la clave también en este equipo | `./soc.sh --clave` |
| No mostrar notificaciones | `./soc.sh --sin-avisos` |
| Pruebas | `./soc.sh test` |

En Windows, los mismos argumentos van después de `SOC.cmd`.

**Avisa aunque la página esté cerrada:** una notificación del sistema para lo alto y lo crítico ([detalles](docs/USO.md#avisos)).

**¿Nunca viste un SOC?** El botón **Aprender** de la carretera tiene ocho lecciones con ataques simulados.

**¿Qué tan bueno es?** Está medido, con lo que falta incluido: [evaluación](docs/EVALUACION.md).

## Dos vistas en vivo

Muestran lo mismo y se cambia de una a otra con un botón. El registro y la ficha son iguales en ambas.

### La carretera

![Carretera](docs/carretera.png)

Cada vehículo es algo que vio el SOC. Los que van a la derecha salen de tu equipo, los que van a la izquierda entran, y todos cruzan el control.
Auto: conexión. Moto: petición web. Camión: programa, archivo o inicio de sesión.

| Qué se ve | Resultado | Nivel de la regla |
|---|---|---|
| Sigue de largo con un tilde | Pasó: ninguna regla lo marcó | sin alerta |
| Lleva un banderín azul | Pasó con aviso | 1–6 |
| Aparece un asaltante | Sospechoso | 7–11 |
| Choca contra una barrera | Amenaza | 12–14 |
| Explota una bomba | Crítico | 15 |

En el techo cada uno lleva como equipaje la RAM y la CPU que usa ese programa; las valijas son rojas si se sale de lo habitual.
En la puerta va el logo de lo que se ejecutó (Python, PowerShell, CMD, Java…). Si lo abrió una IA, el auto tiene cara y lleva también el logo de esa IA. Si corre como administrador, es dorado.

A los choques y explosiones llega una patrulla. La barrera se levanta siempre: detectar no es frenar.

El paisaje también informa: el cielo sigue la hora real, el clima empeora si hubo alertas graves en los últimos 15 minutos y siguen abiertas, y el
humo de la casa muestra la CPU en uso (negro si un programa consume fuera de lo habitual).

Todo queda en el registro de abajo, y un clic muestra el detalle. El nivel lo define cada regla: si la desactivás, o marcás una alerta como falso
positivo, ese tráfico vuelve a pasar normal. **Un choque significa detectado, no bloqueado. Y «pasó» no garantiza que sea seguro.**

### La red neuronal

Tu equipo está al centro. Cada programa es una neurona, y las de afuera son los equipos con los que habla. Cada movimiento es un pulso de luz: hacia
afuera si sale, hacia el centro si entra. El tamaño es la RAM, el brillo es la CPU y una línea de puntos indica qué programa abrió a otro. Lo peligroso
toma el color de su nivel y lo propaga por las fibras. Muestra los últimos 15 minutos, primero lo más grave.

## Responder

La ficha de un movimiento, de una alerta o de un proceso de Consumo tiene el bloque **Responder**:

| Botón | Qué hace |
|---|---|
| Pausar | Congela el programa y los que abrió. Se puede reanudar |
| Terminar | Los cierra |
| Poner en cuarentena | Los cierra y guarda el archivo de forma que no se pueda ejecutar. Se restaura desde Configurar, Respuesta |

Antes de actuar muestra a qué procesos afecta y pide confirmación. Queda anotado en el historial de la alerta.

**Automático.** En Configurar, Respuesta hay tres modos:

- **Apagado:** solo a mano.
- **Prueba** (de fábrica): no corta nada; anota «habría terminado…» para que veas si se equivoca.
- **Real:** termina el proceso apenas salta una de las reglas elegidas. Tres de fábrica: consola inversa, consola controlada por la red y cifrado masivo, en Python.

Con 5 cortes en 10 minutos se frena solo. Nunca pone archivos en cuarentena por su cuenta ni toca lo que ya estaba abierto al iniciar.

**Qué no hace:** sin administrador solo alcanza a los programas de tu usuario. No toca los del sistema, los que mantienen tu sesión ni a sí mismo, y no
bloquea conexiones. Terminar un programa no quita su arranque automático: si vuelve, revisá quién lo abre. Desde otro dispositivo (`--red`) no se puede responder.

## La ficha de cada vehículo

Un clic en un auto, o en una alerta del panel, muestra:

- **De dónde vino:** la cadena de programas que lo inició, con comando, carpeta, terminal y sesión SSH; o el equipo remoto que entró.
- **Huellas digitales:** SHA-256 del programa y del script, clave SSH con la que entraron y certificado del sitio (con inspección HTTPS).
- **Tokens:** tipo, dónde estaba y una huella para reconocerlo. El valor no se guarda.
- **El otro equipo:** IP, nombre, dirección física si es de tu red, listas de amenazas, historial y otras alertas suyas.

Desde ahí se puede permitir o vigilar ese puerto, IP o script, y [responder](#responder).

## Scripts de Python

Cuando arranca un Python, el SOC lee el script sin ejecutarlo y busca comportamientos: consola inversa, código oculto (abre hasta cuatro capas),
robo de claves, cifrado masivo, registro de teclas, persistencia, escaneo y otros. En Linux también detecta un intérprete conectado a la red
aunque el código no se pueda leer. Para comprobarlo con scripts inofensivos, con el SOC abierto:

```sh
python3 tools/simulacro.py
```

## Consumo

![Consumo](docs/consumo.png)

La pestaña **Consumo** muestra cuánta CPU, memoria y disco usa cada programa, incluido TollWatch, con sus procesos y la última hora en un gráfico.

- **Lo habitual** se aprende por programa: hace falta una hora de uso, y se recuerdan las últimas 12. Hasta entonces dice «Aprendiendo».
  Un uso anómalo se incorpora de a poco, para que no se vuelva habitual en minutos.
- **Fuera de lo habitual:** al menos el triple de su CPU o el doble de su memoria, memoria que no deja de crecer, o mucha CPU desde una carpeta temporal o
  de descargas. Si dura, crea una alerta (reglas `CON-001` a `CON-007`), solo para los programas de tu usuario.
- La CPU es un porcentaje de todo el equipo: en uno de 12 núcleos, un núcleo completo es 8,3 %.
- En Windows, «Lee» y «Escribe» incluyen también la red. En Linux son solo disco y faltan los procesos ajenos. En macOS y BSD no se miden.

Es una pista, no una prueba: compilar o editar un video también se sale de lo habitual, y un minero que use poca CPU no se nota.

## Abrir el panel desde otro dispositivo

Por defecto solo se abre en la misma PC. Con `sh soc.sh --red` (o `SOC.cmd --red`) la ventana muestra una dirección `https://…:8901`, una clave y la
huella del certificado. Abrí esa dirección desde un equipo de la misma red, compará la huella y entrá con la clave.

- El navegador avisa que no conoce el certificado porque lo crea tu propio equipo. Si la huella no coincide, no sigas.
- `--red --nueva-clave` cambia la clave. Quien la tenga puede ver y modificar las alertas, pero no cerrar programas: no la uses en redes ajenas.
- Hace falta `openssl`, o un certificado propio en `tls_cert` y `tls_key`.
- Con el SOC en WSL, el firewall de Windows suele bloquear la entrada y abrirla requiere administrador: [cómo resolverlo](docs/USO.md#desde-el-celular).
- Sin tocar el firewall, si ya entrás por SSH al equipo: `ssh -L 3054:127.0.0.1:3054 -L 8900:127.0.0.1:8900 usuario@equipo`.

## Qué vigila

Cada fuente se activa sola si existe y tu usuario puede leerla.

| Fuente | Windows | Linux | macOS |
|---|---|---|---|
| Conexiones entrantes y salientes, y puertos abiertos | sí | sí | sí |
| Procesos, comando y proceso padre | sí | sí | sí |
| Consumo de CPU y memoria | sí | sí | sí |
| Firma digital de los programas | sí | no | no |
| Archivos sensibles y arranque automático | sí, con registro | sí | sí |
| Registros | Defender, PowerShell, SSH, Escritorio remoto, Sistema, Firewall | SSH, sudo, cuentas, cron | no |
| Suricata (`suricata_eve`) | si es legible | si es legible | si es legible |
| HTTP/HTTPS con mitmproxy | opcional | opcional | opcional |

**Qué se probó:** Windows 11 con Kali en WSL, con datos reales; Windows 11 sin WSL, con Python 3.9 y 3.13; Alpine con Python 3.9 y sin `ss` ni `bash`, y
Termux, ambos en contenedores. macOS, BSD (con `lsof`) y un teléfono Android real están contemplados, pero nadie los probó todavía.

Android 10 y posteriores no dejan ver las conexiones de otras apps sin root: ahí el SOC vigila solo Termux. En iPhone, iPad, televisores o
consolas no se puede ejecutar; en los que tienen navegador se puede abrir el panel de otro equipo.

## Reglas

Trae 216 reglas propias en `soc_l1/rules/`. En la pestaña **Reglas** se consultan y se desactivan. Para agregar las tuyas, o reglas
de la comunidad Sigma, copiá los `.yml` en la carpeta `rules` de los datos. Formato y ejemplos: [docs/REGLAS.md](docs/REGLAS.md).

## Rutina de nivel 1

1. En **Alertas**, empezar por las de mayor nivel y las que están fuera de plazo.
2. Seguir «Qué revisar» y mirar la evidencia: proceso, firma, ruta, proceso padre, destino.
3. Escribir una nota y decidir: *En curso*, escalar a N2 o N3, *Falso positivo* (silencia esa misma alerta) o *Cerrada*
   (se reabre si reaparece después de una hora).
4. Para escalar, **Exportar ticket** genera un `.md` con todo.

- **Niveles:** baja 0–6, media 7–11, alta 12–14, crítica 15.
- **Plazos:** crítica 15 min, alta 1 h, media 8 h, baja 24 h. Se cambian en `sla_minutes`.
- **Índice de riesgo (0–100):** guía propia que combina las alertas abiertas; no es un estándar.
- **Filtros:** `dir:in`, `proc:chrome`, `port:443`, `scope:publica`, `nivel:>=12`, `rule:/PROC|NIX/`, `!google` (excluir), `campo:=valor` (exacto).

## Configuración

En **Configurar** (<http://127.0.0.1:3054/config>) se eligen los puertos, IPs, dominios y programas permitidos o vigilados, el nivel de cada regla y los
plazos. Se aplica al instante, también a las alertas abiertas. «Avisar de todo puerto abierto que no permití» deja el SOC en modo lista blanca.
Si dos reglas coinciden gana «avisar», y permitir una IP no anula las listas de amenazas.

No bloquea conexiones. Cerrar programas es aparte: ver [Responder](#responder).

Para el resto, creá `config.json` junto a este archivo o en la carpeta de datos, solo con lo que quieras cambiar. Los valores por defecto están en
[`soc_l1/config.default.json`](soc_l1/config.default.json). Ejemplo:

```json
{ "watch_files": ["~/Documentos/claves.kdbx"], "rule_dirs": ["~/sigma/rules/windows/process_creation"], "retention_days": 30 }
```

Los datos quedan en `~/.local/share/soc-l1` (Linux, WSL, macOS) o `%LOCALAPPDATA%\soc-l1` (Windows). La variable `SOC_DATA` cambia la
carpeta. Los indicadores propios van en `iocs/local.txt`, uno por línea.

## Inspección HTTPS (opcional)

Requiere [mitmproxy](https://mitmproxy.org) donde corre el SOC. En Windows, con el SOC en marcha, ejecutá `HTTPS-activar.cmd`: instala el
certificado de mitmproxy y un PAC **solo para tu usuario**, y Windows pide confirmación. `HTTPS-desactivar.cmd` revierte ambas cosas. En
Linux y macOS hay que configurar a mano el proxy `127.0.0.1:8890` y el certificado.

- Mientras esté activo, quien obtenga la clave privada de `~/.mitmproxy` podría descifrar tu tráfico. Desactivalo si no lo usás.
- No se guardan cuerpos, cookies ni valores de contraseñas o tokens reconocidos por su nombre. Las URLs sí.
- Los sitios que no toleren la inspección se agregan a `tls_passthrough`.

## Límites

- Consulta conexiones y procesos cada pocos segundos: lo que dure menos puede no verse.
- El código de Python se analiza por patrones: una ofuscación a medida puede esquivarlo. En Windows no se leen los scripts lanzados con ruta relativa.
- Permitir un script por huella solo se ofrece si se conoce todo su código: si usa `eval`, `importlib`, `getattr` y similares hay que permitirlo por ruta.
  Cubre los módulos propios que importa, no los paquetes instalados, los datos que lee ni otros programas que abre.
- Sin admin no se leen el registro de seguridad de Windows, los intentos que bloquea el firewall ni procesos ajenos.
- UDP: ve puertos abiertos, no destinos. El tráfico QUIC/HTTP3 no aparece en Conexiones.
- El nombre de un equipo remoto sale del DNS inverso, que define el dueño de la IP: es una pista, no una prueba. `reverse_dns: false` lo apaga.
- Un malware con permisos de administrador puede ocultarse. No reemplaza al antivirus.

## Privacidad

Salvo que uses `--red`, el panel solo escucha en `127.0.0.1`. Nada se envía afuera, salvo las consultas de DNS inverso y la descarga de listas cuando la pedís.
La base guarda líneas de comando y URLs, que pueden incluir datos sensibles: no la compartas sin revisarla.

## Estado

Lo que falta probar y hacer está en [docs/PENDIENTES.md](docs/PENDIENTES.md).

## Licencia

[MIT](LICENSE). Usalo solo en equipos propios o con autorización. Los logos salen de [Simple Icons](https://simpleicons.org) (CC0); las marcas son de sus dueños,
aparecen solo para identificar cada programa y no implican relación con TollWatch. MITRE ATT&CK® es una marca de The MITRE Corporation. Las listas de amenazas
se descargan de sus autores (abuse.ch, Spamhaus, IPsum, Phishing Army) y conservan sus propios términos.
