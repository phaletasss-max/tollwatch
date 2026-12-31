# TollWatch

**Mirá quién entra y quién sale de tu computadora, y qué hacer cuando algo no cierra.**

TollWatch es un SOC (centro de monitoreo de seguridad) para una sola PC. Vigila conexiones, programas, archivos y registros, avisa cuando algo es
sospechoso y lo explica en palabras simples. No necesita administrador, servidores ni cuenta.

[![Pruebas](https://github.com/phaletasss-max/tollwatch/actions/workflows/pruebas.yml/badge.svg)](https://github.com/phaletasss-max/tollwatch/actions/workflows/pruebas.yml) ![Python 3.9 o posterior](https://img.shields.io/badge/python-3.9%2B-2068b4) ![Licencia MIT](https://img.shields.io/badge/licencia-MIT-22713c) ![Windows, Linux, WSL](https://img.shields.io/badge/Windows%20%C2%B7%20Linux%20%C2%B7%20WSL-probado-0b6b74)

[English](README.en.md) · [Guía de uso](docs/USO.md) · [Referencia](docs/REFERENCIA.md) · [Evaluación](docs/EVALUACION.md)

![La carretera y la red neuronal, con datos de ejemplo](docs/tollwatch.gif)

## Probalo en un minuto

Con datos inventados, sin vigilar nada. Hace falta [Python](https://www.python.org/downloads/) 3.9 o posterior:

```sh
git clone https://github.com/phaletasss-max/tollwatch.git
cd tollwatch
python3 -m pip install pyyaml
python3 tools/demo.py
```

En Windows escribí `python` en lugar de `python3`. Si Linux no deja usar `pip`, instalá `python3-yaml` con el gestor de paquetes. Después abrí <http://127.0.0.1:3054>.

**Para usarlo de verdad:**

| Sistema | Cómo |
|---|---|
| Windows, con o sin WSL | Doble clic en `SOC.cmd` |
| Linux, macOS, WSL, Android con Termux | `sh soc.sh --abrir` |

Se detiene con Ctrl+C o cerrando la ventana. De fábrica solo observa y avisa: cortar algo lo decidís vos.

## Qué hace

| | |
|---|---|
| **Se entiende de un vistazo** | Cada conexión es un auto que pasa por un peaje. Lo peligroso choca contra la barrera. También se ve como una red neuronal |
| **Detecta** | 218 reglas propias en formato Sigma, con técnicas de MITRE ATT&CK. Lee los scripts de Python sin ejecutarlos |
| **Avisa** | Una notificación del sistema, aunque tengas la página cerrada |
| **Explica de dónde vino** | Qué programa abrió a cuál, con qué comando, quién lo firmó y con quién habló |
| **Responde** | Pausar, terminar o poner en cuarentena un programa tuyo, con confirmación |
| **Pregunta a una IA, si querés** | Claude, GPT o Gemini revisan las alertas, te ayudan a configurar y escriben informes, con tu propia clave |
| **Enseña** | Ocho lecciones con ataques simulados, para quien nunca vio un SOC |

### El analista con IA

![Analista IA](docs/analista.png)

Es un chat: explica alertas, propone cambios de configuración y escribe informes de seguridad para descargar. Está apagado hasta que cargás una clave de API, que
queda en tu equipo, fuera del proyecto. Podés ver el texto exacto antes de enviarlo, y tu usuario, tu equipo y las direcciones de tu red salen
cambiados por nombres genéricos. Propone acciones y vos las aplicás con un clic. En modo automático solo deja notas, escala y cierra alertas leves; pausar
un programa hay que habilitarlo aparte, y nunca termina ni borra nada por su cuenta. [Cómo se usa](docs/USO.md#analista-ia).

### Para aprender

![Aprender](docs/aprender.png)

El botón **Aprender** explica escaneos, fuerza bruta, ransomware y falsas alarmas. Todo pasa dentro de la página: nada se ataca.

### El panel completo

![Panel](docs/panel.png)

Alertas con plazos y escalamiento, conexiones, consumo de cada programa, puertos abiertos y matriz ATT&CK.

## Qué no hace

- **No bloquea conexiones ni reemplaza al antivirus.** Detectar no es frenar.
- **Sin administrador ve solo lo de tu usuario.** No alcanza a los programas del sistema.
- **No detecta todo.** Medido con ataques escritos por otra gente, reconoce 43 % de los de Windows y 36 % de los de Linux que no piden administrador. El método y lo
  que falta están en la [evaluación](docs/EVALUACION.md).
- **No es para una empresa.** Mira un equipo; para muchos existen Wazuh, Security Onion o Elastic Security, en los que se inspira. No incluye código ni reglas de esos proyectos.

Se probó en Windows 11 con y sin WSL, y en Kali. Alpine y Termux, en contenedores. En Ubuntu, Windows y macOS, GitHub lo abre y lo prueba en cada cambio. En BSD y un teléfono real todavía no lo probó nadie: si lo hacés,
[contanos](../../issues).

## Privacidad

Todo queda en tu equipo y el panel solo se abre desde ahí. Salen únicamente las consultas de DNS inverso (`"reverse_dns": false` las apaga), las listas de amenazas
cuando las pedís y, si activás la IA, lo que ella revisa. La base guarda líneas de comando y direcciones web: no la compartas sin mirarla.

## Más

- [Guía de uso](docs/USO.md): pantallas, rutina diaria y problemas comunes.
- [Referencia](docs/REFERENCIA.md): fuentes, respuesta automática, HTTPS, otros dispositivos y configuración.
- [Escribir reglas](docs/REGLAS.md) · [Contribuir](CONTRIBUTING.md) · [Seguridad](SECURITY.md) · [Cambios](CHANGELOG.md) · [Pendientes](docs/PENDIENTES.md)

| Otra acción | Comando |
|---|---|
| Descargar listas de direcciones maliciosas | `./soc.sh --update-iocs` |
| Validar las reglas | `./soc.sh --check-rules` |
| Pedir una clave para entrar | `./soc.sh --clave` |
| Mirarlo desde el celular | `./soc.sh --red` |
| Correr las pruebas | `./soc.sh test` |

## Licencia

[MIT](LICENSE). Usalo solo en equipos propios o con autorización. Se programó con ayuda de Claude.

Los logos salen de [Simple Icons](https://simpleicons.org) (CC0); las marcas son de sus dueños, aparecen solo para identificar cada programa y no implican
relación con TollWatch. MITRE ATT&CK® es una marca de The MITRE Corporation. Las listas de amenazas se descargan de sus autores (abuse.ch, Spamhaus, IPsum,
Phishing Army) y conservan sus propios términos.
