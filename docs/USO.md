# Guía de uso

Cómo usar TollWatch todos los días, aunque nunca hayas usado un SOC. Las capturas tienen datos inventados.

- [Empezar](#empezar)
- [Los primeros diez minutos](#los-primeros-diez-minutos)
- [Aprender](#aprender)
- [La carretera](#la-carretera)
- [La red neuronal](#la-red-neuronal)
- [La ficha](#la-ficha)
- [Responder](#responder)
- [El panel](#el-panel)
- [Avisos](#avisos)
- [Analista IA](#analista-ia)
- [Atender una alerta](#atender-una-alerta)
- [Qué hago si…](#qué-hago-si)
- [Configurar](#configurar)
- [Consumo](#consumo)
- [Desde el celular](#desde-el-celular)
- [Ver el tráfico HTTPS](#ver-el-tráfico-https)
- [Que arranque con Windows](#que-arranque-con-windows)
- [Problemas comunes](#problemas-comunes)
- [Glosario](#glosario)

## Empezar

| Sistema | Qué necesitás | Cómo se abre |
|---|---|---|
| Windows | Python 3.9 o posterior, o WSL con Python | Doble clic en `SOC.cmd` |
| Linux, WSL, macOS | Python 3.9 o posterior | `sh soc.sh --abrir` |
| Android con Termux | `pkg install python openssl-tool` | `sh soc.sh` |

No hace falta ser administrador. La primera vez puede tardar un poco más, porque instala PyYAML en una carpeta propia si falta.

- Carretera: <http://127.0.0.1:3054>
- Panel: <http://127.0.0.1:8900>

El menú de arriba (abajo en el teléfono) lleva a todas las pantallas: Carretera, Panel, Analista IA, Aprender y Configurar.

**Solo vigila mientras está abierto.** Para detenerlo, cerrá la ventana o apretá Ctrl+C. Las alertas quedan guardadas.

Si solo querés ver cómo es, `python3 tools/demo.py` lo abre con datos inventados. Usa los mismos puertos, así que cerrá antes el SOC.

## Los primeros diez minutos

1. **Mirá qué está vigilando.** Arriba, junto a «Vigilando», aparecen las fuentes activas. En Windows con WSL tienen que figurar Windows y Linux.
2. **Mirá los ejemplos.** En la guía de la derecha, «Ver ejemplo» muestra cada resultado sin crear alertas.
3. **Probá que detecta.** En Linux, WSL o macOS, con el SOC abierto, ejecutá `python3 tools/simulacro.py`. Corre scripts inofensivos que imitan
   ataques, compara lo detectado con lo esperado y cierra sus propias alertas. Con `--dejar` quedan abiertas, para practicar.
4. **Enseñale qué es normal.** Los primeros días van a aparecer avisos de programas que usás siempre. En la ficha de cada uno podés permitirlos.
5. **Opcional:** descargá las listas de direcciones maliciosas con `sh soc.sh --update-iocs` (o `SOC.cmd --update-iocs`) y volvé a abrir el SOC.

## Aprender

En la carretera, el botón **Aprender** abre ocho lecciones cortas: qué es un SOC, escaneos, fuerza bruta, archivos falsos, consolas inversas, ransomware,
tokens y falsas alarmas. Claude cuenta cada una y al final hay una pregunta. Todo pasa dentro de la página: no se ataca ni se cambia nada en tu equipo.

## La carretera

![Carretera](carretera.png)

Tu equipo es la casa de la izquierda; la red e Internet, la ciudad de la derecha. Lo que va a la derecha sale y lo que va a la izquierda entra.

| Vehículo | Qué es |
|---|---|
| Auto | Una conexión |
| Moto | Una petición web (con el proxy activo) |
| Camión | Un programa, un archivo o un inicio de sesión |

El color indica con quién habla: azul para Internet, violeta para tu red local y gris para el propio equipo. Un programa usa siempre el mismo modelo.

**El equipaje del techo es lo que consume ese programa ahora:** una valija con la RAM y otra con la CPU, como porcentaje de todo el equipo.
Crecen con el consumo y son rojas si está fuera de lo habitual. Suma todos los procesos del programa, no solo esa conexión.
Va sin equipaje lo que ya terminó o no se sabe de qué programa es.

| En el control | Resultado | Qué hacer |
|---|---|---|
| Sigue con un tilde | Pasó sin alertas | Nada |
| Lleva un banderín | Aviso, nivel 1 a 6 | Mirarlo cuando puedas |
| Aparece un asaltante | Sospechoso, 7 a 11 | Revisarlo en el día |
| Choca y llega la patrulla | Amenaza, 12 a 14 | Revisarlo dentro de la hora |
| Explota y llega la patrulla | Crítico, 15 | Revisarlo ya |

La barrera se levanta siempre: un choque quiere decir que lo detectó, no que lo frenó. Para frenarlo, ver [Responder](#responder).

El paisaje también informa:

- **Clima:** nubes, lluvia o tormenta si en los últimos 15 minutos hubo una alerta media, alta o crítica que sigue abierta. Al cerrarla o marcarla como falso positivo, despeja.
- **Humo de la casa:** crece con la CPU. Es negro si un programa consume fuera de lo habitual.
- **Cielo:** sigue la hora real. El botón «Cielo» lo deja siempre de día o de noche.

«Pausar» congela la imagen, no la vigilancia. Si tu sistema tiene activado «reducir movimiento», la carretera usa menos animación.

### Quién maneja cada vehículo

| Qué se ve | Qué significa |
|---|---|
| Un logo en la puerta | Con qué se ejecutó: Python, Java, PowerShell, CMD, Bash, Node.js, Docker, Git, o el de HTML si es un navegador o una página |
| Cara de robot y un segundo logo | Lo abrió una IA, directamente o a través de otros programas: Claude, OpenAI, Gemini, GitHub Copilot, Cursor, OpenCode u Ollama. Otras llevan «IA» |
| Dorado | Corre como administrador, o como root en Linux y macOS |

Todo se combina: un CMD que Claude abrió como administrador es dorado, con cara y con los dos logos. En la red neuronal los logos van dentro
de la neurona y el dorado es un anillo. La ficha lo dice en palabras.

- **Es una pista, no una garantía.** Los logos salen del nombre y la ruta del programa, y cualquiera puede llamar `claude.exe` a un archivo. Por eso no bajan ninguna alerta.
- Windows no deja que un programa común mire a uno elevado. Se marca dorado si está en tu sesión, oculta de quién es y lo abrió un programa tuyo.
- Cada programa que abrís como administrador deja además un aviso leve (`SIS-007`). TollWatch puede verlo, pero no pausarlo ni terminarlo.
- Si una IA de Windows abre algo dentro de WSL, ahí se pierde el rastro: en Kali ese programa va sin cara.

## La red neuronal

![Red neuronal](neuronal.png)

Es la misma información vista de otra forma. Se abre con **Ver red neuronal** y se vuelve con **Ver carretera**; el navegador recuerda la última.
La carretera sirve para ver pasar cada cosa. Esta, para ver **quién habla con quién** y quién abrió a quién.

| Qué se ve | Qué significa |
|---|---|
| Neurona del centro | Tu equipo. El anillo es su CPU |
| Neuronas del medio | Programas. Más grande, más RAM; más brillo, más CPU |
| Neuronas chicas de afuera | Los equipos con los que hablan |
| Pulso hacia afuera o hacia el centro | Algo que sale o que entra |
| Línea de puntos entre programas | Uno abrió al otro |
| Color y símbolo | El resultado, igual que en la carretera. Lo sospechoso o peor lo contagia a sus fibras |

Tocá una neurona para abrir su ficha: si tiene una alerta, muestra la más grave. Se ven los últimos 15 minutos y hasta 14 programas, primero los de
mayor riesgo; el resto está en el registro. Al cerrar la alerta o marcarla como falso positivo, vuelve a su color.

## La ficha

![Ficha](ficha.png)

Un clic en un vehículo, o en una fila del registro, abre su ficha:

- **De dónde vino:** qué programa lo inició, quién inició a ese, y con qué comando.
- **Huellas digitales:** identifican un archivo, una clave o un certificado exactos. Sirven para buscarlos en VirusTotal.
- **Tokens:** si viajaba una credencial, de qué tipo y dónde. El valor nunca se guarda.
- **El otro equipo:** IP, nombre, historial y otras alertas suyas.

Desde ahí se puede permitir o vigilar ese puerto, esa IP o ese script.

## Responder

![Responder](responder.png)

En la ficha, y en cada proceso de Consumo:

1. **Pausar** si tenés dudas. El programa queda congelado, no pierde nada y se puede reanudar.
2. **Terminar** si no debería estar corriendo. Se pierde lo que no esté guardado.
3. **Poner en cuarentena** si además no querés que vuelva a ejecutarse. El archivo sale de su carpeta y se guarda codificado. Se restaura en Configurar, Respuesta.

Siempre muestra la lista de lo que va a afectar, porque también alcanza a los programas que abrió. Leela: terminar una terminal cierra todo lo que
corre adentro.

Si un botón no aparece, la ficha dice por qué: el proceso ya terminó, es de otro usuario, el sistema lo necesita, o el archivo pertenece a un programa instalado.

### Que lo haga solo

En **Configurar, Respuesta**. Viene en **Prueba**: no corta nada y anota qué habría terminado. Un buen orden es:

1. Dejalo en Prueba unos días.
2. Mirá la lista «Lo que se hizo». Si habría cortado algo tuyo, permití ese programa o quitá esa regla.
3. Cuando la lista solo tenga cosas que querrías cortar, pasalo a **Real**.

Tarda unos segundos, porque primero tiene que detectar: un programa rápido puede hacer daño antes. No reemplaza al antivirus.

## El panel

![Panel](panel.png)

| Pestaña | Para qué sirve |
|---|---|
| Resumen | Por dónde empezar, riesgo, alertas abiertas, plazos y mapa de conexiones |
| Alertas | La lista de trabajo |
| Conexiones | Con quién habló cada programa |
| Consumo | CPU, memoria y disco de cada programa |
| HTTP | Peticiones web, si el proxy está activo |
| Puertos | Qué programas aceptan conexiones |
| Reglas | Qué se busca; cada regla se puede desactivar |

El buscador acepta texto o filtros, y se pueden combinar:

| Escribís | Encontrás |
|---|---|
| `proc:chrome` | Lo de Chrome |
| `dir:in` | Lo que entró |
| `port:443` | El puerto 443 |
| `nivel:>=12` | Alertas altas y críticas |
| `proc:chrome !google` | Lo de Chrome que no menciona Google |

## Avisos

TollWatch muestra una notificación del sistema cuando aparece una alerta de nivel 12 o más, aunque no tengas la página abierta. Si la tocás, abre la alerta.
Las críticas quedan en pantalla hasta que las cierres. Si llegan varias juntas, sale un solo aviso con la más grave.

En **Configurar, Avisos** elegís desde qué nivel avisa, si suena, y podés enviar una prueba.

| Sistema | Qué usa |
|---|---|
| Windows, con o sin WSL | Las notificaciones de Windows. Figura como «TollWatch» en Configuración, Sistema, Notificaciones |
| Linux | `notify-send`. Si falta: `sudo apt install libnotify-bin` |
| macOS | El centro de notificaciones. Al tocarla no abre la alerta |
| Android con Termux | `pkg install termux-api`, y la aplicación Termux:API |

El programa tiene que estar en marcha: si cerrás su ventana, no vigila ni avisa. Para que no muestre avisos, abrilo con `--sin-avisos`.

## Analista IA

![Analista IA](analista.png)

Una IA lee las alertas, te las explica y propone qué hacer. Está apagada hasta que la configures, y necesita una clave de API, que se paga aparte: una
suscripción a ChatGPT, Claude o Gemini no la incluye.

1. Abrí **Analista IA**, en la carretera o en el panel, y elegí Claude, GPT o Gemini.
2. Creá la clave con el enlace que aparece, ponele un límite de gasto en ese servicio, pegala y tocá **Guardar clave**. Se prueba y, si funciona, se abre el chat.
3. Si querés que también revise sola, cambialo en **Clave y conexión**:

| Modo | Qué hace |
|---|---|
| Solo cuando le pregunto | Conversa, propone y escribe informes. Cada acción se aplica con un clic tuyo |
| Automático | Revisa sola las alertas nuevas desde el nivel que elijas. Por su cuenta deja notas, escala y cierra las de nivel menor a 7 que considere normales con confianza alta |

En automático, **pausar programas** se habilita aparte: solo en alertas de nivel 12 o más que considere peligrosas con confianza alta, y hasta 3 en 10 minutos.
Terminar un programa, silenciar una alerta o cerrar una grave siempre queda propuesto, para que lo decidas vos.

**Configurar conversando.** Contale cómo usás la computadora o pedile algo concreto: «avisame solo de lo crítico», «uso el puerto 8080 para mis proyectos». Propone
cambios de notificaciones, niveles, puertos, direcciones, programas y plazos, y cada uno tiene su botón **Aplicar**. Si un cambio te deja menos protegido, lo dice y pide
confirmación. No puede activar el corte automático real ni permitir cosas muy amplias, como una carpeta entera: eso se hace a mano en Configuración.

**Informes.** Elegí el período y tocá **Crear informe**. Las cifras y la lista de alertas las calcula TollWatch; el texto lo escribe la IA. Para tenerlo en PDF, abrí el
archivo descargado y elegí Imprimir, Guardar como PDF. Leelo antes de compartirlo.

**Dónde queda la clave.** En `ia.json`, en la carpeta de datos de tu usuario, fuera del proyecto: no se sube a GitHub. La página muestra la ruta exacta. Solo se envía al servicio
que elegiste, y no vuelve a mostrarse. Un programa que ya corre con tu cuenta podría leer ese archivo: si sospechás de uno, borrá la clave en la página del servicio.

**Qué se envía.** Hasta 30 alertas, con los comandos y las líneas de script que las causaron. En el chat va además tu configuración actual. «Ver qué se envía» muestra el texto exacto. Tu usuario, el
nombre del equipo, los correos y las direcciones de tu red se cambian por nombres genéricos, y las contraseñas y tokens reconocidos se ocultan siempre. No es
perfecto: si trabajás con datos delicados, mirá la vista previa o no lo actives. Cada servicio trata lo que recibe según sus propios términos.

**Se puede equivocar.** Un atacante puede escribir texto en un comando para confundirla. Por eso solo elige acciones de una lista corta y sobre las alertas que se
le mandaron. No la uses como único control.

- También acepta la clave en `ANTHROPIC_API_KEY`, `OPENAI_API_KEY` o `GEMINI_API_KEY`.
- El modelo se cambia en Conexión. Uno más chico cuesta menos y suele alcanzar para preguntas simples.
- Hay un tope de 40 consultas por día, que se puede cambiar. Limita cantidad, no dinero.
- Con Claude queda activado el modelo de reserva de Anthropic: si el elegido se niega por su filtro de seguridad, contesta otro. Puede cambiar el costo.
- Desde otro dispositivo (`--red`) no se puede usar.

## Atender una alerta

![Alertas](alertas.png)

1. En **Resumen**, apretá **Revisar esta alerta**: abre la más grave que nadie miró todavía. En **Alertas** está la lista entera.
2. Leé el detalle y seguí la lista **Qué revisar**.
3. Preguntate: ¿conozco este programa? ¿Estaba haciendo algo que lo explique? ¿Está en una carpeta normal y firmado?
4. Escribí una nota con lo que viste y elegí una decisión:

| Decisión | Cuándo |
|---|---|
| La estoy revisando | La estás mirando. Frena el plazo |
| Es una falsa alarma | Es normal. Esa misma alerta no vuelve a avisar |
| Resuelta, cerrar | Ya no hay nada que hacer. Si vuelve a pasar después de una hora, se reabre |
| N2 o N3 | Necesitás ayuda de alguien con más experiencia |

Si hay varias abiertas de la misma regla, debajo aparece **Cerrar también las otras**. No las silencia: si vuelve a pasar, avisa.

**Exportar ticket** genera un archivo con todo para pasárselo a otra persona. Revisalo antes: puede tener rutas, comandos y direcciones de tu equipo.

### Rutina sugerida

- **Al empezar el día:** que las fuentes estén activas, y las alertas de nivel 12 o más.
- **Al terminar:** que no quede nada fuera de plazo.
- **Una vez por semana:** Puertos y Consumo, actualizar las listas y ajustar las reglas que avisan de más.

## Qué hago si…

**…entró alguien por SSH o Escritorio remoto.** Mirá la IP en la ficha. Si es un equipo de tu trabajo o tu casa, preguntale a quien lo maneja y
permitila. Si no la reconocés, desconectá la red, cambiá la contraseña desde otro equipo y revisá las claves autorizadas (`~/.ssh/authorized_keys`).

**…un script de Python aparece como peligroso.** La ficha muestra las líneas que lo delatan. Si lo escribiste vos, permitilo. Si no sabés de dónde
salió, pausalo, no lo vuelvas a ejecutar y mirá en «De dónde vino» quién lo abrió. Las herramientas de seguridad suelen aparecer, porque mencionan
los mismos comandos que buscan.

**…un programa usa mucha CPU.** En Consumo, comparalo con lo habitual. Compilar o editar un video es normal. Un programa desconocido en una carpeta temporal, no.

**…hay un puerto abierto que no conozco.** En Puertos se ve qué programa lo abrió. `127.0.0.1` solo lo alcanza tu equipo; `0.0.0.0` o `::` lo puede alcanzar la red.

**…hay una conexión con una dirección maliciosa.** Pausá el programa, desconectá la red y anotá su ruta. No borres el archivo: en cuarentena sirve para investigar. Pasale el antivirus.

**…hay demasiados avisos de lo mismo.** Si es siempre el mismo caso, marcalo como falso positivo. Si es un puerto, una IP o un programa tuyo, permitilo
en Configurar. Si la regla no te sirve, bajale el nivel. Desactivarla es lo último: deja de avisar también cuando importa.

## Configurar

![Niveles](configurar.png)

En <http://127.0.0.1:3054/config>. Se aplica al instante, sin reiniciar.

- **Puertos, IPs y dominios, Programas:** «Permitir» calla los avisos por usarlos; «Avisar» crea una alerta cada vez que aparecen, con el nivel que elijas.
- **Niveles:** cuán grave es cada regla.
- **Respuesta:** qué hace solo, qué se cortó y los archivos en cuarentena. Ver [Responder](#que-lo-haga-solo).
- **Plazos:** cuánto tiempo hay para atender y cuántos días se guarda el historial.

| Quiero | Cómo |
|---|---|
| Que 8080 no avise, porque es mi servidor de pruebas | Puertos: `8080`, Permitir |
| Enterarme si alguien usa 3389 | Puertos: `3389`, Avisar, nivel 12 |
| Enterarme de cualquier puerto nuevo | Puertos: «Avisar de todo puerto abierto que no permití» |
| Que un script de Python o PowerShell mío no avise | Programas: su huella SHA-256, Permitir. Si el archivo cambia o recibe argumentos complejos, vuelve a avisar |
| Que la IP de un servidor conocido no avise | IPs y dominios: la IP, Permitir |

Si dos reglas coinciden, gana «Avisar». Permitir un puerto no calla lo demás: si el programa hace algo peligroso, avisa igual.
Permitir una IP tampoco anula las listas de amenazas.
La huella de un script de PowerShell se calcula apenas arranca, no de lo que ya cargó: quien pueda modificar tus archivos y falsear sus fechas podría engañarla. Permití solo lo necesario.

## Consumo

![Consumo](consumo.png)

Cada programa aparece con lo que usa ahora y lo que suele usar. Durante la primera hora de uso dice «Aprendiendo».
El número de la pestaña indica cuántos están fuera de lo habitual. Los detalles están en el [la referencia](REFERENCIA.md#consumo).

## Desde el celular

Abrí el SOC con `SOC.cmd --red` o `sh soc.sh --red`. La ventana muestra una dirección, una clave y la huella del certificado.

1. Con el celular en la misma red, abrí esa dirección.
2. El navegador avisa que no conoce el certificado, porque lo crea tu equipo. Compará la huella y, si coincide, seguí. Si no coincide, no sigas.
3. Escribí la clave.

Quien tenga la clave puede ver todo y modificar las alertas y los permisos, pero no cerrar programas. No lo uses en redes ajenas, y cambiala con `--red --nueva-clave` si se la pasaste a alguien.

### No abre desde otro equipo

Casi siempre es el firewall. **Si el SOC corre en WSL**, Windows suele bloquear lo que entra, y abrirlo requiere una sola vez un administrador. En PowerShell:

```powershell
New-NetFirewallHyperVRule -Name TollWatch -DisplayName TollWatch -Direction Inbound -VMCreatorId '{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}' -Protocol TCP -LocalPorts 8901
```

Se deshace con `Remove-NetFirewallHyperVRule -Name TollWatch`. Alcanza si WSL usa la red en modo `mirrored`; con el modo NAT, que es el
predeterminado, además hay que redirigir el puerto con `netsh interface portproxy`. En una PC del trabajo, pedile permiso a quien la administra.

**Sin administrador**, si ya podés entrar por SSH a ese equipo, abrí un túnel desde el otro y usá `http://127.0.0.1:3054`. No hace falta `--red`:

```sh
ssh -L 3054:127.0.0.1:3054 -L 8900:127.0.0.1:8900 usuario@equipo
```

### Pedir la clave también en esta PC

Si varias personas usan la misma computadora con cuentas distintas, abrí el SOC con `--clave` (o poné `"local_key": true` en `config.json`). La clave aparece
en la ventana. Se pide una vez en la carretera y otra en el panel. Si otro programa ya ocupa el puerto de la
carretera, TollWatch no abre: podría imitar la pantalla de la clave. No protege de un programa que ya corre con tu cuenta: ese puede leer tus archivos, incluida la clave.

## Ver el tráfico HTTPS

Sin esto, el SOC ve con quién habla cada programa, pero no qué página pide. Activarlo tiene un costo: instala un certificado que permite
descifrar tu propio tráfico. Usalo solo si lo necesitás.

1. Instalá [mitmproxy](https://mitmproxy.org) donde corre el SOC, y abrí el SOC.
2. Ejecutá `HTTPS-activar.cmd`. Windows pregunta si confiás en el certificado: es el de mitmproxy, creado en tu equipo.
3. Cerrá y volvé a abrir el navegador. Las páginas aparecen en la pestaña HTTP y como motos en la carretera.
4. **Al terminar, ejecutá `HTTPS-desactivar.cmd`.** Restaura la configuración que tenías y quita el certificado.

Mientras esté activo, los programas de WSL pueden fallar con errores de certificado ([por qué](#problemas-comunes)).
Firefox usa su propia lista de certificados y puede rechazarlo. Si un sitio deja de funcionar, agregalo a `tls_passthrough`.

## Narrar un video

`tools/narrar.py` convierte un guion en MP3 con ElevenLabs. Es opcional y el SOC no lo usa.

1. Copiá `.env.example` como `.env` y escribí tu clave en `ELEVENLABS_API_KEY`. Git ignora ese archivo.
2. Editá `narracion/guion.md`: cada título `##` es un MP3.
3. Mirá cuánto gasta, sin conectarse: `python3 tools/narrar.py --probar narracion/guion.md`. Sin `--probar`, lo genera en `narracion/`.

`--cuenta` muestra lo que queda y `--voces`, las voces disponibles. Lo ya generado no se repite, salvo con `--forzar`.
El texto se envía a ElevenLabs: no pongas datos privados. ElevenLabs anunció que retira sus voces predeterminadas el 31/12/2026;
si Adam deja de funcionar, elegí otra y ponela en `ELEVENLABS_VOICE`. **Grabá siempre con `python3 tools/demo.py`**, que usa datos inventados.

### Un corto con Claude narrando

Graba la carretera de la demo con un ataque simulado y un Claude animado que mueve la boca con la voz. Necesita Node 22, Chrome y ffmpeg.

```sh
python3 tools/demo.py                                                        # en otra ventana, con el SOC cerrado: usa los mismos puertos
python3 tools/corto/voz.py narracion/corto-01 "¿SOC? ¿Suena complicado? ¡Mira! ¡Eso es un ataque!" 4.7
node tools/corto/grabar.mjs narracion/corto-01 5
ffmpeg -framerate 30 -i narracion/corto-01/cuadros/%04d.jpg -i narracion/corto-01/voz.mp3 -af apad,loudnorm=I=-16:TP=-1.5 -t 5 -c:v libx264 -crf 17 -pix_fmt yuv420p -c:a aac narracion/corto-01.mp4
```

Un video de varias escenas parte de un guion, como `narracion/video-final/guion.md`. Con la demo abierta:

```sh
python3 tools/corto/voces.py narracion/video-final --probar   # cuántos caracteres gastaría
python3 tools/corto/voces.py narracion/video-final            # voz y tiempos
node tools/corto/capturas.mjs narracion/video-final           # fotos del panel
node tools/corto/grabar.mjs narracion/video-final final       # con «http://127.0.0.1:3054 30» al final graba solo una muestra
ffmpeg -framerate 30 -i narracion/video-final/cuadros/%04d.jpg -i narracion/video-final/voz.mp3 -af loudnorm=I=-16:TP=-1.5 -c:v libx264 -crf 18 -pix_fmt yuv420p -c:a aac -ar 48000 narracion/video-final.mp4
```

Las escenas están en `tools/corto/escena.js` (el corto) y `tools/corto/final.js`. El grabador se niega a seguir si no encuentra la demo, para que no se vean tus datos.

## Que arranque con Windows

No arranca solo. Si querés que lo haga al iniciar sesión, sin ser administrador:

1. Clic derecho en `SOC.cmd`, **Mostrar más opciones**, **Crear acceso directo**.
2. Apretá Win+R, escribí `shell:startup` y Enter.
3. Mové el acceso directo a esa carpeta. En sus propiedades, elegí **Ejecutar: Minimizada**.

Abre también el navegador. Para que deje de arrancar, borrá ese acceso directo.

## Problemas comunes

| Qué pasa | Qué hacer |
|---|---|
| «No se pudo abrir el puerto» | Ya hay un SOC o una demo abiertos. Cerralos, o cambiá `web_port` y `road_port` en `config.json` |
| «Sin conexión con el SOC» | Se cerró la ventana. Volvé a abrir `SOC.cmd` y la página se reconecta sola |
| Terminé un programa y volvió | Algo lo abre de nuevo. En «De dónde vino» se ve quién: terminá ese, o ponelo en cuarentena |
| La carretera está vacía | Si no hay conexiones nuevas, es normal. Abrí una página. Fijate también que no esté en «Pausar» |
| «Aprendiendo» no termina | Cuenta una hora de uso de cada programa, no de reloj |
| No hay motos | Hace falta el proxy: ver [Ver el tráfico HTTPS](#ver-el-tráfico-https) |
| La ficha dice que no hay datos del proceso | El programa terminó antes de poder leerlo, o es de otro usuario |
| En WSL, `curl`, `git` o `pip` dicen que el certificado no es válido | La inspección HTTPS está activa y WSL hereda el proxy de Windows, pero no el certificado. Ejecutá `HTTPS-desactivar.cmd` y abrí una terminal nueva. Para una sola terminal: `unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY` |
| Pide `openssl` | Solo hace falta para `--red`. En Windows alcanza con Git para Windows o WSL |
| Quiero empezar de cero | Cerrá el SOC y borrá la carpeta de datos: `~/.local/share/soc-l1`, o `%LOCALAPPDATA%\soc-l1` en Windows sin WSL. Se pierden alertas, permisos y lo aprendido |

## Glosario

- **SOC:** centro de operaciones de seguridad. El nivel 1 recibe las alertas, las revisa y decide si las pasa a otro nivel.
- **Regla:** la descripción de algo que conviene avisar. Usan el formato abierto Sigma. Cómo escribir las tuyas: [REGLAS.md](REGLAS.md).
- **Falso positivo:** un aviso sobre algo que era normal.
- **Puerto:** el número de la «puerta» que usa una conexión. 443 es la web segura; 22, SSH; 3389, Escritorio remoto.
- **Proceso padre:** el programa que abrió a otro. Que Word abra PowerShell es raro; que lo abra el Explorador, no.
- **Huella (SHA-256):** un número que identifica un archivo exacto. Si cambia una letra, cambia la huella.
- **Consola inversa:** un programa que se conecta hacia afuera para que otra persona dé órdenes en tu equipo.
- **Cuarentena:** guardar un archivo aparte, de forma que no se pueda ejecutar pero sí recuperar.
- **Persistencia:** lo que hace un programa para volver a arrancar solo.
- **Indicador (IoC):** una dirección o un dominio que ya se vio en ataques.
- **MITRE ATT&CK:** el catálogo público de técnicas de ataque. Cada regla indica a cuál corresponde.
