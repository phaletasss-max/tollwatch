# Videos con el Claude animado

| Archivo | Para qué sirve |
|---|---|
| `PROMPT.md` | El pedido listo para copiar y completar |
| `../soc_l1/web/claude.js` | El personaje. Funciona en cualquier página con un canvas |
| `ver-claude.html` | Abrilo con doble clic para ver los tres gestos |
| `../tools/corto/voz.py` | Genera la voz y el tiempo de cada palabra |
| `../tools/corto/escena.js` | La escena del corto: tráfico, ataque, subtítulos y cámara |
| `../tools/corto/voces.py` | Lo mismo para un guion con varias escenas |
| `../tools/corto/final.js` | El video final: cámara sobre el panel, recuadros, carteles, telón y red neuronal. Es el mejor ejemplo para copiar |
| `../tools/corto/capturas.mjs` | Fotos del panel y la posición de lo que se resalta |
| `../tools/corto/grabar.mjs` | Graba la escena cuadro por cuadro |

Los comandos, en orden, están en [Un corto con Claude narrando](../docs/USO.md#un-corto-con-claude-narrando).

## La voz

| Dato | Valor |
|---|---|
| Servicio | ElevenLabs |
| Voz | Adam, `pNInz6obpgDQGcFmaJgB` |
| Modelo | `eleven_multilingual_v2` |
| `stability` | 0.35 |
| `similarity_boost` | 0.75 |
| `style` | 0.3 |
| `speed` | 1.1 |
| Formato | `mp3_44100_128` |
| Pedido | `POST /v1/text-to-speech/{voz}/with-timestamps`, que además devuelve el tiempo de cada letra |
| Volumen final | -16 LUFS, pico de -1,5 dB |

La clave va en `.env`, como `ELEVENLABS_API_KEY`. Nunca en el guion, en el prompt ni en un commit.

Para calcular la duración: unos 10 caracteres por segundo en frases muy cortas y con pausas, y unos 13 a 15 en frases largas.
`voz.py` puede acelerar el audio hasta un 25 % para que entre. Si no alcanza, acortá el texto.

ElevenLabs anunció que Adam, como las demás voces predefinidas, se retira el 31/12/2026. Los audios ya generados siguen sirviendo.
Si deja de funcionar, elegí otra con `python3 tools/narrar.py --voces` y ponela en `.env`, como `ELEVENLABS_VOICE`.

## El personaje

- Cuerpo de bloque naranja (`#e58a6a` arriba, `#d97757` abajo), cuatro patas (`#b85c3e`), ojos y boca oscuros (`#2a1a14`), micrófono gris y la estrella de Claude arriba.
- Salta 2,1 veces por segundo, se aplasta al caer y parpadea cada 1,9 segundos.
- **duda:** cuerpo inclinado y cejas. **normal:** balanceo suave. **susto:** ojos grandes, salto alto y brazos arriba.
- La boca sigue el volumen de la voz en cada cuadro: es la lista `mouth` de `voz.json`.
- En el corto va abajo a la izquierda, con tamaño 1,55 sobre un lienzo de 960×540 que se graba al doble.

Es un dibujo propio, no una mascota oficial. La estrella y el nombre son marcas de Anthropic: no presentes el video como hecho o avalado por ellos.
