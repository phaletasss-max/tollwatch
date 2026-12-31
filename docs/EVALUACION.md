# Evaluación del 30/12/2026: 80 de 100

Mide si TollWatch cumple lo que promete: ser un SOC de nivel 1 para **una sola computadora y sin administrador**. Como SOC de una empresa no
corresponde usarlo: no centraliza equipos, no tiene usuarios ni roles y no guarda los registros a largo plazo.

La hizo la misma IA que ayudó a programarlo, con criterios y pesos propios. No es una auditoría independiente ni una nota estándar.

El 30/12 se sumaron el analista con IA, el cierre de alertas en grupo y mejoras de accesibilidad. **La nota no sube:** Claude ya contestó con una clave real, pero GPT y Gemini solo se probaron con respuestas simuladas, y lo que falta para el 100 depende de usarlo y de que lo prueben otras personas.

| Qué se mira | Antes | Ahora | Por qué |
|---|---|---|---|
| Hace lo que promete | 22 | 22 de 25 | Las cinco fuentes, el proxy y los indicadores están activos. En macOS pasa las pruebas y el simulacro en los servidores de GitHub. Falta usarlo a diario ahí, y probar BSD y un teléfono real |
| Detección | 17 | 17 de 25 | El 17 de antes era generoso: salía de un simulacro propio. Medido con ataques de terceros reconocía 20 % en Windows y 16 % en Linux; ahora, 43 % y 36 % |
| Ruido | 7 | 11 de 15 | Las 38 reglas nuevas dieron 3 alertas sobre 29.741 procesos de uso real. Ya no se marca a sí mismo. Las órdenes codificadas de un asistente de programación siguen avisando, juntas en una sola alerta. Falta verlo varias semanas |
| Avisar y responder | 7 | 9 de 10 | Avisa con la página cerrada. Probado en Windows; en Linux, macOS y Android falta verlo en un equipo real |
| Fácil para empezar | 8 | 9 de 10 | Hay un modo para aprender con ocho lecciones. Las siete vistas pasan sin fallas la revisión automática de accesibilidad de axe-core, que no cubre todo: falta probarlo con un lector de pantalla. Todavía no lo probó nadie que empiece de cero |
| Seguridad propia | 8 | 9 de 10 | El panel local puede pedir clave (`--clave`). Falta que lo revise alguien de afuera |
| Pruebas y madurez | 3 | 3 de 5 | 114 pruebas automáticas, pero una semana de desarrollo y una sola persona usándolo |

## Cómo se midió la detección

`tools/medir.py` lee las pruebas de [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team), escritas por otra gente, **sin ejecutarlas**, y
pregunta a las reglas si las habrían reconocido. Se partieron en dos mitades: las reglas se escribieron mirando solo una, y el número que vale es el de la otra.

| Ataques que no piden administrador, mitad de control | Antes | Ahora |
|---|---|---|
| Windows (432) | 20 % | 43 % |
| Linux y macOS (151) | 16 % | 36 % |

Es una estimación. No cuenta lo que TollWatch vería por la red, los archivos o el registro, y un ataque real puede escribirse de otra forma para esquivar una
regla. Buena parte de lo que falta son órdenes comunes, como `hostname` o `ping`: avisar de cada una sería puro ruido, así que se cuentan juntas y avisa si
aparecen muchas en pocos minutos. Tres archivos quedaron sin medir porque el antivirus los bloqueó. Después de medir se ajustaron cuatro reglas
(`PROC-001`, `PROC-066`, `NIX-002` y `NIX-005`) para que fuera más difícil esquivarlas; no se volvió a medir.

## Qué falta para el 100

Nada de esto se arregla solo con más código:

1. **Usar la IA con una clave real** y comparar su opinión con la de una persona.
2. **Probarlo en equipos reales** con macOS, BSD y Android.
3. **Ejecutar ataques de verdad en una máquina virtual**, no solo leerlos.
4. **Usarlo un mes** y contar cuántas alertas sirvieron.
5. **Que lo use alguien que empiece de cero**, y ver dónde se traba.
6. **Que lo revise otra persona** que sepa de seguridad.
