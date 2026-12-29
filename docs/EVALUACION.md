# Evaluación del 29/12/2026: 72 de 100

Mide si TollWatch cumple lo que promete: ser un SOC de nivel 1 para **una sola computadora y sin administrador**. Como SOC de una empresa no
corresponde usarlo: no centraliza equipos, no tiene usuarios ni roles y no guarda los registros a largo plazo.

La hizo la misma IA que ayudó a programarlo, con criterios y pesos propios. No es una auditoría independiente ni una nota estándar.

| Qué se mira | Nota | Por qué |
|---|---|---|
| Hace lo que promete | 22 de 25 | Las cinco fuentes de datos, el proxy y 154.519 indicadores estaban activos. Falta probar macOS, BSD y un teléfono real |
| Detección | 17 de 25 | Los 9 comportamientos peligrosos del simulacro se detectaron. Pero el simulacro es propio: nadie lo probó con ataques hechos por otros |
| Ruido | 7 de 15 | Quitando los simulacros, hubo unas 80 alertas de nivel 7 o más, y ninguna fue un ataque confirmado |
| Avisar y responder | 7 de 10 | Pausa, termina y aísla. Pero solo avisa dentro de su página: con la página cerrada, nadie se entera |
| Fácil para empezar | 8 de 10 | Carretera, red neuronal, guía y pasos en cada alerta. Falta el modo para aprender |
| Seguridad propia | 8 de 10 | Solo escucha en el equipo, oculta tokens y pide confirmación. El panel local no pide clave |
| Pruebas y madurez | 3 de 5 | 81 pruebas automáticas, pero menos de una semana de desarrollo y una sola persona usándolo |

## Qué subiría la nota

1. **Avisar fuera de la página**, con una notificación del sistema para lo alto y lo crítico.
2. **Bajar el ruido:** agrupar las alertas repetidas de asistentes de programación y descargas, y que no se marque a sí mismo.
3. **Probarlo con ataques de terceros**, como Atomic Red Team, en una máquina virtual.
4. **Usarlo un mes** y contar cuántas alertas sirvieron.
