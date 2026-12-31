# Cambios

## Sin publicar

- **Más fácil de leer:** letra más grande y clara (Overpass, la de los carteles de ruta, incluida en el programa), más contraste y botones que muestran cuál es el paso principal.
- **El mismo menú en todas las pantallas**, separado de las herramientas. En el teléfono queda abajo.
- El panel empieza por **la alerta que conviene revisar primero**, y la ficha de cada alerta pone arriba qué revisar y qué decidir.
- **Órdenes largas:** las reglas leen hasta 32.768 caracteres, el máximo de Windows. Antes leían 1000 y alcanzaba con relleno para esquivarlas. La alerta muestra la parte que la causó.
- Si una orden es más larga que eso, avisa `NIX-035`. El relleno en blanco ya no separa las partes de un ataque ni frena a las reglas.
- Una orden que toca el historial de PowerShell avisa aparte (`PROC-085`), sin afirmar que lo borra.
- **macOS:** reconoce una consola controlada desde la red, y cada programa conserva quién lo abrió. Probado por primera vez en una Mac, en los servidores de GitHub.

## 1.2.0 (30/12/2026)

- **Chat para configurar TollWatch:** la IA propone cambios concretos y vos los aplicás con un clic. Lo que baja la protección se advierte y pide confirmación.
- **Informes de seguridad** de 1, 7 o 30 días, para descargar como página (se imprime a PDF) o en Markdown.
- Al guardar la clave se prueba y se abre el chat.
- La clave de API no pasa por el proxy de TollWatch, no se guarda si la carpeta de datos está dentro del proyecto y se rechaza si la pegás en el chat.

## 1.1.0 (30/12/2026)

- **Analista IA:** Claude, GPT o Gemini revisan las alertas, contestan preguntas y proponen qué hacer. Apagado de fábrica y con tu propia clave.
- **Cerrar juntas** todas las alertas abiertas de una misma regla.
- Una alerta cerrada vuelve a avisar a la hora aunque lo que la causa no haya parado, o enseguida si se agrava.
- **Accesibilidad:** contraste, títulos y zonas para lectores de pantalla en todas las páginas.
- Notificaciones del sistema para lo alto y lo crítico, con la página cerrada.
- Aprender: ocho lecciones con ataques simulados.
- 38 reglas nuevas y `tools/medir.py`, que mide la detección con ataques de terceros.
- `--clave`: pide una clave también en el propio equipo.
- Documentación reordenada, con una versión en inglés del README.

## 1.0.0 (28/12/2026)

- Primera versión: conexiones, procesos, archivos, registros, consumo y HTTP; carretera y red neuronal; ficha de origen; pausar, terminar y poner en cuarentena.
