# Prompt para hacer otro video

Abrí Claude Code en la carpeta de TollWatch, completá los cuatro datos entre corchetes y pegá esto:

```text
Haz un video narrado por el Claude animado de este proyecto.

TEMA: [por ejemplo: qué es un ataque de fuerza bruta]
PARA QUIÉN: [por ejemplo: alguien que nunca usó un SOC]
DURACIÓN: [por ejemplo: 30 segundos]
FORMATO: [horizontal 1920x1080 o vertical 1080x1920]

Antes de empezar lee videos/LEEME.md, tools/corto/final.js y narracion/video-final/guion.md.

1. Escribe el guion en narracion/<nombre>/guion.md: una tabla con tiempo, duración, qué se ve y gesto de Claude,
   y el texto exacto de cada escena. Muéstramelo y espera mi aprobación antes de generar la voz.
2. El guion cuenta una sola historia. Los primeros 5 segundos son un gancho: una pregunta corta y algo que pasa en pantalla.
   Frases cortas, español neutro, sin jerga. Si aparece un término técnico, explícalo en la misma frase.
3. Usa el personaje de soc_l1/web/claude.js sin rediseñarlo: salta todo el tiempo, mueve la boca con la voz
   y cambia de gesto (duda, normal, susto) según lo que dice.
4. Usa la voz con los valores exactos de videos/LEEME.md. La clave está en .env: no la muestres ni la copies.
   Reutiliza los audios que ya existan con el mismo texto y dime cuántos caracteres vas a gastar.
5. De fondo va el sistema funcionando con tools/demo.py y un ataque simulado. Nunca grabes el SOC real.
   El momento clave de la imagen coincide con la palabra que lo nombra.
6. Subtítulos de a una frase, con la palabra actual en amarillo, y el cartel «TollWatch · datos simulados».
7. No digas que TollWatch bloquea ataques: avisa, y decide la persona. Comprueba en el código cada dato que menciones.
8. Antes de grabar todo, graba una muestra de un cuadro por segundo y revísala.
9. Al terminar mira cuadros de todas las escenas, corrige lo que se tape o no se lea, y confirma duración, tamaño y volumen.
   Entrégame narracion/<nombre>.mp4.
```
