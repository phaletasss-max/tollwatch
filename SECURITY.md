# Seguridad

Si encontrás una vulnerabilidad, usá **Security > Report a vulnerability** en GitHub en lugar de abrir un issue público.

Son de interés, entre otros: leer o modificar datos del panel desde otra página web, ejecutar código a partir de tráfico o nombres
de procesos, y secretos que terminen guardados en la base.

También: que la respuesta alcance a un proceso o archivo distinto del mostrado.

Con `--red` también interesan: entrar sin la clave, robar una sesión, leer datos sin cifrar o lograr que cierre programas.

Del analista con IA interesan: que el texto de una alerta logre que la IA haga algo fuera de lo permitido, que la clave de API salga del equipo hacia otro
destino o aparezca en el panel, y datos personales que se envíen con «Ocultar mis datos personales» activado.

## Lo que ya se sabe

- De fábrica, el panel local no pide clave: cualquier programa de este equipo puede leerlo, cambiar la configuración y pedirle que cierre programas de tu
  usuario. Si otras personas usan el equipo a la vez, abrilo con `--clave`.
- `--clave` no protege de un programa que ya corre con tu cuenta: ese puede leer tus archivos, incluidas la clave del panel y las de API.
- Ocultar datos personales se hace por patrones: puede escaparse algo escrito de una forma rara. «Ver qué se envía» muestra el texto exacto.
