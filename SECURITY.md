# Seguridad

Si encontrás una vulnerabilidad, usá **Security > Report a vulnerability** en GitHub en lugar de abrir un issue público.

Son de interés, entre otros: leer o modificar datos del panel desde otra página web, ejecutar código a partir de tráfico o nombres
de procesos, y secretos que terminen guardados en la base.

Con `--red` también interesan: entrar sin la clave, robar una sesión o leer datos sin cifrar.

Por diseño, el panel local no pide clave: cualquier programa de este equipo puede leerlo y cambiar la configuración. En un equipo que
comparten varias personas con sesiones a la vez, las demás también pueden abrirlo: no lo uses ahí.
