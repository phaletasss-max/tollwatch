# Pendientes

**Quedamos acá: 31/12/2026.** Todo lo hecho hasta esta fecha está en `main`.

## Hecho el 31/12/2026

- Las reglas leen la orden completa y no solo los primeros 1000 caracteres: antes alcanzaba con relleno para esquivarlas. La alerta muestra la parte que la causó.
- `tools/arranque.py`: abre TollWatch entero con datos aparte y corre el simulacro. GitHub lo hace en cada cambio, también en una Mac.

## Hecho el 30/12/2026

- **Analista IA:** Claude, GPT y Gemini, en `/ia`. Revisa, contesta y propone; en automático hace solo lo reversible. Las tres direcciones responden y rechazan una clave falsa como se espera.
- Chat para configurar TollWatch e informes de seguridad para descargar.
- Cerrar juntas las alertas abiertas de una misma regla.
- Accesibilidad: revisada con axe-core en las siete vistas y los dos temas, sin fallas.
- README corto, versión en inglés, `REFERENCIA.md`, `CHANGELOG.md` y plantillas para reportar problemas.

## Hecho el 29/12/2026

- **Avisos:** notificación del sistema para lo alto y lo crítico, aunque la página esté cerrada. Se ajusta en Configurar, Avisos.
- **Aprender:** ocho lecciones con ataques simulados en la página, contadas por Claude, en `/aprender`.
- **Detección:** 38 reglas nuevas (`tecnicas.yml`) y `tools/medir.py`, que mide con ataques de Atomic Red Team sin ejecutarlos.
- **Ruido:** lee las órdenes en Base64 y baja el nivel solo si son una consulta de una lista corta, como listar una carpeta; no se marca a sí mismo; el simulacro cierra sus alertas.
- **Clave en el propio equipo:** `--clave`, o `"local_key": true` en `config.json`.
- Logos de lo que se ejecutó, cara y logo de la IA que lo abrió, y dorado para administrador, en la carretera, la red neuronal, el registro y la ficha.
- Regla `SIS-007`: aviso leve cuando un programa tuyo se abre como administrador.
- Seguridad: solo queda exento de alertas el proceso exacto del ayudante de la respuesta; los procesos vitales de Windows se reconocen por su ruta exacta;
  lo que corre como administrador pasa por las mismas reglas de puertos, firma y consumo; `PY-022` (nivel 4) solo aplica si la lista de claves se usa claramente para descartar. Vuelve a avisar más alto por módulos que las clasifican, como el complemento `security-guidance`.
- Un script de PowerShell abierto con `-File` se puede permitir por su huella, como los de Python. `PROC-003` ahora separa las alertas por script.

## Hecho el 28/12/2026

- Carretera más realista: tránsito que frena y cambia de carril, barreras, patrulla, y cielo, clima y humo según el estado del equipo.
- [Guía de uso](USO.md).
- Red neuronal: otra vista de lo mismo, con un botón para cambiar.
- Responder: pausar, terminar y poner en cuarentena desde la ficha, solo sobre programas del usuario.
- Respuesta automática con modo prueba (de fábrica) y real, reglas a elección y freno.
- Menos falsas alarmas: fotos `.img`, peticiones al propio equipo, el puerto local 54321 y módulos que solo comparan nombres de claves (ahora nivel 4).
- Corregido: en Windows sin WSL, si el SOC se cerraba de golpe, su agente de PowerShell seguía corriendo.

## Verificado el 28/12/2026

| Qué | Resultado |
|---|---|
| Windows 11 sin WSL, Python 3.9 y 3.13 | Pasan las pruebas. El SOC completo corrió y detectó un script de prueba |
| Termux, en un contenedor con Python 3.14 | Arranca, vigila y mide consumo. `--red` necesita `pkg install openssl-tool` |
| `--red`, con Chrome en modo teléfono | Rechaza sin clave o con una incorrecta. Con la correcta, todas las pantallas entran en el ancho |
| Inspección HTTPS, con un perfil de Chrome aparte | Se ve la petición con su proceso y certificado. El token de prueba quedó oculto |
| `HTTPS-activar.cmd` real, con la confirmación de Windows | Certificado instalado, proxy configurado y peticiones del navegador en el panel |
| Responder en Windows desde WSL, con una copia de `ping` | Pausa, reanuda, aísla y restaura idéntico. Tarda unos 2 s y no genera alertas propias |
| Activar y desactivar HTTPS | La lógica, en una copia aislada del registro y del almacén: restaura lo que había |

## Falta probar

- [ ] El analista con una clave real de GPT y de Gemini: hasta ahora, respuestas simuladas con el formato que documentan. Con Claude ya funcionó (30/12/2026).
- [ ] El panel con un lector de pantalla (NVDA u Orca) y manejado solo con el teclado.
- [ ] El dorado en Windows con un programa abierto de verdad como administrador: esta cuenta no puede hacerlo. Está probado con datos simulados.
- [ ] `HTTPS-desactivar.cmd` real, sobre la activación que ya se hizo.
- [ ] El panel desde un celular real. Con WSL hay que abrir antes el firewall de Hyper-V, que requiere administrador ([cómo](USO.md#desde-el-celular)).
- [ ] Las reglas de consumo con varios días de uso real. Con una hora y media, 153 de 165 programas ya tenían su valor habitual y solo avisó
  `CON-006`, por un navegador que subió de 3,5 a 5,7 GB.
- [ ] La respuesta automática en modo prueba durante varios días, antes de usar el modo real.
- [ ] macOS, BSD y un teléfono Android en equipos reales.
- [ ] Los avisos en Linux con escritorio, macOS y Android: están probados los textos y la orden, no la notificación en pantalla.
- [ ] Que el flujo `pruebas.yml` pase en GitHub Actions. Hasta el 30/12/2026 nunca llegó a arrancar: con el repositorio privado, GitHub lo frenaba por facturación.

## Falta hacer

- [ ] Ejecutar los ataques de Atomic Red Team en una máquina virtual. Hoy solo se leen ([evaluación](EVALUACION.md)).
- [ ] Fuera de Windows, de una orden de más de 32.768 caracteres las reglas leen el principio y el final, no el medio. Cuando pasa, avisa `NIX-035`.
- [ ] Muchas reglas de `tecnicas.yml` buscan dos partes a no más de unos cientos de caracteres, para no volverse lentas: separarlas con relleno las esquiva.
- [ ] Carriles por tipo de tráfico en la carretera de verdad. Por ahora están solo en Aprender.
- [ ] `RED-001` avisa una vez por IP: un servicio con muchas direcciones repite el aviso. No se agrupa por nombre porque lo define el dueño de la IP.
- [ ] Consumo: lectura y escritura en disco en macOS y BSD.
- [ ] Consumo: guardar el gráfico de la última hora al reiniciar. Hoy se conserva solo lo habitual de cada programa.
- [ ] La carpeta de datos, el paquete de Python y la clave del registro conservan el nombre anterior (`soc-l1`, `soc_l1`, `SOC-L1`).
  Cambiarlos exige migrar los datos existentes.
