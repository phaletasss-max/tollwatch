# Pendientes

**Quedamos acá: 29/12/2026.** Todo lo hecho hasta esta fecha está en `main`.

## Hecho el 29/12/2026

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

- [ ] El dorado en Windows con un programa abierto de verdad como administrador: esta cuenta no puede hacerlo. Está probado con datos simulados.
- [ ] `HTTPS-desactivar.cmd` real, sobre la activación que ya se hizo.
- [ ] El panel desde un celular real. Con WSL hay que abrir antes el firewall de Hyper-V, que requiere administrador ([cómo](USO.md#desde-el-celular)).
- [ ] Las reglas de consumo con varios días de uso real. Con una hora y media, 153 de 165 programas ya tenían su valor habitual y solo avisó
  `CON-006`, por un navegador que subió de 3,5 a 5,7 GB.
- [ ] La respuesta automática en modo prueba durante varios días, antes de usar el modo real.
- [ ] macOS, BSD y un teléfono Android en equipos reales.
- [ ] Que el flujo `pruebas.yml` pase en GitHub Actions: se ve en la pestaña Actions del repositorio.

## Falta hacer

De la [evaluación](EVALUACION.md):

- [ ] Notificación del sistema para las alertas altas y críticas: hoy solo se ven con la página abierta.
- [ ] `PY-008` se dispara con el propio `__main__.py` de TollWatch.
- [ ] `WEB-003` repite una alerta por cada descarga del mismo sitio.
- [ ] El simulacro deja sus alertas abiertas y parecen reales: marcarlas como prueba.
- [ ] Probar la detección con ataques hechos por terceros, en una máquina virtual.

Lo demás:

- [ ] Modo para aprender, pensado para principiantes: carriles por tipo de tráfico (web, descargas, administración remota, DNS), lecciones con ataques simulados
  y Claude explicando. El primer paso es el corto de `tools/corto`.
- [ ] `NIX-001`, `NIX-002` y `NIX-005` también saltan con texto citado dentro de un comando, como los que arman los asistentes de programación.
  Por eso no están entre las reglas que cortan solas.
- [ ] `RED-001` avisa una vez por IP: un servicio con muchas direcciones repite el aviso. No se agrupa por nombre porque lo define el dueño de la IP.
- [ ] Consumo: lectura y escritura en disco en macOS y BSD.
- [ ] Consumo: guardar el gráfico de la última hora al reiniciar. Hoy se conserva solo lo habitual de cada programa.
- [ ] La carpeta de datos, el paquete de Python y la clave del registro conservan el nombre anterior (`soc-l1`, `soc_l1`, `SOC-L1`).
  Cambiarlos exige migrar los datos existentes.
