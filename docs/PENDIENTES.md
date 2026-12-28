# Pendientes

**Quedamos acá: 28/12/2026.** Todo lo hecho hasta esta fecha está en `main`.

## Hecho el 28/12/2026

- Carretera más realista: tránsito que frena y cambia de carril, barreras, patrulla, y cielo, clima y humo según el estado del equipo.
- [Guía de uso](USO.md).
- Corregido: en Windows sin WSL, si el SOC se cerraba de golpe, su agente de PowerShell seguía corriendo.

## Verificado el 28/12/2026

| Qué | Resultado |
|---|---|
| Windows 11 sin WSL, Python 3.9 y 3.13 | Pasan las pruebas. El SOC completo corrió y detectó un script de prueba |
| Termux, en un contenedor con Python 3.14 | Arranca, vigila y mide consumo. `--red` necesita `pkg install openssl-tool` |
| `--red`, con Chrome en modo teléfono | Rechaza sin clave o con una incorrecta. Con la correcta, todas las pantallas entran en el ancho |
| Inspección HTTPS, con un perfil de Chrome aparte | Se ve la petición con su proceso y certificado. El token de prueba quedó oculto |
| `HTTPS-activar.cmd` real, con la confirmación de Windows | Certificado instalado, proxy configurado y peticiones del navegador en el panel |
| Activar y desactivar HTTPS | La lógica, en una copia aislada del registro y del almacén: restaura lo que había |

## Falta probar

- [ ] `HTTPS-desactivar.cmd` real, sobre la activación que ya se hizo.
- [ ] El panel desde un celular real. Con WSL hay que abrir antes el firewall de Hyper-V, que requiere administrador ([cómo](USO.md#desde-el-celular)).
- [ ] Las reglas de consumo con varios días de uso real. Con una hora y media, 153 de 165 programas ya tenían su valor habitual y solo avisó
  `CON-006`, por un navegador que subió de 3,5 a 5,7 GB.
- [ ] macOS, BSD y un teléfono Android en equipos reales.
- [ ] Que el flujo `pruebas.yml` pase en GitHub Actions: se ve en la pestaña Actions del repositorio.

## Falta hacer

- [ ] `PY-006` marca herramientas de seguridad que mencionan los comandos que buscan. Hoy se resuelve permitiendo el script.
- [ ] Consumo: lectura y escritura en disco en macOS y BSD.
- [ ] Consumo: guardar el gráfico de la última hora al reiniciar. Hoy se conserva solo lo habitual de cada programa.
- [ ] La carpeta de datos, el paquete de Python y la clave del registro conservan el nombre anterior (`soc-l1`, `soc_l1`, `SOC-L1`).
  Cambiarlos exige migrar los datos existentes.
