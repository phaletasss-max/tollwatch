# Pendientes

**Quedamos acá: 24/12/2026.** Todo lo hecho hasta esta fecha está en `main`.

## Hecho

- Panel, carretera, ficha de cada vehículo, configuración y 173 reglas.
- Análisis de scripts de Python y simulador (`tools/simulacro.py`).
- Consumo: CPU, memoria y disco por programa, con aviso de lo anómalo (`CON-001` a `CON-007`).
- Nombre nuevo: TollWatch.

61 pruebas en verde en Kali (WSL) y en Alpine con Python 3.9.

## Falta probar

- [ ] Las reglas de consumo con varios días de uso real, y ajustar los umbrales si avisan de más. Hasta ahora se probaron con datos simulados.
- [ ] El panel desde un celular real con `--red`.
- [ ] `HTTPS-activar.cmd` y `HTTPS-desactivar.cmd` de punta a punta.
- [ ] Windows sin WSL, macOS, Android y BSD en equipos reales.
- [ ] Que el flujo `pruebas.yml` pase en GitHub Actions.

## Falta hacer

- [ ] Consumo: lectura y escritura en disco en macOS y BSD.
- [ ] Consumo: guardar el gráfico de la última hora al reiniciar. Hoy se conserva solo lo habitual de cada programa.
- [ ] La carpeta de datos, el paquete de Python y la clave del registro conservan el nombre anterior (`soc-l1`, `soc_l1`, `SOC-L1`).
  Cambiarlos exige migrar los datos existentes.
