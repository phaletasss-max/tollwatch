# Contribuir

1. `./soc.sh test` tiene que pasar.
2. Una regla nueva necesita `id` (UUID), `soc.key` única, etiquetas ATT&CK, falsos positivos conocidos y una prueba en `tests/test_soc.py`:
   un caso que la active y, si es ruidosa, uno normal que no.
3. Las reglas tienen que ser propias. No copies reglas de otros proyectos sin revisar su licencia.
4. Sin dependencias nuevas salvo que sean imprescindibles: hoy alcanza con PyYAML.
5. No adjuntes bases, capturas ni registros reales. Para capturas de pantalla, `python3 tools/demo.py`.

El formato de las reglas está en [docs/REGLAS.md](docs/REGLAS.md).
