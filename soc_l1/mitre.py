"""Técnicas ATT&CK: nombre en español y tácticas a las que pertenece cada una."""
TECHNIQUES = {
    "T1003": "Volcado de credenciales", "T1005": "Datos del equipo local", "T1018": "Equipos remotos", "T1021": "Servicios remotos",
    "T1027": "Archivos ofuscados", "T1033": "Usuarios del sistema", "T1036": "Suplantación", "T1037": "Scripts de inicio",
    "T1040": "Captura de tráfico", "T1041": "Exfiltración por C2", "T1046": "Servicios de red", "T1047": "WMI",
    "T1048": "Exfiltración por otro protocolo", "T1053": "Tareas programadas", "T1055": "Inyección en procesos",
    "T1056": "Captura de teclado", "T1059": "Intérpretes de comandos", "T1070": "Borrado de rastros", "T1071": "Protocolos de aplicación",
    "T1078": "Cuentas válidas", "T1087": "Descubrimiento de cuentas", "T1090": "Proxy", "T1098": "Manipulación de cuentas",
    "T1105": "Descarga de herramientas", "T1110": "Fuerza bruta", "T1113": "Captura de pantalla", "T1112": "Modificación del registro",
    "T1127": "Utilidades de desarrollo", "T1133": "Servicios remotos externos", "T1136": "Creación de cuentas",
    "T1140": "Decodificación", "T1190": "Explotación de servicio público", "T1197": "Tareas BITS", "T1204": "Ejecución por el usuario",
    "T1218": "Binarios del sistema", "T1219": "Acceso remoto", "T1222": "Cambio de permisos", "T1482": "Confianza de dominios",
    "T1485": "Destrucción de datos", "T1486": "Cifrado de datos", "T1490": "Impedir recuperación", "T1496": "Secuestro de recursos", "T1497": "Evasión de análisis", "T1505": "Componentes de servidor",
    "T1543": "Servicios del sistema", "T1546": "Ejecución por evento", "T1547": "Arranque automático", "T1548": "Elevación de privilegios",
    "T1552": "Credenciales sin protección", "T1555": "Almacenes de contraseñas", "T1562": "Desactivar defensas",
    "T1564": "Ocultamiento", "T1565": "Manipulación de datos", "T1566": "Phishing", "T1567": "Exfiltración a la web",
    "T1560": "Compresión de datos", "T1569": "Servicios de ejecución", "T1571": "Puertos no estándar", "T1572": "Túneles", "T1574": "Secuestro de ejecución",
}

_BY_TACTIC = {
    "initial-access": "T1078 T1133 T1190 T1566",
    "execution": "T1047 T1053 T1059 T1204 T1569",
    "persistence": "T1037 T1053 T1078 T1098 T1112 T1133 T1136 T1197 T1505 T1543 T1546 T1547 T1574",
    "privilege-escalation": "T1037 T1053 T1055 T1078 T1098 T1543 T1546 T1547 T1548 T1574",
    "defense-evasion": "T1027 T1036 T1055 T1070 T1078 T1112 T1127 T1140 T1197 T1218 T1222 T1497 T1548 T1562 T1564 T1574",
    "credential-access": "T1003 T1040 T1056 T1110 T1552 T1555",
    "discovery": "T1018 T1033 T1040 T1046 T1087 T1482",
    "lateral-movement": "T1021",
    "collection": "T1005 T1056 T1113 T1560",
    "command-and-control": "T1071 T1090 T1105 T1219 T1571 T1572",
    "exfiltration": "T1041 T1048 T1567",
    "impact": "T1485 T1486 T1490 T1496 T1565",
}
TACTICS_OF = {}
for _tactic, _ids in _BY_TACTIC.items():
    for _t in _ids.split():
        TACTICS_OF.setdefault(_t, []).append(_tactic)


def pairs(tactics, techniques):
    """Pares (táctica, técnica) válidos de una regla. Una técnica desconocida se muestra en todas las tácticas declaradas."""
    out = []
    for t in dict.fromkeys(x.split(".")[0] for x in techniques):
        known = TACTICS_OF.get(t)
        out += [(k, t) for k in tactics if not known or k in known] or [(known[0], t)] if known or tactics else []
    return out
