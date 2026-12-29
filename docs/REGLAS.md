# Escribir reglas

Las reglas usan el formato [Sigma](https://sigmahq.io). Un archivo puede tener varias, separadas por `---`. Se cargan de tres lugares:
`soc_l1/rules/`, la carpeta `rules` dentro de los datos y las carpetas de `rule_dirs`. Después de un cambio, reiniciá el SOC.

```yaml
title: Bloc de notas conectado a Internet
logsource: { category: network_connection, product: windows }
detection:
  sel: { Image|endswith: '\notepad.exe', Initiated: 'true', Scope: publica }
  condition: sel
level: high
tags: [attack.command-and-control, attack.t1071]
falsepositives: [Ninguno conocido]
soc: { key: MIA-001, level: 13, title: "{ProcessName} se conectó a {Remote}" }
```

`./soc.sh --check-rules carpeta` valida e informa qué no se pudo cargar. Una regla con una función no admitida se rechaza con un
aviso: nunca se ignora esa parte en silencio.

## La sección `soc` (opcional)

| Campo | Uso |
|---|---|
| `key` | Clave corta que se ve en el panel |
| `level` | Nivel de 0 a 15. Sin él se usa `level` de Sigma: informational 1, low 4, medium 8, high 12, critical 15. Con 0 no alerta: solo alimenta correlaciones |
| `title` | Título de la alerta, con `{Campo}` |
| `group` | Campos que definen «la misma alerta»: si coinciden, suma una repetición |
| `playbook` | Pasos de revisión: IOC, IN, PROC, BEACON, SCAN, LISTEN, HTTP, PERS, AUTH, AV, LOG, IDS, SCRIPT, POL, USAGE |

## Fuentes y campos

| `category` | Campos principales |
|---|---|
| `network_connection` | Image, CommandLine, ParentImage, Initiated (`true` sale, `false` entra), SourceIp, DestinationIp, DestinationPort, DestinationHostname, Protocol |
| `process_creation` | Image, CommandLine, ParentImage, ParentCommandLine |
| `file_event` | TargetFilename, Action (`creado`, `modificado`, `eliminado`), Hashes |
| `registry_set` | TargetObject, Details, Action |
| `ps_script` | ScriptBlockText, Path |
| `proxy` | c-uri, cs-host, cs-method, cs-uri-path, sc-status, c-useragent |
| `listening_port` (propia) | LocalIp, LocalPort, Scope (`red`, `loopback`) |
| `script_execution` (propia) | Script, ScriptName, ScriptHash, ScriptKind (`archivo`, `-c`, `-m`, `entrada`, `tubería`, `interactivo`), Indicators, Lines, Hosts, Origin |
| `process_behavior` (propia) | Behavior (`consola_en_red`), RemoteIp, RemotePort, LocalPort, Origin |
| `resource_usage` (propia) | Promedios de 5 minutos por programa: CpuPercent, CpuCores, CpuTimes (veces lo habitual), BusyMinutes, MemoryMB, MemoryPercent, MemoryTimes, MemoryGrowthMB, ReadMBs, WriteMBs, Processes |
| `suricata` (propia) | Signature, SignatureId, AlertSeverity, SourceIp, DestinationIp |

Campos propios en conexiones y procesos: `ProcessName`, `ParentName`, `Remote`, `RemoteIp`, `RemotePort`, `LocalPort`, `Scope` (`lan`, `publica`),
`Owner` (`usuario`, `sistema`, `desconocido`) y `SignatureStatus` (`valid`, `unsigned`, `invalid`, `unknown`). `RemoteIp` siempre es el otro
equipo, en cualquier dirección.

Para registros se usa `service`: `windefend`, `system`, `openssh`, `taskscheduler`, `firewall-as`, `terminalservices-localsessionmanager`,
`terminalservices-remoteconnectionmanager` en Windows; `sshd`, `sudo`, `su`, `useradd`, `cron`, `auth` en Linux.

## Qué se admite de Sigma

- Modificadores: `contains`, `startswith`, `endswith`, `all`, `re` (con `i`), `cidr`, `gt`, `gte`, `lt`, `lte`, `exists`, `cased`, `windash`.
- Condiciones: `and`, `or`, `not`, paréntesis, `1 of x*`, `all of x*`, `all of them`, y listas de palabras.
- Correlaciones `event_count` y `value_count` con `gte`:

```yaml
title: Muchas conexiones a puertos distintos
correlation:
  type: value_count
  rules: [saliente]        # `name`, `id` o clave de otra regla
  group-by: [ProcessName, RemoteIp]
  timespan: 1m
  condition: { gte: 10, field: RemotePort }
```

La regla base deja de alertar sola, salvo que la correlación tenga `generate: true`.

Muchas reglas públicas de Sigma dependen de datos que solo da Sysmon o un administrador, como los hashes o `OriginalFileName`: cargan, pero esas partes
nunca coinciden. Revisá también su licencia (DRL) antes de redistribuirlas.

## Medir si una regla sirve

`python3 tools/medir.py atomic-red-team/atomics` lee los ataques de [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) sin ejecutarlos y dice
qué porcentaje reconocen las reglas. Con `--faltan` muestra los que se escapan de la mitad de práctica; el número que vale es el de control. El antivirus puede
bloquear algunos de esos archivos: es normal, no lo desactives.

El campo `Decoded` trae el texto de una orden que venía en Base64, si se pudo leer entera. También se agrega a `CommandLine`.
