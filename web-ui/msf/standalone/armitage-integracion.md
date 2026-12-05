# Integración de armitage_mcp.py con Armitage

## La idea en una línea

Armitage (la GUI en Java) y `armitage_mcp.py` (el script por acciones)
no se hablan entre sí: **los dos se conectan al mismo msfrpcd** y
comparten su estado (hosts, servicios, sesiones, jobs). Lo que hace uno
lo ve el otro.

```
Armitage (GUI Java) ──┐
                       ├─► msfrpcd 127.0.0.1:55553 ──► Metasploit (módulos, sesiones)
msfmcpd (MCP) ─────────┘        ▲ msfmcpd levanta y gestiona msfrpcd
  ▲
  └─ armitage_mcp.py (CLI por acciones + run en texto crudo)
```

## Puesta en marcha

1. Arranca msfmcpd (él levanta msfrpcd en 55553):
   `./msfmcpd --mcp-transport http --enable-dangerous-actions`
2. Apunta el token que imprime a `MSF_MCP_AUTH_TOKEN` para el script.
3. Abre Armitage y conéctalo a ese mismo msfrpcd:
   host `127.0.0.1`, puerto `55553`, usuario/contraseña de msfrpcd
   (los que msfmcpd configuró al arrancar), SSL activado.
4. El script y Armitage ya comparten el workspace `default`.

## Qué se sincroniza

| Lo hace el script | Se ve en Armitage |
|---|---|
| `scan` / `run "escanear"` | Hosts y servicios en Targets |
| `exploit` / `run "...; explotar ..."` | Sesión nueva en la vista de sesiones |
| `jobs` | Jobs activos |
| `handler` | Listener esperando la conexión |

Y al revés: un exploit lanzado a mano en Armitage aparece en
`sessions` del script, y `read`/`write` pueden hablar con esa sesión.

## Qué NO se integra

- Armitage no habla MCP: la indicación en texto crudo (`run`) es solo
  del script. Armitage ve sus **efectos**, no la orden.
- El candado de scope (127.0.0.1, `authorized: false` por defecto)
  vive en el script y en el panel, **no en msfrpcd ni en Armitage**.
  En la GUI no hay ese candado: ahí el alcance lo cuidas tú, solo
  objetivos de tu laboratorio.
- El panel web standalone (`web-ui/msf/standalone/`) es el equivalente
  web de Armitage para este flujo: misma conexión MCP, mismo scope.

## Si lo que quieres es generar una app estilo Armitage

El panel standalone ya es esa app (web, stdlib, mismo MCP). El script
es su gemelo por CLI. Generar otra app distinta sería duplicar el
mismo flujo; lo que falta por decidir es cuál de las dos caras
(web o GUI de Armitage) quieres usar como principal.
