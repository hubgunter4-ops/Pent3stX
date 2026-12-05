# Panel Metasploit standalone — Pent3stX (msfmcpd)

Versión standalone, solo stdlib (sin Flask), del panel de Metasploit de
Pent3stX. No sustituye a `Tools → Metasploit (local)` en `web-ui/`; es la
misma idea en un solo script, para usarlo en el lab sin arrancar el
workbench completo.

## Anclaje a la casilla de autorización

Este panel está anclado a la misma casilla que el panel principal:

> **“Confirmo que tengo autorización escrita para este alcance”**

En el panel principal esa casilla es `confirm_written_authorization`:
sin ella, `check` / `run` / detener sesión devuelven 409 sin llamar a
`msfmcpd`. Aquí el equivalente es un doble cerrojo:

1. `scope.example.yaml` → copiar a `scope.yaml` y poner
   `authorized: true` solo con autorización escrita para ese target.
2. `--authorize` en CLI, o la casilla en el panel web, en cada acción
   peligrosa.

Sin las dos cosas, generar payload, iniciar handler, portscan,
escribir en sesión y cerrar sesión se niegan. La lectura
(buscar módulos, hosts, servicios, sesiones) no necesita casilla.

## Guardrails

- Target fijado desde `scope.yaml`, solo `127.0.0.1`. Cualquier otro
  se rechaza; no hay override por CLI ni por panel.
- LHOST siempre `127.0.0.1`, hardcodeado. LPORT por defecto `4444`
  (desde `scope.yaml`).
- Una sola conexión a `msfmcpd` (MCP HTTP JSON-RPC 2.0,
  `http://127.0.0.1:3000/mcp` por defecto). El handler
  `exploit/multi/handler`, el recon y las sesiones reutilizan esa
  misma conexión; no se abre una segunda a `msfrpcd`.
- El token Bearer de `msfmcpd` va por `MSF_MCP_AUTH_TOKEN`, nunca
  en el repo. `msfmcpd` necesita `--enable-dangerous-actions`
  (o `MSF_MCP_DANGEROUS_ACTIONS=true`) para las acciones peligrosas;
  sin eso, el panel solo lee.

## Archivos

- `pent3stx_msf_panel.py` — el panel (CLI + web en `127.0.0.1:8899`).
- `armitage_mcp.py` — gemelo por CLI del panel: acciones estilo
  Armitage sobre la misma conexión MCP (ver abajo).
- `armitage-integracion.md` — cómo se integra con la GUI de Armitage
  (los dos comparten el mismo `msfrpcd`).
- `scope.example.yaml` — copiar a `scope.yaml` y completar.
- `findings.example.json` — 6 servicios, uno por plataforma.

## Uso

```bash
# msfmcpd en la máquina con Metasploit:
./msfmcpd --mcp-transport http --enable-dangerous-actions
export MSF_MCP_AUTH_TOKEN='<token>'

cp scope.example.yaml scope.yaml
# editar scope.yaml: authorized: true (solo con autorización escrita)

python3 pent3stx_msf_panel.py --scope scope.yaml check
python3 pent3stx_msf_panel.py --scope scope.yaml --mock recon
python3 pent3stx_msf_panel.py --scope scope.yaml serve --mock
# -> http://127.0.0.1:8899/
```

## CLI por acciones (estilo Armitage)

`armitage_mcp.py` reutiliza el cliente MCP y los guardarrailes del
panel, sin reinventarlos: una sola conexión a `msfmcpd`, RHOSTS/LHOST/
LPORT forzados desde `scope.yaml`, y el doble cerrojo
(`scope.yaml authorized: true` **y** `--authorize`) para las acciones
activas (`scan`, `check`, `exploit`, `write`, `stop`, `handler`,
`payload`). El panel se resuelve solo: basta con que esté en el mismo
directorio.

```bash
python3 armitage_mcp.py --scope scope.yaml status --mock
python3 armitage_mcp.py --scope scope.yaml search smb --mock
python3 armitage_mcp.py --scope scope.yaml exploit exploit windows/smb/ms17_010_eternalblue --authorize --dry-run
python3 armitage_mcp.py --scope scope.yaml sessions
```

Indicación en texto crudo (`run`): varias acciones en una sola orden,
un paso por `;` o por línea, verbos en español o inglés. Cada paso
corre con sus propios guardarrailes y si uno falla la cadena se
detiene. El resultado es un JSON con un elemento por paso.

```bash
python3 armitage_mcp.py --scope scope.yaml run "hosts; servicios; buscar smb" --mock
python3 armitage_mcp.py --scope scope.yaml run --file indicacion.txt --authorize
```

La GUI de Armitage y este script se integran por `msfrpcd` (los dos
comparten hosts, servicios, sesiones y jobs): ver
`armitage-integracion.md`.

## Payloads y correlación

Payloads `reverse_tcp` a `127.0.0.1:4444` con `msfvenom`:
APK Android, EXE/DLL Windows, ELF Linux, PowerShell, Python y PHP.
El handler se arranca antes que el payload, por la misma conexión
MCP, y la sesión entrante aparece en la tabla de sesiones.

`findings.example.json` trae un servicio por plataforma y `recon`
sugiere qué payload probar:

| Servicio | Módulo MSF | Payload sugerido |
|---|---|---|
| 445 smb, Windows | `smb_version`, `smb_ms17_010` | `windows-exe` (+ `windows-dll`, `windows-psh`) |
| 3389 rdp, Windows | `rdp_scanner` | `windows-exe` |
| 22 ssh, Linux | `ssh_version` | `linux-elf` (+ `python`) |
| 80 http, Apache + PHP | `http_version`, `dir_scanner` | `php` |
| 8000 http, Flask | `http_version`, `dir_scanner` | `python` |
| 5555 adb, Android | `adb_server_login` | `android-apk` |

Verificado en `--mock` / `--dry-run` (sin Metasploit instalado en
la máquina donde se preparó): `check`, `recon` con los 6 servicios,
7 payloads en dry-run, handler en dry-run, panel con `/api/status`
y `/api/sessions` OK y 403 sin autorización.
