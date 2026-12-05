#!/usr/bin/env python3
"""
Armitage en codigo, por acciones, sobre el MCP de Metasploit (msfmcpd).

Es el flujo de Armitage sin la GUI: conectar una sola vez a msfmcpd y
ejecutar acciones contra el lab por la misma conexion MCP que usa el panel
Pent3stX (pent3stx_msf_panel.py). No reinventa nada: reutiliza el cliente
MsfMcpClient, la validacion de scope y el doble cerrojo de autorizacion
del panel. Solo stdlib.

MAPA ARMITAGE -> ACCION:
  Conectar / ver estado     status
  Hosts                     hosts
  Servicios                 services
  Buscar exploit/auxiliar   search <texto>
  Info del modulo           info <tipo> <nombre>
  Escanear (portscan)       scan [--ports 1-1024]
  Check del modulo          check <tipo> <nombre> [--opt K=V]
  Lanzar exploit            exploit <tipo> <nombre> [--opt K=V]
  Sesiones                  sessions
  Leer sesion               read <id>
  Escribir en sesion        write <id> <comando>
  Cerrar sesion             stop <id>
  Resultado de un job       results <uuid>
  Jobs en curso             jobs
  Handler (listener)        handler <kind>
  Generar payload           payload <kind> [--dry-run]
  Correlacion Pent3stX      recon

GUARDARRAILES (los mismos del panel, no se pueden relajar por CLI):
  * Target fijo: solo 127.0.0.1 desde scope.yaml. Cualquier otro target
    hace que el script se niegue. RHOSTS/LHOST/LPORT se fuerzan desde
    scope.yaml: si los pasas en --opt, se rechazan.
  * Doble cerrojo para acciones activas (scan, check, exploit, write,
    stop, handler, payload): scope.yaml con authorized: true Y el flag
    --authorize en esa ejecucion. Sin uno de los dos, nada peligroso corre.
    Las pasivas (status, hosts, services, search, info, sessions, read,
    results, jobs, recon) no necesitan autorizacion.
  * --dry-run muestra lo que haria sin ejecutar, pero sigue exigiendo
    autorizacion en acciones activas (regla del panel).
  * --mock trabaja sin msfmcpd real, con datos de ejemplo.

USO:
  python3 armitage_mcp.py --scope scope.yaml status --mock
  python3 armitage_mcp.py --scope scope.yaml hosts --mock
  python3 armitage_mcp.py --scope scope.yaml search smb --mock
  python3 armitage_mcp.py --scope scope.yaml exploit exploit windows/smb/ms17_010_eternalblue --authorize --dry-run
  python3 armitage_mcp.py --scope scope.yaml sessions
  python3 armitage_mcp.py --scope scope.yaml write 1 "sysinfo" --authorize

INDICACION EN TEXTO CRUDO (varias acciones en una sola orden):
  python3 armitage_mcp.py --scope scope.yaml run "hosts; servicios; buscar smb" --mock
  python3 armitage_mcp.py --scope scope.yaml run "escanear; explotar exploit windows/smb/ms17_010_eternalblue; sesiones" --authorize
  python3 armitage_mcp.py --scope scope.yaml run --file indicacion.txt --authorize
  Un paso por ';' o por linea; los verbos valen en espanol o ingles.
  Cada paso se ejecuta con sus propios guardarrailes y si uno falla la
  cadena se detiene. El resultado es un JSON con un elemento por paso.

ARRANQUE DE msfmcpd (en la maquina con Metasploit, Kali/lab):
  ./msfmcpd --mcp-transport http --enable-dangerous-actions
  # El token Bearer va en MSF_MCP_AUTH_TOKEN o en scope.yaml -> msf.mcp_token.
"""
from __future__ import annotations

import argparse
import json
import shlex
import sys
from pathlib import Path

# --- localizar el panel (su cliente MCP y sus guardarrailes) ---
_HERE = Path(__file__).resolve().parent
_CANDIDATES = [
    _HERE / "pr-standalone" / "web-ui-msf-standalone" / "pent3stx_msf_panel.py",
    _HERE / "pent3stx_msf_panel.py",
    Path("pr-standalone") / "web-ui-msf-standalone" / "pent3stx_msf_panel.py",
    Path("pent3stx_msf_panel.py"),
]


def _load_panel(panel_path: str | None):
    import importlib.util

    paths = [Path(panel_path)] if panel_path else _CANDIDATES
    for p in paths:
        if p.is_file():
            spec = importlib.util.spec_from_file_location("pent3stx_msf_panel", str(p))
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise SystemExit(
        "ERROR: no se encontro pent3stx_msf_panel.py. Pasa --panel con su ruta "
        "(pr-standalone/web-ui-msf-standalone/pent3stx_msf_panel.py)."
    )


# Acciones activas: exigen el doble cerrojo (scope authorized:true + --authorize).
ACTIVE_ACTIONS = {"scan", "check", "exploit", "write", "stop", "handler", "payload"}
# Opciones que el usuario NO puede fijar: se fuerzan desde scope.yaml.
FORCED_OPTS = {"RHOSTS", "RHOST", "LHOST", "LPORT"}
MODULE_TYPES = ("exploit", "auxiliary", "post")


def _parse_opts(pairs: list[str]) -> dict:
    opts: dict = {}
    for pair in pairs or []:
        if "=" not in pair:
            raise SystemExit(f"ERROR: --opt debe ser K=V, llego {pair!r}")
        k, v = pair.split("=", 1)
        k = k.strip().upper()
        if k in FORCED_OPTS:
            raise SystemExit(
                f"ERROR: {k} no se acepta en --opt: se fuerza desde scope.yaml "
                f"(RHOSTS=target, LHOST=127.0.0.1, LPORT=lport). Quitalo de --opt."
            )
        opts[k] = v
    return opts


def _force_target_opts(panel, scope: dict, opts: dict) -> dict:
    """RHOSTS/LHOST/LPORT siempre desde scope.yaml; lo demas, del usuario."""
    forced = {"RHOSTS": scope["target"], "LHOST": panel.LHOST, "LPORT": scope["lport"]}
    return {**opts, **forced}


# Verbos en espanol (y alias) -> accion canonica. La indicacion en texto
# crudo puede venir en espanol: "hosts; servicios; buscar smb".
VERB_ALIASES = {
    "estado": "status", "status": "status",
    "hosts": "hosts",
    "servicios": "services", "services": "services",
    "buscar": "search", "search": "search",
    "info": "info",
    "escanear": "scan", "scan": "scan",
    "revisar": "check", "check": "check",
    "explotar": "exploit", "lanzar": "exploit", "exploit": "exploit",
    "sesiones": "sessions", "sessions": "sessions",
    "leer": "read", "read": "read",
    "escribir": "write", "write": "write",
    "cerrar": "stop", "stop": "stop",
    "resultados": "results", "results": "results",
    "trabajos": "jobs", "jobs": "jobs",
    "recon": "recon", "reconocer": "recon",
    "handler": "handler", "payload": "payload",
}


def _split_steps(text: str) -> list[str]:
    """Una indicacion en texto crudo -> lista de pasos.
    Separadores: ';' y saltos de linea. Un paso por linea o por ';'."""
    parts: list[str] = []
    for chunk in text.replace("\r\n", "\n").split("\n"):
        parts.extend(chunk.split(";"))
    return [p.strip() for p in parts if p.strip()]


def main(argv=None):
    _argv = list(argv) if argv is not None else sys.argv[1:]
    _extra = {}
    for _f in ("--authorize", "--dry-run", "--mock"):
        _extra[_f] = _f in _argv
        while _f in _argv:
            _argv.remove(_f)
    argv = _argv

    ap = argparse.ArgumentParser(
        prog="armitage_mcp",
        description="Armitage en codigo por acciones sobre el MCP de Metasploit (lab-only, target 127.0.0.1).",
    )
    ap.add_argument("--scope", default="scope.yaml", help="scope.yaml con el target fijo (def: scope.yaml)")
    ap.add_argument("--panel", default=None, help="ruta a pent3stx_msf_panel.py (def: la del workspace)")
    ap.add_argument("--mcp-url", default=None, help="URL MCP de msfmcpd (def: la de scope.yaml)")
    ap.add_argument("--mcp-token", default=None, help="Bearer de msfmcpd (mejor MSF_MCP_AUTH_TOKEN)")
    ap.add_argument("--mock", action="store_true", help="sin msfmcpd real: datos de ejemplo, nada se ejecuta")
    ap.add_argument("--dry-run", action="store_true", help="muestra lo que haria sin ejecutar nada peligroso")
    ap.add_argument("--authorize", action="store_true", help="casilla de autorizacion (requerida para acciones activas)")
    ap.add_argument("--outdir", default="payloads", help="donde guardar payloads (def: payloads)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="estado: scope, LHOST, conexion msfmcpd")
    sub.add_parser("hosts", help="hosts del workspace (msf_host_info)")
    sub.add_parser("services", help="servicios del workspace (msf_service_info)")
    s = sub.add_parser("search", help="buscar modulos (msf_search_modules)")
    s.add_argument("query")
    s.add_argument("--limit", type=int, default=20)
    i = sub.add_parser("info", help="info de un modulo (msf_module_info)")
    i.add_argument("type", choices=MODULE_TYPES)
    i.add_argument("name")
    ps = sub.add_parser("scan", help="portscan TCP auxiliary (ACTIVA: exige autorizacion)")
    ps.add_argument("--ports", default="1-1024")
    c = sub.add_parser("check", help="check de un modulo (ACTIVA: exige autorizacion)")
    c.add_argument("type", choices=MODULE_TYPES)
    c.add_argument("name")
    c.add_argument("--opt", action="append", default=[], help="opcion K=V (RHOSTS/LHOST/LPORT se fuerzan)")
    e = sub.add_parser("exploit", help="lanzar un modulo (ACTIVA: exige autorizacion)")
    e.add_argument("type", choices=MODULE_TYPES)
    e.add_argument("name")
    e.add_argument("--opt", action="append", default=[], help="opcion K=V (RHOSTS/LHOST/LPORT se fuerzan)")
    sub.add_parser("sessions", help="listar sesiones (msf_session_list)")
    r = sub.add_parser("read", help="leer salida pendiente de una sesion")
    r.add_argument("session_id", type=int)
    w = sub.add_parser("write", help="escribir en una sesion (ACTIVA: exige autorizacion)")
    w.add_argument("session_id", type=int)
    w.add_argument("data")
    st = sub.add_parser("stop", help="cerrar una sesion (ACTIVA: exige autorizacion)")
    st.add_argument("session_id", type=int)
    res = sub.add_parser("results", help="resultado de un job por uuid (msf_module_results)")
    res.add_argument("uuid")
    sub.add_parser("jobs", help="jobs en curso (msf_running_stats)")
    sub.add_parser("recon", help="correlaciona findings Pent3stX con modulos MSF")
    h = sub.add_parser("handler", help="inicia exploit/multi/handler como job (ACTIVA)")
    h.add_argument("kind", nargs="?", default="windows-exe")
    g = sub.add_parser("payload", help="genera un payload con msfvenom (ACTIVA)")
    g.add_argument("kind")
    rn = sub.add_parser("run", help="ejecuta varias acciones desde una indicación en texto crudo ('a; b; c')")
    rn.add_argument("text", nargs="*", help="indicación en texto crudo, pasos separados por ';' o por línea")
    rn.add_argument("--file", default=None, help="lee la indicación de un archivo .txt (un paso por línea)")

    args = ap.parse_args(argv)
    args.authorize = args.authorize or _extra["--authorize"]
    args.dry_run = args.dry_run or _extra["--dry-run"]
    args.mock = args.mock or _extra["--mock"]

    # Texto crudo de `run`: se resuelve antes de crear el cliente para que
    # un --mock dentro de la indicacion tambien valga.
    if args.cmd == "run":
        if args.file:
            try:
                args.run_text = Path(args.file).read_text(encoding="utf-8")
            except OSError as e:
                print(f"ERROR run: no se pudo leer {args.file}: {e}", file=sys.stderr)
                return 2
        else:
            args.run_text = " ".join(args.text or [])
        if "--mock" in args.run_text:
            args.mock = True

    panel = _load_panel(args.panel)
    try:
        scope = panel.validate_scope(panel.parse_scope_yaml(args.scope))
    except (panel.ScopeError, OSError) as e:
        print(f"ERROR scope: {e}", file=sys.stderr)
        return 2

    url = args.mcp_url or scope["mcp_url"]
    token = args.mcp_token or scope["mcp_token"]
    client = panel.MsfMcpClient(url, token, mock=args.mock)

    def out(obj):
        print(json.dumps(obj, indent=2, ensure_ascii=False))

    def need_auth(action: str):
        panel.require_authorization(scope, args.authorize, action)

    class _StepError(Exception):
        pass

    def run_one(a) -> tuple[int, object]:
        """Ejecuta UNA accion y devuelve (codigo, resultado JSON).
        `a` trae los argumentos de la accion; los flags de ejecucion
        (--authorize, --dry-run, --mock) se leen de `args` (nivel run)."""
        dry_run = args.dry_run or args.mock
        cmd = a.cmd
        try:
            if cmd == "status":
                try:
                    info = client.initialize()
                    return 0, {"mcp_ok": True, "mcp": info,
                         "scope": {k: scope[k] for k in ("name", "target", "authorized", "lport", "workspace")},
                         "lhost": panel.LHOST}
                except Exception as e:
                    return 1, {"mcp_ok": False, "error": str(e), "lhost": panel.LHOST,
                         "scope_target": scope["target"]}
            if cmd == "hosts":
                return 0, client.host_info(workspace=scope["workspace"])
            if cmd == "services":
                return 0, client.service_info(workspace=scope["workspace"])
            if cmd == "search":
                return 0, client.search_modules(a.query, limit=a.limit)
            if cmd == "info":
                return 0, client.module_info(a.type, a.name)
            if cmd == "scan":
                return 0, panel.run_portscan(client, scope, args.authorize, a.ports, dry_run=dry_run)
            if cmd in ("check", "exploit"):
                need_auth(f"{cmd} {a.type}/{a.name}")
                opts = _force_target_opts(panel, scope, _parse_opts(a.opt))
                if dry_run:
                    return 0, {"dry_run": True, "action": cmd, "type": a.type, "name": a.name,
                         "options": opts,
                         "note": "no se ejecuto nada; quita --dry-run para ejecutar con --authorize"}
                if cmd == "check":
                    return 0, client.module_check(a.type, a.name, opts)
                res = client.module_execute(a.type, a.name, opts)
                data = res.get("data", res) if isinstance(res, dict) else res
                return 0, {"module": a.name, "type": a.type, "options": opts,
                     "job_id": data.get("job_id") if isinstance(data, dict) else None,
                     "uuid": data.get("uuid") if isinstance(data, dict) else None,
                     "poll": "results <uuid> para el resultado; sessions para sesiones nuevas"}
            if cmd == "sessions":
                return 0, client.session_list()
            if cmd == "read":
                return 0, client.session_read(a.session_id)
            if cmd == "write":
                need_auth("escribir en sesion")
                return 0, client.session_write(a.session_id, a.data)
            if cmd == "stop":
                need_auth("cerrar sesion")
                return 0, client.session_stop(a.session_id)
            if cmd == "results":
                return 0, client.module_results(a.uuid)
            if cmd == "jobs":
                return 0, client.running_stats()
            if cmd == "recon":
                findings = panel.load_findings(scope["findings_file"], client, scope["workspace"])
                return 0, {"findings": len(findings), "correlated": panel.correlate_findings(findings)}
            if cmd == "handler":
                return 0, panel.start_handler(client, a.kind, scope["lport"], scope, args.authorize,
                                        dry_run=dry_run)
            if cmd == "payload":
                return 0, panel.generate_payload(a.kind, scope["lport"], Path(args.outdir),
                                           args.authorize, scope, dry_run=dry_run)
            if cmd == "run":
                raise _StepError("run no se puede anidar dentro de otra indicacion")
            raise _StepError(f"accion desconocida: {cmd!r}")
        except (panel.AuthorizationError, panel.ScopeError, panel.MsfError) as e:
            raise _StepError(str(e))

    # --- indicacion en texto crudo: varias acciones en una sola orden ---
    if args.cmd == "run":
        steps = _split_steps(args.run_text)
        if not steps:
            print("ERROR run: la indicación está vacía (pasos separados por ';' o por línea)",
                  file=sys.stderr)
            return 2
        results: list[dict] = []
        for step_text in steps:
            try:
                tokens = shlex.split(step_text)
            except ValueError as e:
                results.append({"step": step_text, "ok": False,
                                "error": f"no se pudo leer el paso: {e}"})
                out({"action": "run", "steps": results})
                return 3
            for _f in ("--authorize", "--dry-run", "--mock"):
                while _f in tokens:
                    tokens.remove(_f)
                    if _f == "--authorize":
                        args.authorize = True
                    elif _f == "--dry-run":
                        args.dry_run = True
                    # --mock ya se detecto antes de crear el cliente
            if not tokens:
                continue
            verb = tokens[0].lower()
            if verb not in VERB_ALIASES:
                results.append({"step": step_text, "ok": False,
                                "error": f"verbo desconocido: {verb!r}. Verbos: "
                                         f"{', '.join(sorted(VERB_ALIASES))}"})
                out({"action": "run", "steps": results})
                return 3
            tokens[0] = VERB_ALIASES[verb]
            try:
                step_args = ap.parse_args(tokens)
            except SystemExit:
                results.append({"step": step_text, "ok": False,
                                "error": "no se pudieron interpretar los argumentos del paso"})
                out({"action": "run", "steps": results})
                return 3
            try:
                code, res = run_one(step_args)
            except _StepError as e:
                results.append({"step": step_text, "action": step_args.cmd, "ok": False,
                                "error": str(e)})
                out({"action": "run", "steps": results})
                return 3
            except SystemExit as e:
                results.append({"step": step_text, "action": step_args.cmd, "ok": False,
                                "error": f"opción inválida en el paso: {e}"})
                out({"action": "run", "steps": results})
                return 3
            results.append({"step": step_text, "action": step_args.cmd, "ok": code == 0,
                            "result": res})
            if code != 0:
                out({"action": "run", "steps": results})
                return code
        out({"action": "run", "steps": results})
        return 0

    try:
        code, res = run_one(args)
    except _StepError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 3
    if res is not None:
        out(res)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
