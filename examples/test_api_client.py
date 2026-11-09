"""
Cliente de prueba para la API REST de FIREWALLx con Sistema de Autorización por Tickets.

Demuestra:
1. Rechazo inmediato de llamadas sin ticket (401 Unauthorized).
2. Solicitud de Ticket a la TUI de FIREWALLx.
3. Espera de la autorización interactiva del usuario (Permanente, 6 min o 1 hora).
4. Acceso autenticado mediante Header 'Authorization: Bearer <ticket>' a métricas y control de reglas.
"""

import urllib.request
import urllib.error
import json
import os
import sys

API_BASE = "http://127.0.0.1:8388"

def make_request(url, method="GET", headers=None, data=None):
    if headers is None:
        headers = {}
    
    body_bytes = None
    if data is not None:
        body_bytes = json.dumps(data).encode("utf-8")
        headers["Content-Type"] = "application/json"
    
    req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=50) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8")
        try:
            return e.code, json.loads(err_body)
        except Exception:
            return e.code, {"raw_error": err_body}
    except Exception as e:
        return 0, {"error": str(e)}

def main():
    print("=" * 65)
    print("   FIREWALLx — Verificación de Compatibilidad de API por Tickets")
    print("=" * 65)

    # 1. Prueba de Acceso NO Autorizado (Sin Ticket)
    print("\n[Paso 1] Intentando acceder a /api/v1/stats sin ticket...")
    status, res = make_request(f"{API_BASE}/api/v1/stats")
    print(f"-> Código HTTP: {status}")
    print(f"-> Respuesta: {json.dumps(res, indent=2, ensure_ascii=False)}")
    if status == 401:
        print("✔️ Correcto: El firewall rechazó el acceso no autorizado.")
    else:
        print("⚠️ Advertencia: Se esperaba 401 Unauthorized.")

    # 2. Solicitud de Ticket a la TUI
    pid = os.getpid()
    print(f"\n[Paso 2] Solicitando Ticket de Acceso para este proceso (PID: {pid})...")
    print(">>> ATENCIÓN: Mira la pantalla de la TUI de FIREWALLx y ACEPTA la solicitud.")
    print("    Puedes hacer clic en [2. ⏳ 6 minutos] o pulsar la tecla '2'.")
    
    ticket_payload = {
        "client_name": "TestScriptPython",
        "client_pid": pid,
        "client_path": os.path.abspath(__file__),
        "scope": "FullControl"
    }

    status, res = make_request(f"{API_BASE}/api/v1/auth/request-ticket", method="POST", data=ticket_payload)
    print(f"-> Código HTTP: {status}")
    print(f"-> Respuesta: {json.dumps(res, indent=2, ensure_ascii=False)}")

    if status != 200 or "ticket" not in res:
        print("❌ No se obtuvo ticket (denegado o timeout). Fin de la prueba.")
        return

    ticket = res["ticket"]
    print(f"\n🎉 Ticket Obtenido con Éxito: {ticket}")
    if res.get("duration_seconds"):
        print(f"⏳ Duración autorizada: {res['duration_seconds']} segundos")

    # 3. Acceso Autorizado a Estadísticas
    auth_headers = {"Authorization": f"Bearer {ticket}"}
    print("\n[Paso 3] Consultando /api/v1/stats con el Bearer Ticket...")
    status, stats_res = make_request(f"{API_BASE}/api/v1/stats", headers=auth_headers)
    print(f"-> Código HTTP: {status}")
    print(f"-> Datos recibidos: {json.dumps(stats_res, indent=2, ensure_ascii=False)}")

    # 4. Prueba de Bloqueo de IP vía API
    print("\n[Paso 4] Solicitando bloqueo de IP '198.51.100.25' vía API...")
    block_payload = {"ip": "198.51.100.25"}
    status, block_res = make_request(f"{API_BASE}/api/v1/rules/block-ip", method="POST", headers=auth_headers, data=block_payload)
    print(f"-> Código HTTP: {status}")
    print(f"-> Resultado: {json.dumps(block_res, indent=2, ensure_ascii=False)}")

    print("\n" + "=" * 65)
    print("   Prueba de API Finalizada Exitosamente")
    print("=" * 65)

if __name__ == "__main__":
    main()
