import requests
from typing import Optional, Dict
import time


def obtener_datos_remotos(url: str, nombre_fuente: str, max_reintentos: int = 3, headers: Optional[Dict] = None) -> Optional[requests.Response]:
    for intento in range(max_reintentos):
        try:
            print(f"--- Descargando {nombre_fuente} ---")
            respuesta = requests.get(url, timeout=20, headers=headers)
            if respuesta.status_code == 429:
                espera = 20

                print(
                    f"429 Too Many Requests en {nombre_fuente}. "
                    f"Esperando {espera} segundos..."
                )

                time.sleep(espera)

                continue

            respuesta.raise_for_status()
            print(f"--- Descarga exitosa {nombre_fuente} ---")
            return respuesta
        except Exception as e:
            print(f" Error de conexión con {nombre_fuente}: {e}")
            return None