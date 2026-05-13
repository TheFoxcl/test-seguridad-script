from extractor import procesar_datos_correlacionados
from enriquecedor_nist import enriquecer_con_nist
from utils import obtener_datos_remotos
from analisis_temprano import preparador_datos
import json
import csv

CISA_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json" 
NUCLEI_URL = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"

if __name__ == "__main__":
    archivo_base = "datos_correlacionados_base.json"
    
    try:
        with open(archivo_base, "r", encoding="utf-8") as f:
            diccionario_maestro = json.load(f)
        print(f"Cargados {len(diccionario_maestro)} registros existentes.")
    except (FileNotFoundError, json.JSONDecodeError):
        diccionario_maestro = {}
        print("Iniciando base de datos nueva.")

    respuesta_cisa = obtener_datos_remotos(CISA_URL, "CISA")
    respuesta_nuclei = obtener_datos_remotos(NUCLEI_URL, "NUCLEI")

    if respuesta_cisa or respuesta_nuclei:
        nuevos_datos = procesar_datos_correlacionados(respuesta_cisa, respuesta_nuclei)
        
        for cve_id, info in nuevos_datos.items():
            if cve_id not in diccionario_maestro:
                diccionario_maestro[cve_id] = info
        
        print(f"Total después de correlación: {len(diccionario_maestro)} IDs.")

    try:
        diccionario_maestro = enriquecer_con_nist(diccionario_maestro)
    except Exception as e:
        print(f"El enriquecimiento se detuvo, pero guardaremos lo avanzado: {e}")
    finally:
        with open(archivo_base, "w", encoding="utf-8") as f:
            json.dump(diccionario_maestro, f, indent=4, ensure_ascii=False)
        print(f"Base de datos actualizada y guardada en {archivo_base}")

        preparador_datos(diccionario_maestro)
