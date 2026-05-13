from utils import obtener_datos_remotos
from typing import Dict
import time
import json

NIST_API_KEY = "c5bb7498-beff-4f9a-85b3-51df73f30967"

def enriquecer_con_nist(diccionario_maestro: Dict) -> Dict:

    contador = 0

    for cve_id, data in diccionario_maestro.items():

        contador += 1

        if data["processing"]["nist_processed"]:
            continue

        url_nist = (
            f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
        )

        headers = {
        "apiKey": NIST_API_KEY,
        "User-Agent": "MiScriptDeSeguridad/1.0"
    }

        respuesta_nist = obtener_datos_remotos(
            url_nist,
            f"NIST {cve_id}",
            3,
            headers
        )
        print(1)

        if not respuesta_nist:
            continue

        try:
            datos_nist = respuesta_nist.json()
            vulnerabilidades = datos_nist.get("vulnerabilities", [])

            if not vulnerabilidades:
                continue

            cve_data = vulnerabilidades[0].get("cve", {})

            data["sources"]["nist"] = True
            descripciones = cve_data.get("descriptions", [])

            for descripcion in descripciones:

                if descripcion.get("lang") == "en":
                    data["metadata"]["description"] = (descripcion.get("value"))
                    break

            data["metadata"]["published"] = (cve_data.get("published"))
            data["metadata"]["last_modified"] = (cve_data.get("lastModified"))
            weaknesses = cve_data.get("weaknesses", [])

            cwes = set()

            for weakness in weaknesses:
                for descripcion in weakness.get("description", []):

                    valor = descripcion.get("value")

                    if valor and valor.startswith("CWE-"):
                        cwes.add(valor)

            data["metadata"]["cwe"] = list(cwes)

            metricas = cve_data.get("metrics", {})
            print(2)

            cvss = None

            if metricas.get("cvssMetricV31"):
                cvss_entry = metricas["cvssMetricV31"][0]

                cvss = {
                    "version": "3.1",
                    "base_score": (
                        cvss_entry.get("cvssData", {}).get("baseScore")
                    ),
                    "base_severity": (
                        cvss_entry.get("cvssData", {}).get("baseSeverity")
                    ),
                    "vector_string": (
                        cvss_entry.get("cvssData", {}).get("vectorString")
                    ),
                    "exploitability_score": (
                        cvss_entry.get("exploitabilityScore")
                    ),
                    "impact_score": (
                        cvss_entry.get("impactScore")
                    )
                }

            elif  metricas.get("cvssMetricV2"):
                cvss_entry = metricas["cvssMetricV2"][0]

                cvss = {
                    "version": "2.0",
                    "base_score": (
                        cvss_entry.get("cvssData", {}).get("baseScore")
                    ),
                    "base_severity": (
                        cvss_entry.get("baseSeverity")
                    ),
                    "vector_string": (
                        cvss_entry.get("cvssData", {}).get("vectorString")
                    ),
                    "exploitability_score": (
                        cvss_entry.get("exploitabilityScore")
                    ),
                    "impact_score": (
                        cvss_entry.get("impactScore")
                    )
                }

            data["metricas_nist"]["cvss"] = cvss


            configuraciones = cve_data.get("configurations", [])
            cpes = []
            vistos = set()

            for configuracion in configuraciones:
                for nodo in configuracion.get("nodes", []):
                    for cpe_match in nodo.get("cpeMatch", []):
                        criteria = cpe_match.get("criteria")

                        if not criteria:
                            continue
                        
                        partes = criteria.split(":")
                        if len(partes) < 5:
                            continue

                        id_producto = f"{partes[3]}:{partes[4]}"

                        if id_producto not in vistos:
                            cpes.append({
                                "vendor": partes[3],
                                "product": partes[4],
                                "tipo": partes[2] 
                            })
                        vistos.add(id_producto)

            data["metadata"]["cpes"] = cpes
            data["metadata"]["criteria"] = criteria
            data["processing"]["nist_processed"] = True
            print(3)

            if contador % 50 == 0:

                with open("datos_correlacionados_base.json", "w", encoding="utf-8") as f:
                    json.dump(
                        diccionario_maestro,
                        f,
                        indent=4,
                        ensure_ascii=False
                    )
                print(f"Guardado incremental: {contador} CVEs y esperando 5 segundos para evitar bloqueo de Nist")
                time.sleep(5)
            
        except Exception as e:
            data["processing"]["nist_processed"] = True
            print(f"Error procesando {cve_id}: {e}")

    return diccionario_maestro
    