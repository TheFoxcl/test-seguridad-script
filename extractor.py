import json
from typing import Dict


def procesar_datos_correlacionados(res_cisa, res_nuclei) -> Dict:
    datos = {}

    if res_cisa:
        vulnerabilidades = res_cisa.json().get("vulnerabilities", [])

        for item in vulnerabilidades:
            cve_id = item.get("cveID")

            if not cve_id:
                continue

            datos[cve_id] = {
                "metadata": {
                    "cve_id": cve_id,
                },
                "sources": {
                    "nist": False,
                    "cisa_kev": True,
                    "nuclei": False,
                },
                "threat_intelligence": {
                    "known_exploited": True,
                    "known_ransomware_campaign": (
                        item.get("knownRansomwareCampaign") == "Known"
                    ),
                    "cisa_date_added": item.get("dateAdded"),
                    "cisa_due_date": item.get("dueDate"),
                },
                "detection": {
                    "nuclei_template": False,
                    "nuclei_severity": None,
                    "nuclei_template_path": None,
                },
                "metricas_nist": {

                },
                "processing": {
                    "nist_processed": False
                }
            }

    if res_nuclei:

        try:
            templates = res_nuclei.json()

        except json.JSONDecodeError:
            templates = [
                json.loads(linea)
                for linea in res_nuclei.text.strip().splitlines()
                if linea
            ]

        for template in templates:
            cve_id = template.get("ID")

            if not cve_id:
                continue

            info = template.get("Info", {})

            if cve_id not in datos:
                datos[cve_id] = {
                    "metadata": {
                        "cve_id": cve_id,
                    },
                    "sources": {
                        "nist": False,
                        "cisa_kev": False,
                        "nuclei": True,
                    },
                    "threat_intelligence": {
                        "known_exploited": False,
                        "known_ransomware_campaign": False,
                        "cisa_date_added": None,
                        "cisa_due_date": None,
                    },
                    "detection": {
                        "nuclei_template": True,
                        "nuclei_severity": info.get("Severity"),
                        "nuclei_template_path": template.get("file_path"),
                    },
                    "metricas_nist": {
                    
                    },
                    "processing": {
                    "nist_processed": False
                    }
                }

            else:
                datos[cve_id]["sources"]["nuclei"] = True

                datos[cve_id]["detection"].update({
                    "nuclei_template": True,
                    "nuclei_severity": info.get("Severity"),
                    "nuclei_template_path": template.get("file_path"),
                })

    return datos