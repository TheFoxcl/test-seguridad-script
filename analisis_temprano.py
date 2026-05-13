import pandas as pd
from pathlib import Path

base_path = Path(__file__).resolve().parent.parent
shared_data_path = base_path / "shared_data"

shared_data_path.mkdir(exist_ok=True)

def categorizar_tipo_por_fechas(fecha_nist, fecha_cisa):
    if not fecha_cisa:
        return "Normal"
    
    if fecha_cisa <= fecha_nist:
        return "Day Zero Flash"
    
    diferencia = (fecha_cisa - fecha_nist).days
    if diferencia > 365:
        return "Latentes/Legacy"
    
    return "En Observacion" 

def categorizar_complejidad_ataque(score):
        match score:
            case None:
                return "Pendiente"
            
            case s if s >= 3.0:
                return "LOW"
            
            case s if s >= 1.5:
                return "MEDIUM"
            
            case _:
                return "HIGH"

def categorizar_impacto(score):
    match score:
        case None:
            return "Pendiente"
        
        case s if s >= 5.5:
            return "CRITICAL"
        
        case s if s >= 3.5:
            return "HIGH"
        
        case s if s >= 1.0:
            return "MEDIUM"
            
        case _:
            return "LOW"

def categorizar_severidad_base(score):
    match score:
        case None:
            return "Pemdiente"
        
        case s if s >= 9.0:
            return "CRITICAL"
        
        case s if s >= 7.0:
            return "HIGH"
            
        case s if s >= 4.0:
            return "MEDIUM"
            
        case _:
            return "LOW"

def preparador_datos(data_dict):

    tab_principal = []
    tab_correlacion_cwe = []
    tab_ranking_cpe = []

    for cve_id, info in data_dict.items():
        meta = info.get("metadata", {})
        threat = info.get("threat_intelligence", {})
        detection = info.get("detection")
        sources = info.get("sources", {})
        cvss = info.get("metricas_nist", {}).get("cvss") or {}

        fecha_nist_raw = meta.get("published")
        fecha_cisa_raw = threat.get("cisa_date_added")
        tipo_fecha = "Sin datos"

        if fecha_nist_raw and fecha_cisa_raw:
            fecha_nist_raw_n = pd.to_datetime(fecha_nist_raw, errors='coerce')
            fecha_cisa_raw_n = pd.to_datetime(fecha_cisa_raw, errors='coerce')

            tipo_fecha = categorizar_tipo_por_fechas(fecha_nist_raw_n,fecha_cisa_raw_n)

        vector = cvss.get("vector_string","")
        es_remoto = "AV:N" in vector
        sin_auth = "PR:N" in vector
        scope_cambiado = "S:C" in vector

        exploitability_score = cvss.get("exploitability_score")
        complejidad_ataque = categorizar_complejidad_ataque(exploitability_score)

        impact_score = cvss.get("impact_score")
        nivel_impacto = categorizar_impacto(impact_score)

        base_score = cvss.get("base_score")
        nivel_peligro = categorizar_severidad_base(base_score)

        cwe_principal = meta.get("cwe")[0] if meta.get("cwe") else "NVD-CWE-noinfo"
        float(base_score) if base_score else 0.0

        tab_principal.append({
            "cve_id": cve_id,
            "fecha_publicado": pd.to_datetime(fecha_nist_raw).isoformat() + "Z" if fecha_nist_raw else None,
            "descripcion": meta.get("description"),
            "severidad_base": nivel_peligro,
            "score_base": float(base_score) if base_score else None,
            "complejidad": complejidad_ataque,
            "exploitability_score": float(exploitability_score) if base_score else None,
            "nuclei_template": detection.get("nuclei_template_path"),
            "known_exploited": threat.get("known_exploited"),
            "impacto": nivel_impacto,
            "impact_score": float(impact_score) if base_score else None,
            "vector": vector,
            "es_weaponized": sources.get("cisa_kev") and sources.get("nuclei"),
            "acceso_remoto": es_remoto,
            "sin_auth": sin_auth,
            "salto_alcance": scope_cambiado,
            "timeline_explotacion": tipo_fecha,
            "cwe_principal": cwe_principal,
            "criteria": meta.get("criteria"),
            "cisa": sources.get("cisa_kev"),
            "nuclei": sources.get("nuclei"),
            "nist": sources.get("nist"),


        }) 

        tab_correlacion_cwe.append({
            "cve_id": cve_id,
            "cwe_id":cwe_principal,
            "score_base": float(base_score) if base_score else None,
            "impact_score": float(impact_score) if base_score else None,
            "exploitability_score": float(exploitability_score) if base_score else None,
            "acceso_remoto": es_remoto,
            "sin_auth": sin_auth,

        })

        for cp in meta.get("cpes", []):
            tab_ranking_cpe.append({
                "cve_id": cve_id,
                "vendor": cp.get("vendor"),
                "product": cp.get("product"),
                "tipo":cp.get("product"),
                "criteria": meta.get("criteria"),
            })

    pd.DataFrame(tab_principal).to_json("../shared_data/vulnerabilidades_main.json", orient="records", indent=2)
    pd.DataFrame(tab_correlacion_cwe).to_json("../shared_data/correlacion_cwe_cve.json", orient="records", indent=2)
    pd.DataFrame(tab_ranking_cpe).to_json("../shared_data/ranking_software.json", orient="records", indent=2)

    print("Las 3 tablas están listas para la DB")