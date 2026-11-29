"""API FastAPI donnant accès aux applications, vulnérabilités et chemins du graphe Neo4j."""

import os
from contextlib import asynccontextmanager
from typing import Any
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from neo4j import GraphDatabase
from neo4j.exceptions import Neo4jError, ServiceUnavailable


def load_env_file() -> None:
    """Charge les variables simples depuis .env sans dépendance externe."""
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if not env_path.exists():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


load_env_file()

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD")
NEO4J_DATABASE = os.getenv("NEO4J_DATABASE", "neo4j")

driver = None


def neo4j_error(exc: Exception) -> HTTPException:
    """Convertit une erreur Neo4j en erreur HTTP lisible."""
    if isinstance(exc, (ServiceUnavailable, Neo4jError)):
        return HTTPException(status_code=503, detail="Neo4j est inaccessible ou a refusé la requête.")
    return HTTPException(status_code=500, detail=f"Erreur interne lors de l'accès à Neo4j : {exc}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Ouvre le driver au démarrage et le ferme proprement à l'arrêt."""
    global driver
    if not NEO4J_PASSWORD:
        yield
        return
    try:
        driver = GraphDatabase.driver(
            NEO4J_URI,
            auth=(NEO4J_USER, NEO4J_PASSWORD),
            max_connection_lifetime=300,
        )
        yield
    finally:
        if driver is not None:
            driver.close()
            driver = None


app = FastAPI(
    title="DepGraph API",
    description="Analyse des dépendances et des vulnérabilités stockées dans Neo4j.",
    version="1.0.0",
    lifespan=lifespan,
)


@app.get("/health")
def health() -> dict[str, str]:
    """Vérifie les variables de connexion et la disponibilité réelle de Neo4j."""
    if not NEO4J_PASSWORD:
        raise HTTPException(status_code=503, detail="NEO4J_PASSWORD n'est pas définie.")
    if driver is None:
        raise HTTPException(status_code=503, detail="Le driver Neo4j n'est pas initialisé.")
    try:
        driver.verify_connectivity()
        return {"status": "ok", "neo4j": "accessible"}
    except Exception as exc:
        raise neo4j_error(exc) from exc


@app.get("/apps")
def list_apps() -> dict[str, Any]:
    """Liste les nœuds Application depuis Neo4j et retourne une liste vide si aucun nœud existe."""
    if driver is None:
        raise HTTPException(status_code=503, detail="Neo4j n'est pas configuré.")
    query = """
    MATCH (a:Application)
    RETURN a.id AS id, a.name AS name
    ORDER BY coalesce(a.name, a.id)
    """
    try:
        with driver.session(database=NEO4J_DATABASE) as session:
            rows = session.run(query).data()
        return {"apps": rows, "count": len(rows)}
    except Exception as exc:
        raise neo4j_error(exc) from exc


@app.get("/vulns")
def list_vulnerabilities() -> dict[str, Any]:
    """Liste les nœuds Vulnerability avec leur identifiant, description et sévérité."""
    if driver is None:
        raise HTTPException(status_code=503, detail="Neo4j n'est pas configuré.")
    query = """
    MATCH (v:Vulnerability)
    RETURN v.id AS cve_id, v.description AS description, v.severity AS severity
    ORDER BY v.id
    """
    try:
        with driver.session(database=NEO4J_DATABASE) as session:
            rows = session.run(query).data()
        return {"vulnerabilities": rows, "count": len(rows)}
    except Exception as exc:
        raise neo4j_error(exc) from exc


@app.get("/vuln/{cve_id}/impact")
def vulnerability_impact(cve_id: str) -> dict[str, Any]:
    """Retourne les applications impactées, les composants vulnérables et chaque chemin de dépendance."""
    if driver is None:
        raise HTTPException(status_code=503, detail="Neo4j n'est pas configuré.")
    check_query = "MATCH (v:Vulnerability {id: $cve_id}) RETURN v.id AS cve_id"
    impact_query = """
    MATCH (v:Vulnerability {id: $cve_id})
    MATCH (c:Component)-[:HAS_VULN]->(v)
    MATCH path = (a:Application)-[:DEPENDS_ON*1..8]->(c)
    RETURN a.id AS app_id, a.name AS app,
           c.id AS component_id, c.name AS component,
           [node IN nodes(path) | coalesce(node.name, node.id)] AS path
    ORDER BY app, component
    LIMIT 50
    """
    try:
        with driver.session(database=NEO4J_DATABASE) as session:
            exists = session.run(check_query, cve_id=cve_id).single()
            if exists is None:
                raise HTTPException(status_code=404, detail=f"La vulnérabilité {cve_id} n'existe pas.")
            rows = session.run(impact_query, cve_id=cve_id).data()
            severity_row = session.run(
                "MATCH (v:Vulnerability {id: $cve_id}) RETURN v.severity AS severity",
                cve_id=cve_id,
            ).single()
        severity = severity_row["severity"] if severity_row else None
        return {
            "cve_id": cve_id,
            "severity": severity,
            "impacted_apps_count": len({row["app_id"] for row in rows}),
            "impacted_apps": rows,
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise neo4j_error(exc) from exc


@app.get("/paths")
def dependency_paths(
    app: str = Query(..., description="Nom ou identifiant de l'application"),
    lib: str = Query(..., description="Nom ou identifiant du composant"),
) -> dict[str, Any]:
    """Retourne jusqu'à 50 chemins DEPENDS_ON reliant une Application à un Component."""
    if driver is None:
        raise HTTPException(status_code=503, detail="Neo4j n'est pas configuré.")
    app_query = """
    MATCH (a:Application)
    WHERE a.name = $app OR a.id = $app
    RETURN a.id AS id
    """
    lib_query = """
    MATCH (c:Component)
    WHERE c.name = $lib OR c.id = $lib
    RETURN c.id AS id
    """
    paths_query = """
    MATCH (a:Application), (c:Component)
    WHERE (a.name = $app OR a.id = $app)
      AND (c.name = $lib OR c.id = $lib)
    MATCH p = (a)-[:DEPENDS_ON*1..8]->(c)
    RETURN [node IN nodes(p) | coalesce(node.name, node.id)] AS path
    LIMIT 50
    """
    try:
        with driver.session(database=NEO4J_DATABASE) as session:
            if session.run(app_query, app=app).single() is None:
                raise HTTPException(status_code=404, detail=f"L'application {app} n'existe pas.")
            if session.run(lib_query, lib=lib).single() is None:
                raise HTTPException(status_code=404, detail=f"Le composant {lib} n'existe pas.")
            rows = session.run(paths_query, app=app, lib=lib).data()
        return {"app": app, "lib": lib, "count": len(rows), "paths": rows}
    except HTTPException:
        raise
    except Exception as exc:
        raise neo4j_error(exc) from exc
