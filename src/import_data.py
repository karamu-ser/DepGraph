import os
import json
from pathlib import Path


def load_env_file() -> None:
    """Charge les variables simples de .env pour utiliser la même Neo4j que l'API."""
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

# Chemin du fichier JSON
json_path = Path(__file__).resolve().parent.parent / "data" / "data.json"
# Lire les données
with open(json_path, "r", encoding="utf-8") as file:
    data = json.load(file)
# Afficher le nombre des éléments
print("Applications :", len(data["applications"]))
print("Composants :", len(data["components"]))
print("Dépendances :", len(data["dependencies"]))
print("Vulnérabilités :", len(data["vulnerabilities"]))
print("Relations HAS_VULN :", len(data["has_vuln"]))
from neo4j import GraphDatabase
# Informations de connexion
URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
USER = os.getenv("NEO4J_USER", "neo4j")
PASSWORD = os.getenv("NEO4J_PASSWORD")
DATABASE = os.getenv("NEO4J_DATABASE", "neo4j")
if not PASSWORD:
   raise ValueError("NEO4J_PASSWORD n'est pas definie")

driver = GraphDatabase.driver(
    URI,
    auth=(USER, PASSWORD)
)

# Création des applications
def create_applications(tx, applications):
    """Crée les nœuds Application avec leurs propriétés id et name."""
    tx.run("""
        UNWIND $applications AS app
        MERGE (a:Application {id: app.id})
        SET a.name = app.name
    """, applications=applications)

# Création des composants
def create_components(tx, components):
    """Crée les nœuds Component avec les propriétés id, name et version."""
    tx.run("""
        UNWIND $components AS comp
        MERGE (c:Component {id: comp.id})
        SET c.name = comp.name,
            c.version = comp.version
    """, components=components)
# Création des relations DEPENDS_ON
def create_dependencies(tx, dependencies):
    """Crée les relations DEPENDS_ON dans le sens source -> cible du JSON."""
    tx.run("""
        UNWIND $dependencies AS dep

        MATCH (source {id: dep.source_id})
        MATCH (target {id: dep.target_id})

        MERGE (source)-[:DEPENDS_ON]->(target)
    """, dependencies=dependencies)

    # Création des vulnérabilités
def create_vulnerabilities(tx, vulnerabilities):
    """Crée les nœuds Vulnerability avec description et sévérité."""
    tx.run("""
        UNWIND $vulnerabilities AS vuln
        MERGE (v:Vulnerability {id: vuln.id})
        SET v.description = vuln.description,
            v.severity = vuln.severity
    """, vulnerabilities=vulnerabilities)

# Création des relations HAS_VULN
def create_has_vuln(tx, has_vuln):
    """Relie chaque Component à son Vulnerability par HAS_VULN."""
    tx.run("""
        UNWIND $has_vuln AS item
        MATCH (c:Component {id: item.lib_id})
        MATCH (v:Vulnerability {id: item.cve_id})
        MERGE (c)-[:HAS_VULN]->(v)
    """, has_vuln=has_vuln)
    # Importation dans Neo4j
with driver.session(database=DATABASE) as session:
    session.execute_write(create_applications, data["applications"])
    session.execute_write(create_components, data["components"])
    session.execute_write( create_dependencies, data["dependencies"])
    session.execute_write(create_vulnerabilities, data["vulnerabilities"])
    session.execute_write(create_has_vuln, data["has_vuln"])
print("Applications et composants importés avec succès !")

driver.close()