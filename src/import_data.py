import os
import json
from pathlib import Path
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
URI = "bolt://localhost:7687"
USER = "neo4j"
PASSWORD = os.getenv("NEO4J_PASSWORD")
if not PASSWORD:
   raise ValueError("NEO4J_PASSWORD n'est pas definie")

driver = GraphDatabase.driver(
    URI,
    auth=(USER, PASSWORD)
)

# Création des applications
def create_applications(tx, applications):
    tx.run("""
        UNWIND $applications AS app
        MERGE (a:Application {id: app.id})
        SET a.name = app.name
    """, applications=applications)

# Création des composants
def create_components(tx, components):
    tx.run("""
        UNWIND $components AS comp
        MERGE (c:Component {id: comp.id})
        SET c.name = comp.name,
            c.version = comp.version
    """, components=components)
# Création des relations DEPENDS_ON
def create_dependencies(tx, dependencies):
    tx.run("""
        UNWIND $dependencies AS dep

        MATCH (source {id: dep.source_id})
        MATCH (target {id: dep.target_id})

        MERGE (source)-[:DEPENDS_ON]->(target)
    """, dependencies=dependencies)

    # Création des vulnérabilités
def create_vulnerabilities(tx, vulnerabilities):
    tx.run("""
        UNWIND $vulnerabilities AS vuln
        MERGE (v:Vulnerability {id: vuln.id})
        SET v.description = vuln.description,
            v.severity = vuln.severity
    """, vulnerabilities=vulnerabilities)

# Création des relations HAS_VULN
def create_has_vuln(tx, has_vuln):
    tx.run("""
        UNWIND $has_vuln AS item
        MATCH (c:Component {id: item.lib_id})
        MATCH (v:Vulnerability {id: item.cve_id})
        MERGE (c)-[:HAS_VULN]->(v)
    """, has_vuln=has_vuln)
    # Importation dans Neo4j
with driver.session() as session:
    session.execute_write(create_applications, data["applications"])
    session.execute_write(create_components, data["components"])
    session.execute_write( create_dependencies, data["dependencies"])
    session.execute_write(create_vulnerabilities, data["vulnerabilities"])
    session.execute_write(create_has_vuln, data["has_vuln"])
print("Applications et composants importés avec succès !")

driver.close()