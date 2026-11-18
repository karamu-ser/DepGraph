import os
from neo4j import GraphDatabase

# Informations de connexion
URI = "bolt://localhost:7687"
USER = "neo4j"
PASSWORD = os.getenv("NEO4J_PASSWORD")

if not PASSWORD:
    raise ValueError("NEO4J_PASSWORD n'est pas definie")

# Connexion à Neo4j
driver = GraphDatabase.driver(
    URI,
    auth=(USER, PASSWORD)
)

# Vérifier la connexion
driver.verify_connectivity()

print("Connexion à Neo4j réussie !")

driver.close()