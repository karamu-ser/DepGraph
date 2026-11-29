import os
from pathlib import Path

from neo4j import GraphDatabase

# Charge le fichier local .env comme le font l'API et le script d'import.
env_path = Path(__file__).resolve().parent.parent / ".env"
if env_path.exists():
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip("\"'"))

# Informations de connexion
URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
USER = os.getenv("NEO4J_USER", "neo4j")
PASSWORD = os.getenv("NEO4J_PASSWORD")

if not PASSWORD:
    raise ValueError(
        "NEO4J_PASSWORD n'est pas définie. Configurez-la dans .env "
        "à partir de .env.example."
    )

# Connexion à Neo4j
driver = GraphDatabase.driver(
    URI,
    auth=(USER, PASSWORD)
)

# Vérifie la connexion et ferme toujours le driver, même si Neo4j est inaccessible.
try:
    driver.verify_connectivity()
    print("Connexion à Neo4j réussie !")
finally:
    driver.close()
