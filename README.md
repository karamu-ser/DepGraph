# DepGraph

> **Projet P09** : Conception d'un système d'analyse des dépendances logicielles et des vulnérabilités.

Système d'analyse de dépendances logicielles et d'impact de vulnérabilités basé sur une base de données orientée graphe (Neo4j).

## Contexte et problématique

Dans un parc applicatif d'entreprise, les composants logiciels reposent sur de nombreuses bibliothèques tierces, elles-mêmes interdépendantes. Lorsqu'une vulnérabilité (CVE) affecte une bibliothèque, identifier l'ensemble des applications touchées (directement ou par transitivité) s'avère complexe et coûteux avec des bases relationnelles classiques.

DepGraph modélise ce réseau de dépendances sous forme de graphe afin d'identifier rapidement les applications impactées et de visualiser les chaînes de dépendance.

## Architecture

```text
[Fichiers CSV] --> [Script d'import] --> [Neo4j Community]
                                               |
                                     [Requêtes Cypher]
                                               |
                                          [FastAPI]
                                               |
                                    [Streamlit + pyvis]
```

## Modèle graphe

- **Nœuds** : `App`, `Lib`, `CVE`
- **Relations** :
  - `(:App)-[:DEPENDS_ON]->(:Lib)`
  - `(:Lib)-[:DEPENDS_ON]->(:Lib)`
  - `(:Lib)-[:HAS_VULN]->(:CVE)`

## Technologies

- **Base de données** : Neo4j Community, Neo4j Browser
- **Backend & Analyse** : Python, Cypher, FastAPI
- **Visualisation & Interface** : Streamlit, pyvis

## Structure du projet

```text
DepGraph/
├── data/                  # Fichiers CSV générés
├── scripts/
│   ├── generate_data.py   # Génération du jeu de données synthétique
│   └── import_neo4j.py    # Import des données dans Neo4j
├── api/
│   └── main.py            # Endpoints FastAPI
├── ui/
│   └── app.py             # Interface Streamlit et graphe pyvis
├── requirements.txt
└── README.md
```

## Installation et exécution

### 1. Démarrer Neo4j
```bash
neo4j start
```
Accès à l'interface Neo4j Browser : `http://localhost:7474`

### 2. Environnement virtuel et dépendances
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Génération et import des données
Jeu de données : 100 composants, 250 dépendances, 5 vulnérabilités.
```bash
python scripts/generate_data.py
python scripts/import_neo4j.py
```

### 4. Démarrage des services
Lancer l'API FastAPI :
```bash
uvicorn api.main:app --reload --port 8000
```

Dans un second terminal, lancer l'interface Streamlit :
```bash
streamlit run ui/app.py
```
Interface accessible sur `http://localhost:8501`.

## Requêtes Cypher de référence

### Dépendances indirectes d'une application
```cypher
MATCH (a:App {name: 'App1'})-[:DEPENDS_ON*2..]->(l:Lib)
RETURN DISTINCT a.name AS app, l.name AS indirect_lib;
```

### Applications impactées par une vulnérabilité
```cypher
MATCH (a:App)-[:DEPENDS_ON*1..]->(l:Lib)-[:HAS_VULN]->(v:CVE {id: 'CVE-2024-0001'})
RETURN DISTINCT a.name AS impacted_app, v.id AS vuln;
```

### Chemins de dépendance vers une bibliothèque
```cypher
MATCH p = (a:App {name: 'App1'})-[:DEPENDS_ON*1..]->(l:Lib {name: 'Lib42'})
RETURN p;
```

## Points d'entrée de l'API

- `GET /vulns` : Liste des vulnérabilités.
- `GET /apps` : Liste des applications.
- `GET /vuln/{id}/impact` : Applications impactées par la vulnérabilité `{id}`.
- `GET /paths?app=...&lib=...` : Chemins reliant une application à une bibliothèque.

### Exemple de réponse (`GET /vuln/CVE-2024-0001/impact`)
```json
{
  "cve_id": "CVE-2024-0001",
  "impacted_apps_count": 2,
  "impacted_apps": [
    { "app": "App1", "path": ["App1", "Lib10", "Lib42"] },
    { "app": "App7", "path": ["App7", "Lib42"] }
  ]
}
```

## Équipe et rôles

Projet P09 :
- **[:)]** : Génération des données, base Neo4j, script d'import, requêtes Cypher.
- **[:(]** : API FastAPI, interface Streamlit/pyvis, rédaction du rapport.

## Livrables

- [ ] Données synthétiques (100 composants, 250 dépendances, 5 vulnérabilités)
- [ ] Scripts d'ingestion et modélisation Neo4j
- [ ] Requêtes d'analyse d'impact Cypher
- [ ] API backend FastAPI
- [ ] Interface de visualisation Streamlit + pyvis
- [ ] Rapport écrit et présentation orale
