# DepGraph

DepGraph présente les applications vulnérables à partir d'un graphe Neo4j. Les données existantes utilisent les labels `Application`, `Component` et `Vulnerability`, avec les relations `DEPENDS_ON` et `HAS_VULN`.

## Fonctionnement

```text
data/data.json -> src/import_data.py -> Neo4j -> API FastAPI -> interface Streamlit
```

- `data/data.json` contient le jeu de données réalisé pour le projet.
- `src/generate_data.py` peut régénérer ce même jeu ; il ne crée pas une autre source de données.
- `src/import_data.py` lit `data/data.json` et crée les nœuds et relations dans le Neo4j configuré.
- `api/main.py` interroge ce même graphe. Elle ne contient aucune copie des données.
- `ui/app.py` appelle uniquement l'API FastAPI. Elle ne se connecte pas directement à Neo4j.

L'import crée les nœuds `Application`, `Component` et `Vulnerability`. Les applications et composants sont reliés par `DEPENDS_ON` dans le sens décrit par `source_id -> target_id`. Les composants vulnérables sont reliés aux vulnérabilités par `Component -[:HAS_VULN]-> Vulnerability`.

## Installation

Prérequis : Python 3.10+, Neo4j Community Edition et GNU Make.

```bash
cp .env.example .env
make install
```

Dans `.env`, renseignez au minimum :

```text
NEO4J_PASSWORD=votre_mot_de_passe
NEO4J_URI=bolt://localhost:7687
NEO4J_USER=neo4j
NEO4J_DATABASE=neo4j
```

Les scripts `src/connect_neo4j.py` et `src/import_data.py` lisent également ce fichier. Les variables exportées dans le terminal gardent la priorité sur celles de `.env`.

Démarrez Neo4j, puis importez les données existantes :

```bash
python3 src/import_data.py
```

## Lancement

Avec les deux services :

```bash
make
```

L'interface s'ouvre sur `http://localhost:8501`. Le navigateur par défaut est utilisé.

Pour lancer séparément :

```bash
make api
make ui
make stop
```

## Lire l'interface

Sélectionnez une CVE dans la liste déroulante. Le résumé indique sa sévérité et le nombre d'applications impactées.

Le graphe est limité aux chemins utiles pour la CVE sélectionnée :

- bleu : `Application`
- jaune : `Component`
- rouge : `Vulnerability`
- flèche `DEPENDS_ON` : dépendance entre application ou composants
- flèche `HAS_VULN` : relation du composant vulnérable vers la CVE

Lisez une chaîne dans le sens des flèches : `Application -> Component -> Vulnerability`.

## API

- `GET /health` : vérifie FastAPI et Neo4j.
- `GET /apps` : liste les applications.
- `GET /vulns` : liste les CVE et sévérités.
- `GET /vuln/{cve_id}/impact` : applications, composants vulnérables et chemins.
- `GET /paths?app=application_1&lib=library_1` : chemins entre une application et un composant.

Exemple :

```bash
curl http://127.0.0.1:8000/vuln/CVE-2026-1001/impact
```

La documentation interactive est disponible sur `http://127.0.0.1:8000/docs`.

## Erreurs fréquentes

- Mot de passe absent : renseignez `NEO4J_PASSWORD` dans `.env`.
- Neo4j inaccessible : vérifiez que Neo4j est démarré sur le port 7687.
- Aucun résultat : vérifiez que les données ont été importées.
- API indisponible : démarrez FastAPI avec `make api`.
